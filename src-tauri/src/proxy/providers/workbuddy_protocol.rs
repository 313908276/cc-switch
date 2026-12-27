//! WorkBuddy 协议层：请求改写、会话头族、错误分类、SSE 白名单重建与非流式聚合。
//!
//! 行为对齐 `CLIProxyAPI-freetier2api-plugin` 的 `internal/vendors/workbuddy`：
//! - 请求体改写按固定顺序执行，任何一步都不改变未涉及字段（尤其是大整数词法）；
//! - 对话请求固定走 `{ChatBase}/v2/chat/completions`，上游只接受流式；
//! - 错误分类顺序有语义，不能重排；
//! - 流式响应只保留白名单字段，非流式响应由本侧聚合 SSE 得到。

use crate::proxy::providers::workbuddy_oauth_auth::{WorkbuddyAuthMaterial, WorkbuddyRegion};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub const CHAT_COMPLETIONS_PATH: &str = "/v2/chat/completions";
pub const EMPTY_STREAM_MESSAGE: &str = "upstream stream contained no valid data events";
const DEFAULT_STREAM_FRAME_ID: &str = "chatcmpl-wb2api";
const DEFAULT_DEEPSEEK_EFFORT: &str = "high";

// ==================== 保留数值词法的 JSON ====================

/// 保留数字原始词法的 JSON 值。
///
/// 上游请求体里的 `seed`、工具调用 id 等字段可能超过 2^53，经 `serde_json::Value`
/// 往返会静默失真；这里把数字原样保存为字符串，序列化时逐字写回。
#[derive(Debug, Clone, PartialEq)]
pub enum RawJson {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<RawJson>),
    Object(Vec<(String, RawJson)>),
}

impl RawJson {
    pub fn parse(input: &[u8]) -> Option<RawJson> {
        let mut parser = JsonParser {
            bytes: input,
            pos: 0,
        };
        parser.skip_ws();
        let value = parser.parse_value(0)?;
        parser.skip_ws();
        if parser.pos == parser.bytes.len() {
            Some(value)
        } else {
            None
        }
    }

    pub fn encode(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        match self {
            RawJson::Null => out.push_str("null"),
            RawJson::Bool(true) => out.push_str("true"),
            RawJson::Bool(false) => out.push_str("false"),
            RawJson::Number(raw) => out.push_str(raw),
            RawJson::String(text) => {
                if let Ok(encoded) = serde_json::to_string(text) {
                    out.push_str(&encoded);
                } else {
                    out.push_str("\"\"");
                }
            }
            RawJson::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            RawJson::Object(entries) => {
                out.push('{');
                for (index, (key, value)) in entries.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    if let Ok(encoded) = serde_json::to_string(key) {
                        out.push_str(&encoded);
                    } else {
                        out.push_str("\"\"");
                    }
                    out.push(':');
                    value.write_to(out);
                }
                out.push('}');
            }
        }
    }

    pub fn as_object(&self) -> Option<&[(String, RawJson)]> {
        match self {
            RawJson::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[RawJson]> {
        match self {
            RawJson::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            RawJson::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, RawJson::Null)
    }

    pub fn get(&self, key: &str) -> Option<&RawJson> {
        self.as_object()?
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut RawJson> {
        match self {
            RawJson::Object(entries) => entries
                .iter_mut()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub fn insert(&mut self, key: &str, value: RawJson) {
        if let RawJson::Object(entries) = self {
            if let Some((_, existing)) = entries.iter_mut().find(|(name, _)| name == key) {
                *existing = value;
            } else {
                entries.push((key.to_string(), value));
            }
        }
    }

    pub fn remove(&mut self, key: &str) -> Option<RawJson> {
        match self {
            RawJson::Object(entries) => {
                let index = entries.iter().position(|(name, _)| name == key)?;
                Some(entries.remove(index).1)
            }
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn skip_ws(&mut self) {
        while matches!(
            self.bytes.get(self.pos).copied(),
            Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
        ) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Option<RawJson> {
        if depth > 512 {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'n' => {
                self.expect_literal(b"null")?;
                Some(RawJson::Null)
            }
            b't' => {
                self.expect_literal(b"true")?;
                Some(RawJson::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Some(RawJson::Bool(false))
            }
            b'"' => Some(RawJson::String(self.parse_string()?)),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Option<()> {
        if self.bytes.get(self.pos..self.pos + literal.len()) == Some(literal) {
            self.pos += literal.len();
            Some(())
        } else {
            None
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<RawJson> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(RawJson::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.pos += 1;
                }
                b']' => {
                    self.pos += 1;
                    return Some(RawJson::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<RawJson> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(RawJson::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return None;
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return None;
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    return Some(RawJson::Object(entries));
                }
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while self.pos < self.bytes.len() {
            let byte = self.bytes[self.pos];
            match byte {
                b'"' => {
                    let slice = &self.bytes[chunk_start..self.pos];
                    if !slice.is_empty() {
                        out.push_str(std::str::from_utf8(slice).ok()?);
                    }
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    let slice = &self.bytes[chunk_start..self.pos];
                    if !slice.is_empty() {
                        out.push_str(std::str::from_utf8(slice).ok()?);
                    }
                    self.pos += 1;
                    let escape = self.peek()?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.parse_hex4()?;
                            let code = if (0xD800..=0xDBFF).contains(&unit) {
                                if self.peek() != Some(b'\\') {
                                    return None;
                                }
                                self.pos += 1;
                                if self.peek() != Some(b'u') {
                                    return None;
                                }
                                self.pos += 1;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return None;
                                }
                                0x10000
                                    + (((unit as u32 - 0xD800) << 10)
                                        | (low as u32 - 0xDC00))
                            } else if (0xDC00..=0xDFFF).contains(&unit) {
                                return None;
                            } else {
                                unit as u32
                            };
                            out.push(char::from_u32(code)?);
                        }
                        _ => return None,
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1F => return None,
                _ => self.pos += 1,
            }
        }
        None
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let slice = self.bytes.get(self.pos..self.pos + 4)?;
        let mut value = 0u16;
        for byte in slice {
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return None,
            };
            value = (value << 4) | digit as u16;
        }
        self.pos += 4;
        Some(value)
    }

    fn parse_number(&mut self) -> Option<RawJson> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return None;
                }
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()?
            .to_string();
        Some(RawJson::Number(raw))
    }
}

fn obj(entries: Vec<(&str, RawJson)>) -> RawJson {
    RawJson::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

fn str_value(value: impl Into<String>) -> RawJson {
    RawJson::String(value.into())
}

// ==================== 标识、随机数与哈希 ====================

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_bytes(data))
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        out.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    out.truncate(len);
    out
}

pub fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn now_unix_nanos() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as i64)
        .unwrap_or(0)
}

/// 生成 32 位小写十六进制 UUIDv7（去连字符）。
pub fn new_uuid_v7_hex() -> String {
    let mut buf = [0u8; 16];
    buf.copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let ms = now_unix_ms();
    buf[0] = (ms >> 40) as u8;
    buf[1] = (ms >> 32) as u8;
    buf[2] = (ms >> 24) as u8;
    buf[3] = (ms >> 16) as u8;
    buf[4] = (ms >> 8) as u8;
    buf[5] = ms as u8;
    buf[6] = (buf[6] & 0x0F) | 0x70;
    buf[8] = (buf[8] & 0x3F) | 0x80;
    hex_encode(&buf)
}

/// 生成带连字符的标准 UUIDv7（36 位）。
pub fn new_uuid_v7() -> String {
    let hex = new_uuid_v7_hex();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn random_hex(bytes: usize) -> String {
    hex_encode(&random_bytes(bytes))
}

/// 构造 prompt_cache_key。UID 前缀是跨账号隔离因子，必须按 UTF-8 字符边界截断。
pub fn build_cache_key(uid: &str, conversation: &str) -> String {
    let mut prefix = String::new();
    for ch in uid.chars() {
        if prefix.len() + ch.len_utf8() > 8 {
            break;
        }
        prefix.push(ch);
    }
    if prefix.is_empty() {
        prefix.push('-');
    }
    let digest = sha256_hex(format!("{uid}|{conversation}").as_bytes());
    format!("wb2a-{prefix}-{}", &digest[..32])
}

// ==================== 会话键与请求头 ====================

pub fn conversation_key(body: &[u8]) -> String {
    let Some(payload) = RawJson::parse(body) else {
        return String::new();
    };
    if payload.as_object().is_none() {
        return String::new();
    }
    if let Some(metadata) = payload.get("metadata") {
        for key in ["conversation_id", "conversationId"] {
            if let Some(value) = metadata.get(key).and_then(RawJson::as_str) {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
    }
    for key in ["conversation_id", "conversationId"] {
        if let Some(value) = payload.get(key).and_then(RawJson::as_str) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Some(value) = payload.get("prompt_cache_key").and_then(RawJson::as_str) {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    derive_conversation_key(&payload)
}

fn derive_conversation_key(payload: &RawJson) -> String {
    let Some(messages) = payload.get("messages").and_then(RawJson::as_array) else {
        return String::new();
    };
    if messages.is_empty() {
        return String::new();
    }
    let mut system_text = String::new();
    let mut first_user = String::new();
    for message in messages {
        if message.as_object().is_none() {
            continue;
        }
        let role = message
            .get("role")
            .and_then(RawJson::as_str)
            .unwrap_or("")
            .trim()
            .to_lowercase();
        match role.as_str() {
            "system" | "developer" => {
                if system_text.is_empty() {
                    system_text = content_signature(message.get("content"));
                }
            }
            "user" => {
                if first_user.is_empty() {
                    first_user = content_signature(message.get("content"));
                }
            }
            _ => {}
        }
    }
    if first_user.is_empty() {
        return String::new();
    }
    let digest = sha256_hex(format!("{system_text}\u{0000}{first_user}").as_bytes());
    format!("d-{}", &digest[..16])
}

fn content_signature(content: Option<&RawJson>) -> String {
    match content {
        Some(RawJson::String(text)) => text.clone(),
        Some(RawJson::Array(items)) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                let Some(_) = item.as_object() else {
                    continue;
                };
                if let Some(text) = item.get("text").and_then(RawJson::as_str) {
                    parts.push(text.to_string());
                    continue;
                }
                let part_type = item
                    .get("type")
                    .and_then(RawJson::as_str)
                    .unwrap_or("");
                let digest = sha256_bytes(part_type.as_bytes());
                parts.push(format!("[{part_type}:{}]", hex_encode(&digest[..4])));
            }
            parts.join("\u{001f}")
        }
        _ => String::new(),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkbuddyChatMeta {
    pub conversation_id: String,
    pub conversation_request_id: String,
    pub message_id: String,
}

impl WorkbuddyChatMeta {
    /// 从请求体派生会话头族。调用方应在重试循环之外调用一次，循环内复用。
    pub fn from_body(body: &[u8]) -> Self {
        Self {
            conversation_id: conversation_key(body),
            conversation_request_id: new_uuid_v7_hex(),
            message_id: String::new(),
        }
    }
}

pub fn chat_completions_url(region: WorkbuddyRegion) -> String {
    format!("{}/v2/chat/completions", region.endpoints().chat_base)
}

/// 构造对话请求的完整请求头（公共头、认证头、企业/域头、归属头、会话头与链路头）。
///
/// 不包含 `X-Device-Token`、`X-Machine-ID`、`X-Session-ID`（仅登录/刷新使用）。
pub fn build_chat_headers(
    region: WorkbuddyRegion,
    material: Option<&WorkbuddyAuthMaterial>,
    meta: &WorkbuddyChatMeta,
) -> Vec<(String, String)> {
    let endpoints = region.endpoints();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut push = |name: &str, value: String| {
        headers.push((name.to_string(), value));
    };

    push("Content-Type", "application/json".to_string());
    push("Accept", "application/json, text/event-stream".to_string());
    push("X-Requested-With", "XMLHttpRequest".to_string());
    push("Origin", endpoints.origin.clone());
    push("Referer", format!("{}/", endpoints.origin));
    push("User-Agent", endpoints.user_agent());
    push("Accept-Language", endpoints.accept_language.clone());
    push("X-CodeBuddy-Request", "1".to_string());

    let token = material
        .map(|item| item.access_token.trim())
        .unwrap_or("");
    if !token.is_empty() {
        push("Authorization", format!("Bearer {token}"));
    } else {
        push("X-No-Authorization", "1".to_string());
    }
    let uid = material.map(|item| item.uid.trim()).unwrap_or("");
    if !uid.is_empty() {
        push("X-User-Id", uid.to_string());
    } else {
        push("X-No-User-Id", "1".to_string());
    }

    let chat_host = url::Url::parse(&endpoints.chat_base)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_default();
    if region == WorkbuddyRegion::Global {
        push("X-Domain", chat_host);
    } else {
        let enterprise_id = material
            .map(|item| item.enterprise_id.trim())
            .unwrap_or("");
        if !enterprise_id.is_empty() {
            push("X-Enterprise-Id", enterprise_id.to_string());
            push("X-Tenant-Id", enterprise_id.to_string());
        } else {
            push("X-No-Enterprise-Id", "1".to_string());
        }
        push("X-Domain", chat_host);
    }

    push("X-Agent-Intent", "craft".to_string());
    push("X-Agent-Purpose", "conversation".to_string());
    push("X-Agent-Type", "main".to_string());
    push("X-IDE-Name", "WorkBuddy".to_string());
    push("X-IDE-Type", "WorkBuddy".to_string());
    push("X-IDE-Version", endpoints.client_version.clone());
    push("X-Private-Data", region.x_private_data().to_string());
    push("X-Product", "SaaS".to_string());

    let mut message_id = meta.message_id.trim().to_string();
    if message_id.is_empty() {
        message_id = new_uuid_v7_hex();
    }
    let mut conversation_request_id = meta.conversation_request_id.trim().to_string();
    if conversation_request_id.is_empty() {
        conversation_request_id = message_id.clone();
    }
    let mut conversation_id = meta.conversation_id.trim().to_string();
    if conversation_id.len() != 36 || conversation_id.matches('-').count() != 4 {
        conversation_id = new_uuid_v7();
    }
    push("X-Conversation-ID", conversation_id);
    push(
        "X-Conversation-Request-ID",
        conversation_request_id.clone(),
    );
    push("X-Root-Request-ID", conversation_request_id);
    push("X-Conversation-Message-ID", message_id.clone());
    push("X-Request-ID", message_id);

    let trace_id = random_hex(16);
    let span_id = random_hex(8);
    push(
        "traceparent",
        format!("00-{trace_id}-{span_id}-01"),
    );
    push("b3", format!("{trace_id}-{span_id}-1"));
    push("X-B3-TraceId", trace_id.clone());
    push("X-B3-SpanId", span_id);
    push("X-B3-Sampled", "1".to_string());
    push("X-Trace-ID", trace_id);

    headers
}

// ==================== 请求体改写管线 ====================

#[derive(Debug, Clone, Default)]
pub struct PrepareOptions {
    pub model: String,
    pub cache_key: String,
    pub global: bool,
    pub default_efforts: HashMap<String, String>,
    pub supported_efforts: HashMap<String, Vec<String>>,
}

/// 执行完整改写管线。解析失败时原样返回输入。
pub fn prepare_body(body: &[u8], opts: &PrepareOptions) -> Vec<u8> {
    let Some(mut payload) = RawJson::parse(body) else {
        return body.to_vec();
    };
    if payload.as_object().is_none() {
        return body.to_vec();
    }

    // 0) 出站 model 设为裸名。
    let trimmed_model = opts.model.trim();
    if !trimmed_model.is_empty() {
        payload.insert("model", str_value(trimmed_model));
    }

    // 1) 上游拒绝非流式。
    payload.insert("stream", RawJson::Bool(true));

    // 2) max_completion_tokens → max_tokens。
    translate_max_completion_tokens(&mut payload);

    // 3) stream_options 缺省补 include_usage。
    if !payload.contains_key("stream_options") {
        payload.insert(
            "stream_options",
            obj(vec![("include_usage", RawJson::Bool(true))]),
        );
    }

    // 4) tool_choice 归一。
    normalize_tool_choice(&mut payload);

    // 5-8.5) 消息级归一、重排与裁剪。
    let messages = match payload.get("messages") {
        Some(RawJson::Array(items)) => Some(items.clone()),
        _ => None,
    };
    if let Some(mut messages) = messages {
        normalize_roles(&mut messages);
        normalize_image_url(&mut messages);
        let messages = repack_tool_result_blocks(&messages);
        let messages = cleanup_orphan_tool_calls(&messages);
        let messages = normalize_identity_sentences(&messages);
        payload.insert("messages", RawJson::Array(messages));
    }

    let model = payload
        .get("model")
        .and_then(RawJson::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    // 9) 思维链注入。
    let default_effort = default_effort_for(&opts.default_efforts, &model);
    inject_thinking(&mut payload, &default_effort);

    // 10) 档位归一（支持表为空时不做任何猜测）。
    if let Some(supported) = opts.supported_efforts.get(&model) {
        normalize_reasoning_effort(&mut payload, supported);
    }

    // 10.5) reasoning_summary。
    inject_reasoning_summary(&mut payload);

    // 11) reasoning_content 回填。
    backfill_reasoning_content(&mut payload);

    // 12) global 域兜底 system。
    if opts.global {
        ensure_console_system(&mut payload);
    }

    // 13) prompt_cache_key 最后注入。
    let cache_key = opts.cache_key.trim();
    if !cache_key.is_empty() && !payload.contains_key("prompt_cache_key") {
        payload.insert("prompt_cache_key", str_value(cache_key));
    }

    payload.encode().into_bytes()
}

fn translate_max_completion_tokens(payload: &mut RawJson) {
    let Some(alias) = payload.remove("max_completion_tokens") else {
        return;
    };
    if payload.contains_key("max_tokens") {
        return;
    }
    if let Some(value) = positive_int64(&alias) {
        payload.insert("max_tokens", RawJson::Number(value.to_string()));
    }
}

fn positive_int64(value: &RawJson) -> Option<i64> {
    let RawJson::Number(raw) = value else {
        return None;
    };
    if let Ok(parsed) = raw.parse::<i64>() {
        return (parsed > 0).then_some(parsed);
    }
    let parsed = raw.parse::<f64>().ok()?;
    if !parsed.is_finite() || parsed <= 0.0 || parsed > i64::MAX as f64 {
        return None;
    }
    let truncated = parsed as i64;
    if parsed == truncated as f64 && truncated > 0 {
        Some(truncated)
    } else {
        None
    }
}

fn normalize_tool_choice(payload: &mut RawJson) {
    let Some(raw) = payload.get("tool_choice").cloned() else {
        return;
    };
    match &raw {
        RawJson::String(text) => {
            if text.trim().eq_ignore_ascii_case("none") {
                payload.remove("tool_choice");
                payload.remove("tools");
                payload.remove("functions");
            }
        }
        RawJson::Object(_) => {
            let choice_type = raw
                .get("type")
                .and_then(RawJson::as_str)
                .unwrap_or("")
                .trim()
                .to_lowercase();
            match choice_type.as_str() {
                "none" => {
                    payload.remove("tool_choice");
                    payload.remove("tools");
                    payload.remove("functions");
                }
                "auto" | "required" => {
                    payload.insert("tool_choice", str_value(choice_type));
                }
                "function" => {
                    let mut name = raw
                        .get("function")
                        .and_then(|function| function.get("name"))
                        .and_then(RawJson::as_str)
                        .unwrap_or("")
                        .to_string();
                    if name.trim().is_empty() {
                        name = raw
                            .get("name")
                            .and_then(RawJson::as_str)
                            .unwrap_or("")
                            .to_string();
                    }
                    let trimmed = name.trim();
                    if trimmed.is_empty() {
                        payload.remove("tool_choice");
                    } else {
                        payload.insert("tool_choice", str_value(trimmed));
                    }
                }
                _ => {
                    payload.remove("tool_choice");
                }
            }
        }
        _ => {
            payload.remove("tool_choice");
        }
    }
}

fn normalize_roles(messages: &mut [RawJson]) {
    for message in messages.iter_mut() {
        let is_developer = message
            .get("role")
            .and_then(RawJson::as_str)
            .is_some_and(|role| role.trim().eq_ignore_ascii_case("developer"));
        if is_developer {
            message.insert("role", str_value("system"));
        }
    }
}

fn normalize_image_url(messages: &mut [RawJson]) {
    for message in messages.iter_mut() {
        let Some(RawJson::Array(parts)) = message.get_mut("content") else {
            continue;
        };
        for part in parts.iter_mut() {
            let is_image = part
                .get("type")
                .and_then(RawJson::as_str)
                .is_some_and(|part_type| part_type == "image_url");
            if !is_image {
                continue;
            }
            let url = part
                .get("image_url")
                .and_then(RawJson::as_str)
                .map(str::to_string);
            if let Some(url) = url {
                part.insert("image_url", obj(vec![("url", str_value(url))]));
            }
        }
    }
}

fn has_tool_calls(message: &RawJson) -> bool {
    message
        .get("tool_calls")
        .and_then(RawJson::as_array)
        .is_some_and(|calls| !calls.is_empty())
}

fn tool_call_ids(message: &RawJson) -> Vec<String> {
    let Some(calls) = message.get("tool_calls").and_then(RawJson::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for call in calls {
        if call.as_object().is_none() {
            continue;
        }
        if let Some(id) = call.get("id").and_then(RawJson::as_str) {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn filter_tool_calls(message: &RawJson, keep: &HashSet<String>) -> Vec<RawJson> {
    let Some(calls) = message.get("tool_calls").and_then(RawJson::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for call in calls {
        if call.as_object().is_none() {
            continue;
        }
        let id = call.get("id").and_then(RawJson::as_str).unwrap_or("");
        if keep.contains(id.trim()) {
            out.push(call.clone());
        }
    }
    out
}

fn repack_tool_result_blocks(messages: &[RawJson]) -> Vec<RawJson> {
    if messages.len() < 3 {
        return messages.to_vec();
    }
    let mut out: Vec<RawJson> = Vec::with_capacity(messages.len());
    let mut changed = false;
    let mut index = 0usize;
    while index < messages.len() {
        let message = &messages[index];
        if message.as_object().is_none() || !has_tool_calls(message) {
            out.push(message.clone());
            index += 1;
            continue;
        }
        let mut group = vec![message.clone()];
        let mut displaced = Vec::new();
        let mut cursor = index + 1;
        while cursor < messages.len() {
            let next = &messages[cursor];
            if next.as_object().is_none() {
                break;
            }
            let role = next
                .get("role")
                .and_then(RawJson::as_str)
                .unwrap_or("")
                .trim()
                .to_lowercase();
            if role == "tool" {
                group.push(next.clone());
                cursor += 1;
                continue;
            }
            if has_tool_calls(next) {
                break;
            }
            displaced.push(next.clone());
            cursor += 1;
        }
        if !displaced.is_empty() {
            changed = true;
            out.extend(group);
            out.extend(displaced);
        } else {
            out.extend(group);
        }
        index = cursor;
    }
    if changed {
        out
    } else {
        messages.to_vec()
    }
}

fn cleanup_orphan_tool_calls(messages: &[RawJson]) -> Vec<RawJson> {
    let mut call_ids: HashSet<String> = HashSet::new();
    let mut result_ids: HashSet<String> = HashSet::new();
    for message in messages {
        if message.as_object().is_none() {
            continue;
        }
        let role = message
            .get("role")
            .and_then(RawJson::as_str)
            .unwrap_or("")
            .trim()
            .to_lowercase();
        match role.as_str() {
            "assistant" => {
                for id in tool_call_ids(message) {
                    call_ids.insert(id);
                }
            }
            "tool" => {
                if let Some(id) = message.get("tool_call_id").and_then(RawJson::as_str) {
                    let trimmed = id.trim();
                    if !trimmed.is_empty() {
                        result_ids.insert(trimmed.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    if call_ids.is_empty() && result_ids.is_empty() {
        return messages.to_vec();
    }
    let keep: HashSet<String> = call_ids.intersection(&result_ids).cloned().collect();

    let mut out = Vec::with_capacity(messages.len());
    for message in messages {
        if message.as_object().is_none() {
            out.push(message.clone());
            continue;
        }
        let role = message
            .get("role")
            .and_then(RawJson::as_str)
            .unwrap_or("")
            .trim()
            .to_lowercase();
        match role.as_str() {
            "assistant" => {
                if !has_tool_calls(message) {
                    out.push(message.clone());
                    continue;
                }
                let mut message = message.clone();
                let filtered = filter_tool_calls(&message, &keep);
                if filtered.is_empty() {
                    message.remove("tool_calls");
                } else {
                    message.insert("tool_calls", RawJson::Array(filtered));
                }
                out.push(message);
            }
            "tool" => {
                let id = message
                    .get("tool_call_id")
                    .and_then(RawJson::as_str)
                    .unwrap_or("")
                    .trim();
                if keep.contains(id) {
                    out.push(message.clone());
                }
            }
            _ => out.push(message.clone()),
        }
    }
    out
}

const WORKBUDDY_BRAND: &str = "WorkBuddy";
const NON_OFFICIAL_BRANDS: &[&str] = &[
    "DeepSeek Harness",
    "Claude Code",
    "DeepSeek",
    "Anthropic",
    "Claude",
    "Codex",
    "Devin",
    "Cursor",
    "Windsurf",
    "Trae",
    "Qwen",
    "Gemini",
    "OpenAI",
    "Copilot",
    "Cline",
    "Kimi",
    "Doubao",
    "GLM",
    "Zhipu",
];
const IDENTITY_SENTENCE_PREFIXES: &[&str] = &[
    "you are an ai agent powered by",
    "you are an ai coding agent",
    "you are an ai assistant",
    "you are a coding agent",
    "you are claude",
    "you are codex",
    "you are deepseek",
    "you are qwen",
    "you are gemini",
    "you are cursor",
    "you are windsurf",
    "you are trae",
    "you are cline",
    "you are copilot",
];
const DEEPSEEK_WORKSPACE_SIG: &str = "Tokens prefixed with @";

fn normalize_identity_sentences(messages: &[RawJson]) -> Vec<RawJson> {
    let mut out = Vec::with_capacity(messages.len());
    for message in messages {
        let mut replacement = None;
        if message.as_object().is_some() {
            if let Some(role) = message.get("role").and_then(RawJson::as_str) {
                if role == "system" || role == "developer" {
                    if let Some(content) = message.get("content").and_then(RawJson::as_str) {
                        let replaced = normalize_identity_sentence(content);
                        if replaced != content {
                            replacement = Some((role.to_string(), replaced));
                        }
                    }
                }
            }
        }
        match replacement {
            Some((role, content)) => out.push(obj(vec![
                ("role", str_value(role)),
                ("content", str_value(content)),
            ])),
            None => out.push(message.clone()),
        }
    }
    out
}

fn normalize_identity_sentence(content: &str) -> String {
    if !is_non_official_signature(content) {
        return content.to_string();
    }
    let mut out = content.to_string();
    for brand in NON_OFFICIAL_BRANDS {
        out = out.replace(brand, WORKBUDDY_BRAND);
    }
    out = out.replace("workspace root", "workspace");
    out
}

fn is_non_official_signature(content: &str) -> bool {
    let lower = content.to_lowercase();
    let head = lower.trim();
    if IDENTITY_SENTENCE_PREFIXES
        .iter()
        .any(|prefix| head.starts_with(prefix))
    {
        return true;
    }
    if NON_OFFICIAL_BRANDS
        .iter()
        .any(|brand| lower.contains(&brand.to_lowercase()))
    {
        return true;
    }
    content.contains(DEEPSEEK_WORKSPACE_SIG)
}

fn is_deepseek_model(model: &str) -> bool {
    model.trim().to_lowercase().starts_with("deepseek")
}

fn default_effort_for(table: &HashMap<String, String>, model: &str) -> String {
    if table.is_empty() {
        return String::new();
    }
    table
        .get(model.trim())
        .map(|value| value.trim().to_string())
        .unwrap_or_default()
}

fn inject_thinking(payload: &mut RawJson, default_effort: &str) {
    let model = payload
        .get("model")
        .and_then(RawJson::as_str)
        .unwrap_or("")
        .to_string();
    if !is_deepseek_model(&model) {
        return;
    }
    let has_thinking_object = matches!(payload.get("thinking"), Some(RawJson::Object(_)));
    if !has_thinking_object {
        payload.insert(
            "thinking",
            obj(vec![("type", str_value("enabled"))]),
        );
        ensure_deepseek_effort(payload, default_effort);
        return;
    }
    let thinking_type = payload
        .get("thinking")
        .and_then(|thinking| thinking.get("type"))
        .and_then(RawJson::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    match thinking_type.as_str() {
        "disabled" => {
            payload.remove("reasoning_effort");
            payload.remove("reasoningEffort");
        }
        "enabled" => ensure_deepseek_effort(payload, default_effort),
        _ => {
            if let Some(thinking) = payload.get_mut("thinking") {
                thinking.insert("type", str_value("enabled"));
            }
            ensure_deepseek_effort(payload, default_effort);
        }
    }
}

fn ensure_deepseek_effort(payload: &mut RawJson, default_effort: &str) {
    if payload.contains_key("reasoning_effort") || payload.contains_key("reasoningEffort") {
        return;
    }
    let trimmed = default_effort.trim();
    let effort = if trimmed.is_empty() {
        DEFAULT_DEEPSEEK_EFFORT
    } else {
        trimmed
    };
    payload.insert("reasoning_effort", str_value(effort));
}

fn effort_rank(effort: &str) -> i32 {
    match effort {
        "off" => 0,
        "minimal" => 1,
        "low" => 2,
        "medium" => 3,
        "high" => 4,
        "xhigh" => 5,
        "max" => 6,
        _ => 0,
    }
}

fn normalize_reasoning_effort(payload: &mut RawJson, supported: &[String]) {
    if supported.is_empty() {
        return;
    }
    for key in ["reasoning_effort", "reasoningEffort"] {
        let Some(raw) = payload.get(key).and_then(RawJson::as_str) else {
            continue;
        };
        let requested = raw.trim().to_lowercase();
        if requested.is_empty() {
            continue;
        }
        if supported.iter().any(|item| item == &requested) {
            continue;
        }
        let nearest = nearest_effort(supported, effort_rank(&requested));
        payload.insert(key, str_value(nearest));
    }
}

fn nearest_effort(supported: &[String], requested_rank: i32) -> String {
    let mut lowest: Option<&String> = None;
    let mut lowest_rank = i32::MAX;
    let mut nearest: Option<&String> = None;
    let mut nearest_rank = -1;
    for item in supported {
        let rank = match item.as_str() {
            "off" => Some(0),
            "minimal" => Some(1),
            "low" => Some(2),
            "medium" => Some(3),
            "high" => Some(4),
            "xhigh" => Some(5),
            "max" => Some(6),
            _ => None,
        };
        let Some(rank) = rank else {
            continue;
        };
        if rank < lowest_rank {
            lowest_rank = rank;
            lowest = Some(item);
        }
        if rank <= requested_rank && rank > nearest_rank {
            nearest_rank = rank;
            nearest = Some(item);
        }
    }
    if let Some(item) = nearest {
        return item.clone();
    }
    if let Some(item) = lowest {
        return item.clone();
    }
    supported[0].clone()
}

fn reasoning_gate_open(payload: &RawJson) -> bool {
    if matches!(payload.get("thinking"), Some(RawJson::Object(_))) {
        let enabled = payload
            .get("thinking")
            .and_then(|thinking| thinking.get("type"))
            .and_then(RawJson::as_str)
            .is_some_and(|thinking_type| thinking_type.trim().eq_ignore_ascii_case("enabled"));
        if enabled {
            return true;
        }
    }
    let Some(messages) = payload.get("messages").and_then(RawJson::as_array) else {
        return false;
    };
    for message in messages {
        if message.as_object().is_none() {
            continue;
        }
        if message
            .get("reasoning")
            .and_then(RawJson::as_str)
            .is_some_and(|reasoning| !reasoning.trim().is_empty())
        {
            return true;
        }
        if message.contains_key("reasoning_content") {
            return true;
        }
    }
    false
}

fn inject_reasoning_summary(payload: &mut RawJson) {
    if payload.contains_key("reasoning_summary") {
        return;
    }
    if !reasoning_gate_open(payload) {
        return;
    }
    payload.insert("reasoning_summary", str_value("auto"));
}

fn backfill_reasoning_content(payload: &mut RawJson) {
    if !reasoning_gate_open(payload) {
        return;
    }
    let Some(RawJson::Array(messages)) = payload.get_mut("messages") else {
        return;
    };
    for message in messages.iter_mut() {
        if message.as_object().is_none() {
            continue;
        }
        let is_assistant = message
            .get("role")
            .and_then(RawJson::as_str)
            .is_some_and(|role| role.trim().eq_ignore_ascii_case("assistant"));
        if !is_assistant {
            continue;
        }
        if !matches!(message.get("reasoning_content"), Some(RawJson::String(_))) {
            let value = match message.get("reasoning") {
                Some(RawJson::String(reasoning)) => reasoning.clone(),
                _ => String::new(),
            };
            message.insert("reasoning_content", RawJson::String(value));
        }
        let reasoning_empty = message
            .get("reasoning")
            .and_then(RawJson::as_str)
            .map(|reasoning| reasoning.trim().is_empty())
            .unwrap_or(true);
        if reasoning_empty {
            let filled = match message.get("reasoning_content") {
                Some(RawJson::String(content)) if !content.trim().is_empty() => {
                    Some(content.clone())
                }
                _ => None,
            };
            match filled {
                Some(content) => {
                    message.insert("reasoning", RawJson::String(content));
                }
                None => {
                    message.insert("reasoning", str_value(" "));
                }
            }
        }
    }
}

fn ensure_console_system(payload: &mut RawJson) {
    let Some(messages) = payload.get("messages").and_then(RawJson::as_array) else {
        return;
    };
    if messages.is_empty() {
        return;
    }
    let first_is_system = messages[0]
        .get("role")
        .and_then(RawJson::as_str)
        .is_some_and(|role| role.trim().eq_ignore_ascii_case("system"));
    if first_is_system {
        return;
    }
    let mut next = Vec::with_capacity(messages.len() + 1);
    next.push(obj(vec![
        ("role", str_value("system")),
        ("content", str_value("You are a helpful assistant.")),
    ]));
    next.extend_from_slice(messages);
    payload.insert("messages", RawJson::Array(next));
}

// ==================== 错误分类 ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkbuddyFailureKind {
    None,
    ModelUnavailable,
    ChannelRejected,
    HardCredit,
    SessionInvalid,
    AccountFault,
    SoftRate,
    PromptTooLong,
    NotFound,
    Server,
    Waf,
    ImageInvalid,
    ContentBlocked,
    BadParams,
    Client,
    /// 上游在流内返回了非积分类的 error 帧（仅非流式聚合时出现）。
    StreamError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkbuddyFailure {
    pub kind: WorkbuddyFailureKind,
    pub status: u16,
    pub message: String,
    pub code: Option<String>,
}

impl WorkbuddyFailure {
    fn new(kind: WorkbuddyFailureKind, status: u16, message: impl Into<String>) -> Self {
        Self {
            kind,
            status,
            message: message.into(),
            code: None,
        }
    }
}

const HARD_MARKERS: &[&str] = &[
    "insufficient credit",
    "no credit",
    "credit exhausted",
    "credits exhausted",
    "out of credit",
    "quota exceeded",
    "quota exhaust",
    "payment required",
    "credit not enough",
    "not enough credit",
    "积分不足",
    "额度不足",
    "余额不足",
    "积分用完",
    "额度用尽",
    "没有积分",
];
const SOFT_RATE_MARKERS: &[&str] = &[
    "rate limit",
    "rate-limiting",
    "rate-limited",
    "too many requests",
    "too many",
    "usage limit",
    "请求过于频繁",
    "限流",
];
const SESSION_DEAD_MARKERS: &[&str] = &["offline user session not found", "12153"];
const ACCOUNT_FAULT_MARKERS: &[&str] = &[
    "request illegal",
    "trial not activated",
    "trial version is not yet activated",
];
const CONTENT_BLOCKED_MARKERS: &[&str] = &["blocked by security policy"];
const CHANNEL_REJECTED_MARKERS: &[&str] = &["unapproved channel", "illegal api invocation"];
const INVALID_IMAGE_MARKERS: &[&str] = &[
    "invalid image_url content",
    "invalid_image_data",
    "replace the image",
];
const PROMPT_TOO_LONG_MARKERS: &[&str] = &[
    "\"code\":11115",
    "\"code\": 11115",
    "\"code\":\"11115\"",
    "prompt is too long",
];

fn contains_any(text: &str, markers: &[&str]) -> bool {
    markers.iter().any(|marker| text.contains(marker))
}

fn code_marker(lower: &str, code: &str) -> bool {
    lower.contains(&format!("\"code\":{code}"))
        || lower.contains(&format!("\"code\": {code}"))
        || lower.contains(&format!("\"code\":\"{code}\""))
        || lower.contains(&format!("\"code\": \"{code}\""))
        || lower.contains(&format!("code={code}"))
}

fn scalar_to_string(value: &RawJson) -> Option<String> {
    match value {
        RawJson::String(text) => Some(text.clone()),
        RawJson::Number(raw) => Some(raw.clone()),
        RawJson::Bool(true) => Some("true".to_string()),
        RawJson::Bool(false) => Some("false".to_string()),
        RawJson::Null => Some("<nil>".to_string()),
        _ => None,
    }
}

fn object_has_model_block(fields: &RawJson) -> bool {
    if fields.as_object().is_none() {
        return false;
    }
    for key in ["code", "errCode", "error_code"] {
        if let Some(value) = fields.get(key) {
            if scalar_to_string(value).as_deref() == Some("11102") {
                return true;
            }
        }
    }
    for key in ["msg", "message"] {
        if let Some(value) = fields.get(key).and_then(RawJson::as_str) {
            if value.to_lowercase().contains("service info not found") {
                return true;
            }
        }
    }
    false
}

fn is_model_blocked(status: u16, body: &str) -> bool {
    if status != 400 && status != 404 {
        return false;
    }
    if !body.contains("11102") && !body.contains("service info not found") {
        return false;
    }
    let Some(fields) = RawJson::parse(body.as_bytes()) else {
        return false;
    };
    if fields.as_object().is_none() {
        return false;
    }
    if object_has_model_block(&fields) {
        return true;
    }
    if let Some(nested) = fields.get("error") {
        if nested.as_object().is_some() && object_has_model_block(nested) {
            return true;
        }
    }
    false
}

fn scan_business_code(value: &RawJson, want: &str) -> bool {
    match value {
        RawJson::Object(entries) => {
            if let Some(code) = value.get("code") {
                if scalar_to_string(code).as_deref() == Some(want) {
                    return true;
                }
            }
            entries
                .iter()
                .any(|(_, nested)| scan_business_code(nested, want))
        }
        RawJson::Array(items) => items.iter().any(|item| scan_business_code(item, want)),
        _ => false,
    }
}

fn has_business_code(body: &str, want: &str) -> bool {
    let Some(payload) = RawJson::parse(body.as_bytes()) else {
        return false;
    };
    scan_business_code(&payload, want)
}

fn truncate_text(value: &str, limit: usize) -> String {
    let trimmed = value.trim();
    if limit == 0 || trimmed.len() <= limit {
        return trimmed.to_string();
    }
    let mut end = limit.min(trimmed.len());
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

fn localized_text(tips: Option<&RawJson>, msg: Option<&RawJson>) -> String {
    for source in [tips, msg] {
        let Some(source) = source else {
            continue;
        };
        for key in ["zh", "en", "zh-hant"] {
            if let Some(text) = source.get(key).and_then(RawJson::as_str) {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
    }
    String::new()
}

/// 把 11128 渠道校验失败的正文折叠成一条可读消息。
pub fn channel_rejected_message(body: &str) -> String {
    let mut text = String::new();
    let mut request_id = String::new();
    if let Some(payload) = RawJson::parse(body.as_bytes()) {
        if payload.as_object().is_some() {
            text = payload
                .get("msg")
                .and_then(RawJson::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            request_id = payload
                .get("requestId")
                .and_then(RawJson::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let hint = localized_text(payload.get("displayTips"), payload.get("displayMsg"));
            if !hint.is_empty() {
                if !text.is_empty() {
                    text.push_str(" — ");
                }
                text.push_str(&hint);
            }
        }
    }
    if text.is_empty() {
        text = truncate_text(body, 512);
    }
    if text.is_empty() {
        text = "channel verification failed".to_string();
    }
    let mut trace = "code=11128".to_string();
    if !request_id.is_empty() {
        trace.push_str(" requestId=");
        trace.push_str(&request_id);
    }
    format!("{text} ({trace})")
}

/// 判断 403 是否为上游 WAF 拦截：没有业务信封标记。
pub fn is_waf_blocked(status: u16, body: &str) -> bool {
    status == 403 && !body.contains("\"code\":") && !body.contains("\"msg\":")
}

/// 按固定顺序分类上游错误。
pub fn classify(status: u16, body: &str) -> WorkbuddyFailure {
    let lower = body.to_lowercase();

    if is_model_blocked(status, body) {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::ModelUnavailable, status, body);
    }
    if code_marker(&lower, "11128") || contains_any(&lower, CHANNEL_REJECTED_MARKERS) {
        let mut failure = WorkbuddyFailure::new(
            WorkbuddyFailureKind::ChannelRejected,
            400,
            channel_rejected_message(body),
        );
        failure.code = Some("11128".to_string());
        return failure;
    }
    if status == 402 {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::HardCredit, status, body);
    }
    if contains_any(&lower, SESSION_DEAD_MARKERS) {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::SessionInvalid, status, body);
    }
    if contains_any(&lower, ACCOUNT_FAULT_MARKERS) {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::AccountFault, status, body);
    }
    if status == 429 && has_business_code(body, "14018") {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::HardCredit, status, body);
    }
    if status == 429 {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::SoftRate, status, body);
    }
    if contains_any(&lower, HARD_MARKERS) {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::HardCredit, status, body);
    }
    if contains_any(&lower, SOFT_RATE_MARKERS) {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::SoftRate, status, body);
    }
    if matches!(status, 400 | 404 | 413) && contains_any(body, PROMPT_TOO_LONG_MARKERS) {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::PromptTooLong, status, body);
    }
    if status == 404 {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::NotFound, status, body);
    }
    if status >= 500 {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::Server, status, body);
    }
    if is_waf_blocked(status, body) {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::Waf, status, body);
    }
    if status == 400
        && (code_marker(&lower, "11135") || contains_any(&lower, INVALID_IMAGE_MARKERS))
    {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::ImageInvalid, status, body);
    }
    if status >= 400 && contains_any(&lower, CONTENT_BLOCKED_MARKERS) {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::ContentBlocked, status, body);
    }
    if status >= 400
        && (lower.contains("unmarshal chat params failed") || body.contains("\"code\":11101"))
    {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::BadParams, status, body);
    }
    if status >= 400 {
        return WorkbuddyFailure::new(WorkbuddyFailureKind::Client, status, body);
    }
    WorkbuddyFailure::new(WorkbuddyFailureKind::None, status, body)
}

/// 流内 error 帧是否表示积分耗尽（14018 且按 429 分类为 HardCredit）。
pub fn credit_stream_error(payload: &str) -> Option<WorkbuddyFailure> {
    if !payload.contains("14018") {
        return None;
    }
    let failure = classify(429, payload);
    if failure.kind == WorkbuddyFailureKind::HardCredit {
        Some(failure)
    } else {
        None
    }
}

/// 帧是否为顶层带非 null `error` 的错误帧。
pub fn is_error_frame(payload: &str) -> bool {
    let Some(value) = RawJson::parse(payload.as_bytes()) else {
        return false;
    };
    value
        .get("error")
        .is_some_and(|error| !matches!(error, RawJson::Null))
}

// ==================== SSE 流式白名单重建 ====================

#[derive(Debug, Clone, Default)]
struct FunctionOut {
    name: String,
    arguments: Option<RawJson>,
}

#[derive(Debug, Clone, Default)]
struct ToolCallOut {
    index: i64,
    id: String,
    call_type: String,
    function: Option<FunctionOut>,
}

#[derive(Debug, Clone, Default)]
struct DeltaOut {
    role: Option<RawJson>,
    content: Option<RawJson>,
    reasoning_content: Option<RawJson>,
    refusal: Option<RawJson>,
    tool_calls: Vec<ToolCallOut>,
    function_call: Option<RawJson>,
}

#[derive(Debug, Clone, Default)]
struct ChoiceOut {
    index: i64,
    delta: Option<DeltaOut>,
    finish_reason: Option<RawJson>,
}

#[derive(Debug, Clone, Default)]
struct FrameOut {
    id: String,
    object: String,
    created: i64,
    model: String,
    system_fingerprint: String,
    service_tier: String,
    choices: Vec<ChoiceOut>,
    usage: Option<RawJson>,
}

fn string_or_null(value: &RawJson) -> Option<String> {
    match value {
        RawJson::Null => Some(String::new()),
        RawJson::String(text) => Some(text.clone()),
        _ => None,
    }
}

fn int_or_null(value: &RawJson) -> Option<i64> {
    match value {
        RawJson::Null => Some(0),
        RawJson::Number(raw) => raw.parse::<i64>().ok(),
        _ => None,
    }
}

fn decode_function(value: &RawJson) -> Option<FunctionOut> {
    match value {
        RawJson::Null => Some(FunctionOut::default()),
        RawJson::Object(_) => {
            let mut function = FunctionOut::default();
            if let Some(name) = value.get("name") {
                function.name = string_or_null(name)?;
            }
            if let Some(arguments) = value.get("arguments") {
                function.arguments = Some(arguments.clone());
            }
            Some(function)
        }
        _ => None,
    }
}

fn decode_tool_call(value: &RawJson) -> Option<ToolCallOut> {
    match value {
        RawJson::Null => Some(ToolCallOut::default()),
        RawJson::Object(_) => {
            let mut call = ToolCallOut::default();
            if let Some(index) = value.get("index") {
                call.index = int_or_null(index)?;
            }
            if let Some(id) = value.get("id") {
                call.id = string_or_null(id)?;
            }
            if let Some(call_type) = value.get("type") {
                call.call_type = string_or_null(call_type)?;
            }
            if let Some(function) = value.get("function") {
                call.function = match function {
                    RawJson::Null => None,
                    _ => Some(decode_function(function)?),
                };
            }
            Some(call)
        }
        _ => None,
    }
}

fn decode_delta(value: &RawJson) -> Option<DeltaOut> {
    match value {
        RawJson::Null => Some(DeltaOut::default()),
        RawJson::Object(_) => {
            let mut delta = DeltaOut::default();
            if let Some(role) = value.get("role") {
                delta.role = Some(role.clone());
            }
            if let Some(content) = value.get("content") {
                delta.content = Some(content.clone());
            }
            if let Some(reasoning) = value.get("reasoning_content") {
                delta.reasoning_content = Some(reasoning.clone());
            }
            if let Some(refusal) = value.get("refusal") {
                delta.refusal = Some(refusal.clone());
            }
            if let Some(function_call) = value.get("function_call") {
                delta.function_call = Some(function_call.clone());
            }
            if let Some(tool_calls) = value.get("tool_calls") {
                match tool_calls {
                    RawJson::Null => {}
                    RawJson::Array(items) => {
                        for item in items {
                            delta.tool_calls.push(decode_tool_call(item)?);
                        }
                    }
                    _ => return None,
                }
            }
            Some(delta)
        }
        _ => None,
    }
}

fn decode_choice(value: &RawJson) -> Option<ChoiceOut> {
    match value {
        RawJson::Null => Some(ChoiceOut::default()),
        RawJson::Object(_) => {
            let mut choice = ChoiceOut::default();
            if let Some(index) = value.get("index") {
                choice.index = int_or_null(index)?;
            }
            if let Some(delta) = value.get("delta") {
                choice.delta = match delta {
                    RawJson::Null => None,
                    _ => Some(decode_delta(delta)?),
                };
            }
            if let Some(finish_reason) = value.get("finish_reason") {
                choice.finish_reason = Some(finish_reason.clone());
            }
            Some(choice)
        }
        _ => None,
    }
}

fn decode_stream_frame(payload: &str) -> Option<FrameOut> {
    let value = RawJson::parse(payload.as_bytes())?;
    if matches!(value, RawJson::Null) {
        return Some(FrameOut::default());
    }
    if value.as_object().is_none() {
        return None;
    }
    let mut frame = FrameOut::default();
    for (key, field) in value.as_object()? {
        match key.as_str() {
            "id" => frame.id = string_or_null(field)?,
            "object" => frame.object = string_or_null(field)?,
            "created" => frame.created = int_or_null(field)?,
            "model" => frame.model = string_or_null(field)?,
            "system_fingerprint" => frame.system_fingerprint = string_or_null(field)?,
            "service_tier" => frame.service_tier = string_or_null(field)?,
            "choices" => {
                frame.choices = match field {
                    RawJson::Null => Vec::new(),
                    RawJson::Array(items) => {
                        let mut choices = Vec::with_capacity(items.len());
                        for item in items {
                            choices.push(decode_choice(item)?);
                        }
                        choices
                    }
                    _ => return None,
                };
            }
            "usage" => {
                frame.usage = match field {
                    RawJson::Null => None,
                    other => Some(other.clone()),
                };
            }
            _ => {}
        }
    }
    if frame.object.is_empty() {
        frame.object = "chat.completion.chunk".to_string();
    }
    for choice in &mut frame.choices {
        let normalized = match &choice.finish_reason {
            None => None,
            Some(RawJson::Null) => None,
            Some(RawJson::String(text)) if text.is_empty() => None,
            Some(other) => Some(other.clone()),
        };
        choice.finish_reason = normalized;
        if let Some(delta) = &mut choice.delta {
            let empty_function_call = match &delta.function_call {
                None => true,
                Some(RawJson::Null) => true,
                Some(RawJson::Object(entries)) => entries.is_empty(),
                _ => false,
            };
            if empty_function_call {
                delta.function_call = None;
            }
        }
    }
    Some(frame)
}

fn strip_tool_call_names(frame: &mut FrameOut, seen: &mut HashSet<i64>) {
    for choice in &mut frame.choices {
        let Some(delta) = &mut choice.delta else {
            continue;
        };
        for call in &mut delta.tool_calls {
            let Some(function) = &mut call.function else {
                continue;
            };
            if seen.contains(&call.index) {
                function.name.clear();
                continue;
            }
            if !function.name.is_empty() {
                seen.insert(call.index);
            }
        }
    }
}

fn encode_function(function: &FunctionOut) -> RawJson {
    let mut entries: Vec<(String, RawJson)> = Vec::new();
    if !function.name.is_empty() {
        entries.push(("name".to_string(), str_value(&function.name)));
    }
    if let Some(arguments) = &function.arguments {
        entries.push(("arguments".to_string(), arguments.clone()));
    }
    RawJson::Object(entries)
}

fn encode_tool_call(call: &ToolCallOut) -> RawJson {
    let mut entries: Vec<(String, RawJson)> = Vec::new();
    entries.push(("index".to_string(), RawJson::Number(call.index.to_string())));
    if !call.id.is_empty() {
        entries.push(("id".to_string(), str_value(&call.id)));
    }
    if !call.call_type.is_empty() {
        entries.push(("type".to_string(), str_value(&call.call_type)));
    }
    if let Some(function) = &call.function {
        entries.push(("function".to_string(), encode_function(function)));
    }
    RawJson::Object(entries)
}

fn encode_delta(delta: &DeltaOut) -> RawJson {
    let mut entries: Vec<(String, RawJson)> = Vec::new();
    if let Some(role) = &delta.role {
        entries.push(("role".to_string(), role.clone()));
    }
    if let Some(content) = &delta.content {
        entries.push(("content".to_string(), content.clone()));
    }
    if let Some(reasoning) = &delta.reasoning_content {
        entries.push(("reasoning_content".to_string(), reasoning.clone()));
    }
    if let Some(refusal) = &delta.refusal {
        entries.push(("refusal".to_string(), refusal.clone()));
    }
    if !delta.tool_calls.is_empty() {
        entries.push((
            "tool_calls".to_string(),
            RawJson::Array(delta.tool_calls.iter().map(encode_tool_call).collect()),
        ));
    }
    if let Some(function_call) = &delta.function_call {
        entries.push(("function_call".to_string(), function_call.clone()));
    }
    RawJson::Object(entries)
}

fn encode_frame(frame: &FrameOut) -> String {
    let mut entries: Vec<(String, RawJson)> = Vec::new();
    entries.push(("id".to_string(), str_value(&frame.id)));
    entries.push(("object".to_string(), str_value(&frame.object)));
    if frame.created != 0 {
        entries.push((
            "created".to_string(),
            RawJson::Number(frame.created.to_string()),
        ));
    }
    if !frame.model.is_empty() {
        entries.push(("model".to_string(), str_value(&frame.model)));
    }
    if !frame.system_fingerprint.is_empty() {
        entries.push((
            "system_fingerprint".to_string(),
            str_value(&frame.system_fingerprint),
        ));
    }
    if !frame.service_tier.is_empty() {
        entries.push(("service_tier".to_string(), str_value(&frame.service_tier)));
    }
    let choices = frame
        .choices
        .iter()
        .map(|choice| {
            let mut choice_entries: Vec<(String, RawJson)> = Vec::new();
            choice_entries.push((
                "index".to_string(),
                RawJson::Number(choice.index.to_string()),
            ));
            if let Some(delta) = &choice.delta {
                choice_entries.push(("delta".to_string(), encode_delta(delta)));
            }
            choice_entries.push((
                "finish_reason".to_string(),
                choice
                    .finish_reason
                    .clone()
                    .unwrap_or(RawJson::Null),
            ));
            RawJson::Object(choice_entries)
        })
        .collect();
    entries.push(("choices".to_string(), RawJson::Array(choices)));
    entries.push((
        "usage".to_string(),
        frame.usage.clone().unwrap_or(RawJson::Null),
    ));
    RawJson::Object(entries).encode()
}

/// 流式重建过程中收到的可下发动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamLineAction {
    /// 向下游输出一行（调用方补 `\n`；data 行后补空行）。
    Emit(String),
    /// 跳过（空行、注释行）。
    Skip,
    /// 收到 `[DONE]`：调用方输出 `data: [DONE]` 并停止继续读取。
    Done,
    /// 上游流内出现调度级错误（14018 积分耗尽）。
    Fail(WorkbuddyFailure),
}

/// 有状态的 SSE 行归一器。同一轮请求（含 401 重试）可复用同一个 meta，
/// 但每次重发应创建新的归一器。
#[derive(Debug, Default)]
pub struct StreamNormalizeState {
    first_id: String,
    seen_tool_names: HashSet<i64>,
    stopped: bool,
    pub frames: usize,
    pub saw_any: bool,
    pub saw_done: bool,
    pub usage: Option<RawJson>,
    pub model: String,
    pub credit: Option<f64>,
    pub finish_reason: String,
}

impl StreamNormalizeState {
    pub fn new() -> Self {
        Self::default()
    }

    /// 处理上游 SSE 的一行（不含行尾 `\n`）。
    pub fn process_line(&mut self, raw_line: &str) -> StreamLineAction {
        if self.stopped {
            return StreamLineAction::Skip;
        }
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return StreamLineAction::Skip;
        }
        if trimmed.starts_with(':') {
            return StreamLineAction::Skip;
        }
        if !trimmed.starts_with("data:") {
            return StreamLineAction::Emit(line.to_string());
        }
        let payload = trimmed.strip_prefix("data:").unwrap_or("").trim();
        if payload == "[DONE]" {
            self.saw_done = true;
            self.stopped = true;
            return StreamLineAction::Done;
        }
        if payload.is_empty() {
            return StreamLineAction::Skip;
        }
        if payload.contains("\"error\"") && is_error_frame(payload) {
            if let Some(failure) = credit_stream_error(payload) {
                return StreamLineAction::Fail(failure);
            }
            self.frames += 1;
            self.saw_any = true;
            return StreamLineAction::Emit(format!("data: {payload}"));
        }
        let Some(mut frame) = decode_stream_frame(payload) else {
            self.frames += 1;
            self.saw_any = true;
            return StreamLineAction::Emit(format!("data: {payload}"));
        };
        strip_tool_call_names(&mut frame, &mut self.seen_tool_names);
        if !frame.id.trim().is_empty() {
            if self.first_id.is_empty() {
                self.first_id = frame.id.clone();
            }
        } else if !self.first_id.is_empty() {
            frame.id = self.first_id.clone();
        } else {
            frame.id = DEFAULT_STREAM_FRAME_ID.to_string();
        }
        self.collect_stats(&frame);
        self.frames += 1;
        self.saw_any = true;
        StreamLineAction::Emit(format!("data: {}", encode_frame(&frame)))
    }

    fn collect_stats(&mut self, frame: &FrameOut) {
        if let Some(usage) = &frame.usage {
            if !usage.is_null() {
                if let Some(entries) = usage.as_object() {
                    if !entries.is_empty() {
                        self.usage = Some(usage.clone());
                        if let Some(credit) = usage.get("credit").and_then(to_float64) {
                            self.credit = Some(credit);
                        }
                    }
                }
            }
        }
        if !frame.model.trim().is_empty() {
            self.model = frame.model.clone();
        }
        if let Some(choice) = frame.choices.first() {
            if let Some(RawJson::String(reason)) = &choice.finish_reason {
                if !reason.trim().is_empty() {
                    self.finish_reason = reason.clone();
                }
            }
        }
    }

    /// 上游读取结束后的空流检查。
    pub fn finish(&self) -> Result<(), WorkbuddyFailure> {
        if self.saw_any {
            Ok(())
        } else {
            Err(empty_stream_failure())
        }
    }
}

pub fn empty_stream_failure() -> WorkbuddyFailure {
    WorkbuddyFailure::new(
        WorkbuddyFailureKind::Server,
        502,
        format!("{EMPTY_STREAM_MESSAGE} (upstream_parse)"),
    )
}

fn to_float64(value: &RawJson) -> Option<f64> {
    match value {
        RawJson::Number(raw) => raw.parse::<f64>().ok(),
        _ => None,
    }
}

// ==================== 非流式聚合 ====================

fn float_from_any(value: Option<&RawJson>) -> f64 {
    match value {
        Some(RawJson::Number(raw)) => raw.parse::<f64>().unwrap_or(0.0),
        Some(RawJson::String(text)) => text.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn int_from_any(value: Option<&RawJson>) -> i64 {
    float_from_any(value) as i64
}

fn append_content(builder: &mut String, value: Option<&RawJson>) {
    if let Some(RawJson::String(text)) = value {
        if !text.is_empty() {
            builder.push_str(text);
        }
    }
}

fn merge_tool_call_fields(target: &mut RawJson, incoming: &RawJson) {
    if let Some(id) = incoming.get("id").and_then(RawJson::as_str) {
        if !id.trim().is_empty() {
            target.insert("id", str_value(id));
        }
    }
    if let Some(call_type) = incoming.get("type").and_then(RawJson::as_str) {
        if !call_type.trim().is_empty() {
            target.insert("type", str_value(call_type));
        }
    }
    let Some(incoming_function) = incoming.get("function") else {
        return;
    };
    if incoming_function.as_object().is_none() {
        return;
    }
    if target.get("function").and_then(RawJson::as_object).is_none() {
        target.insert("function", RawJson::Object(Vec::new()));
    }
    let Some(target_function) = target.get_mut("function") else {
        return;
    };
    if let Some(name) = incoming_function.get("name").and_then(RawJson::as_str) {
        if !name.trim().is_empty() {
            target_function.insert("name", str_value(name));
        }
    }
    if let Some(arguments) = incoming_function
        .get("arguments")
        .and_then(RawJson::as_str)
    {
        if !arguments.is_empty() {
            let previous = target_function
                .get("arguments")
                .and_then(RawJson::as_str)
                .unwrap_or("")
                .to_string();
            target_function.insert(
                "arguments",
                RawJson::String(format!("{previous}{arguments}")),
            );
        }
    }
}

fn merge_tool_calls(existing: Vec<RawJson>, incoming: &[RawJson]) -> Vec<RawJson> {
    let mut by_index: HashMap<i64, RawJson> = HashMap::new();
    let mut order: Vec<i64> = Vec::new();
    for item in existing {
        if item.as_object().is_none() {
            continue;
        }
        let index = int_from_any(item.get("index"));
        by_index.insert(index, item);
        order.push(index);
    }
    let mut next_index = order.len() as i64;
    for item in incoming {
        if item.as_object().is_none() {
            continue;
        }
        let key = if let Some(index_value) = item.get("index") {
            int_from_any(Some(index_value))
        } else if let Some(last) = order.last() {
            *last
        } else {
            let fresh = next_index;
            next_index += 1;
            fresh
        };
        if !by_index.contains_key(&key) {
            by_index.insert(
                key,
                obj(vec![("index", RawJson::Number(key.to_string()))]),
            );
            order.push(key);
        }
        if let Some(target) = by_index.get_mut(&key) {
            merge_tool_call_fields(target, item);
        }
    }
    order
        .into_iter()
        .filter_map(|key| by_index.get(&key).cloned())
        .collect()
}

fn is_truncated_arguments(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    RawJson::parse(trimmed.as_bytes()).is_none()
}

fn drop_truncated_tool_calls(calls: Vec<RawJson>) -> Vec<RawJson> {
    let mut out = Vec::with_capacity(calls.len());
    for call in calls {
        if call.as_object().is_none() {
            out.push(call);
            continue;
        }
        let Some(function) = call.get("function") else {
            out.push(call);
            continue;
        };
        if function.as_object().is_none() {
            out.push(call);
            continue;
        }
        let arguments = function
            .get("arguments")
            .and_then(RawJson::as_str)
            .unwrap_or("");
        if is_truncated_arguments(arguments) {
            continue;
        }
        out.push(call);
    }
    out
}

fn sort_tool_calls(mut calls: Vec<RawJson>) -> Vec<RawJson> {
    calls.sort_by_key(|call| int_from_any(call.get("index")));
    calls
}

fn ensure_usage_total(usage: &RawJson) -> RawJson {
    if usage.contains_key("total_tokens") {
        return usage.clone();
    }
    let prompt = usage.get("prompt_tokens").and_then(to_float64);
    let completion = usage.get("completion_tokens").and_then(to_float64);
    let (Some(prompt), Some(completion)) = (prompt, completion) else {
        return usage.clone();
    };
    let mut out = usage.clone();
    let total = (prompt + completion) as i64;
    out.insert("total_tokens", RawJson::Number(total.to_string()));
    out
}

/// 把上游强制流式的 SSE 响应聚合成一个非流式 `chat.completion` JSON。
pub fn aggregate_stream(body: &str) -> Result<String, WorkbuddyFailure> {
    let mut id = String::new();
    let mut model = String::new();
    let mut created: i64 = 0;
    let mut content = String::new();
    let mut reasoning = String::new();
    let mut tool_calls: Vec<RawJson> = Vec::new();
    let mut usage: Option<RawJson> = None;
    let mut finish_reason = String::new();
    let mut saw_done = false;
    let mut valid_events = 0usize;
    let mut got_content = false;

    for raw_line in body.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("data:") else {
            continue;
        };
        let payload = rest.trim();
        if payload == "[DONE]" {
            saw_done = true;
            break;
        }
        if payload.is_empty() {
            continue;
        }
        let Some(frame) = RawJson::parse(payload.as_bytes()) else {
            continue;
        };
        if !matches!(frame, RawJson::Null) && frame.as_object().is_none() {
            continue;
        }
        if is_error_frame(payload) {
            if let Some(failure) = credit_stream_error(payload) {
                return Err(failure);
            }
            return Err(WorkbuddyFailure::new(
                WorkbuddyFailureKind::StreamError,
                502,
                format!("upstream error: {}", truncate_text(payload, 512)),
            ));
        }
        valid_events += 1;

        if id.is_empty() {
            if let Some(value) = frame.get("id").and_then(RawJson::as_str) {
                if !value.trim().is_empty() {
                    id = value.to_string();
                }
            }
        }
        if let Some(value) = frame.get("model").and_then(RawJson::as_str) {
            if !value.trim().is_empty() {
                model = value.to_string();
            }
        }
        if let Some(value) = frame.get("created").and_then(to_float64) {
            created = value as i64;
        }
        if let Some(payload_usage) = frame.get("usage") {
            if let Some(entries) = payload_usage.as_object() {
                if !entries.is_empty() {
                    usage = Some(payload_usage.clone());
                }
            }
        }
        let Some(choices) = frame.get("choices").and_then(RawJson::as_array) else {
            continue;
        };
        let Some(choice) = choices.first() else {
            continue;
        };
        if choice.as_object().is_none() {
            continue;
        }
        if let Some(reason) = choice.get("finish_reason").and_then(RawJson::as_str) {
            if !reason.trim().is_empty() {
                finish_reason = reason.to_string();
            }
        }
        if let Some(delta) = choice.get("delta") {
            if delta.as_object().is_some() {
                append_content(&mut content, delta.get("content"));
                append_content(&mut reasoning, delta.get("reasoning_content"));
                if let Some(calls) = delta.get("tool_calls").and_then(RawJson::as_array) {
                    if !calls.is_empty() {
                        tool_calls = merge_tool_calls(std::mem::take(&mut tool_calls), calls);
                        got_content = true;
                    }
                }
            }
        }
        if !got_content {
            if let Some(message) = choice.get("message") {
                if message.as_object().is_some() {
                    if let Some(text) = message.get("content").and_then(RawJson::as_str) {
                        if !text.is_empty() {
                            content.push_str(text);
                        }
                    }
                    if let Some(text) = message.get("reasoning_content").and_then(RawJson::as_str)
                    {
                        if !text.is_empty() {
                            reasoning.push_str(text);
                        }
                    }
                }
            }
        }
        if !content.is_empty() {
            got_content = true;
        }
    }

    if valid_events == 0 {
        return Err(empty_stream_failure());
    }
    if id.is_empty() {
        id = format!("chatcmpl-{}", now_unix_nanos());
    }
    if created == 0 {
        created = now_unix_secs();
    }
    let mut message_entries: Vec<(String, RawJson)> = Vec::new();
    message_entries.push(("role".to_string(), str_value("assistant")));
    message_entries.push(("content".to_string(), RawJson::String(content)));
    if !reasoning.is_empty() {
        message_entries.push((
            "reasoning_content".to_string(),
            RawJson::String(reasoning),
        ));
    }
    if !tool_calls.is_empty() {
        if finish_reason == "length" || !saw_done {
            tool_calls = drop_truncated_tool_calls(tool_calls);
        }
        if !tool_calls.is_empty() {
            message_entries.push((
                "tool_calls".to_string(),
                RawJson::Array(sort_tool_calls(tool_calls)),
            ));
        }
    }
    if finish_reason.trim().is_empty() {
        finish_reason = "stop".to_string();
    }

    let mut response_entries: Vec<(String, RawJson)> = Vec::new();
    response_entries.push(("id".to_string(), RawJson::String(id)));
    response_entries.push(("object".to_string(), str_value("chat.completion")));
    response_entries.push((
        "created".to_string(),
        RawJson::Number(created.to_string()),
    ));
    response_entries.push(("model".to_string(), RawJson::String(model)));
    response_entries.push((
        "choices".to_string(),
        RawJson::Array(vec![RawJson::Object(vec![
            ("index".to_string(), RawJson::Number("0".to_string())),
            ("message".to_string(), RawJson::Object(message_entries)),
            ("finish_reason".to_string(), RawJson::String(finish_reason)),
        ])]),
    ));
    if let Some(usage) = usage {
        response_entries.push(("usage".to_string(), ensure_usage_total(&usage)));
    }
    Ok(RawJson::Object(response_entries).encode())
}
