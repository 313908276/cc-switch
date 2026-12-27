//! WorkBuddy 国内版 / 国际版 OAuth 托管账号。
//!
//! 两个区域各自持有独立管理器、存储文件与刷新锁；账号 ID 只在本区域内唯一，
//! 因此同一个 UID 在国内版和国际版之间互不影响。

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicI64, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::Duration,
};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

pub use crate::provider_kind::{WORKBUDDY_CN_OAUTH_PROVIDER, WORKBUDDY_GLOBAL_OAUTH_PROVIDER};

const LOGIN_TTL_SECS: u64 = 15 * 60;
const LOGIN_POLL_INTERVAL_MS: i64 = 2_000;
const API_TIMEOUT_SECS: u64 = 30;
const MAX_API_BODY_BYTES: usize = 1024 * 1024;
const TOKEN_REFRESH_BUFFER_SECS: i64 = 120;
const MAX_REFRESH_EXPIRES_IN: i64 = 10 * 365 * 24 * 60 * 60;
const LOGIN_UA: &str = "CLI/2.63.2 CodeBuddy/2.63.2";
const CODEBUDDY_IDE_UA: &str = "CodeBuddyIDE/4.12.0 CodeBuddy/4.12.0";
const CODEBUDDY_CLI_UA: &str = "CLI/2.63.2 CodeBuddy/2.63.2";
const MAX_MODELS_BODY_BYTES: usize = 2 * 1024 * 1024;

const AUTH_STATE_PATH: &str = "/v2/plugin/auth/state";
const AUTH_TOKEN_PATH: &str = "/v2/plugin/auth/token";
const AUTH_ACCOUNT_PATH: &str = "/v2/plugin/login/account";
const AUTH_REFRESH_PATH: &str = "/v2/plugin/auth/token/refresh";
const CHECKIN_ACTIVITY_STATUS_PATH: &str = "/v2/billing/meter/checkin-activity-status";
const DAILY_CHECKIN_PATH_V2: &str = "/v2/billing/meter/daily-checkin";
const DAILY_CHECKIN_PATH_LEGACY: &str = "/billing/meter/daily-checkin";
const GROWTH_HEATMAP_PATH: &str = "/activity/growth/heatmap";
const REPORT_PATH: &str = "/v2/report";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkbuddyRegion {
    Cn,
    Global,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkbuddyEndpoints {
    pub chat_base: String,
    pub billing_base: String,
    pub origin: String,
    pub accept_language: String,
    pub platform_label: String,
    pub client_version: String,
    pub cli_version: String,
}

impl WorkbuddyEndpoints {
    pub fn for_region(region: WorkbuddyRegion) -> Self {
        match region {
            WorkbuddyRegion::Cn => Self {
                chat_base: "https://www.workbuddy.cn".to_string(),
                billing_base: "https://www.codebuddy.cn".to_string(),
                origin: "https://www.workbuddy.cn".to_string(),
                accept_language: "zh-CN".to_string(),
                platform_label: "WorkBuddy".to_string(),
                client_version: "5.8.3".to_string(),
                cli_version: "2.179.0".to_string(),
            },
            WorkbuddyRegion::Global => Self {
                chat_base: "https://www.workbuddy.ai".to_string(),
                billing_base: "https://www.workbuddy.ai".to_string(),
                origin: "https://www.workbuddy.ai".to_string(),
                accept_language: "en-US".to_string(),
                platform_label: "workbuddy-ai".to_string(),
                client_version: "5.8.4".to_string(),
                cli_version: "2.161.0".to_string(),
            },
        }
    }

    pub fn user_agent(&self) -> String {
        format!(
            "WorkBuddy/{} {}/{} CLI/{}",
            self.client_version, self.platform_label, self.client_version, self.cli_version
        )
    }
}

impl WorkbuddyRegion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cn => "cn",
            Self::Global => "global",
        }
    }

    pub const fn provider_type(self) -> &'static str {
        match self {
            Self::Cn => WORKBUDDY_CN_OAUTH_PROVIDER,
            Self::Global => WORKBUDDY_GLOBAL_OAUTH_PROVIDER,
        }
    }

    pub const fn vendor(self) -> &'static str {
        match self {
            Self::Cn => "workbuddycn",
            Self::Global => "workbuddyglobal",
        }
    }

    pub const fn storage_file_name(self) -> &'static str {
        match self {
            Self::Cn => "workbuddy_cn_oauth_auth.json",
            Self::Global => "workbuddy_global_oauth_auth.json",
        }
    }

    pub const fn machine_salt(self) -> &'static str {
        match self {
            Self::Cn => "workbuddy_cn_device_salt",
            Self::Global => "workbuddy_global_device_salt",
        }
    }

    pub const fn x_private_data(self) -> &'static str {
        match self {
            Self::Cn => "false",
            Self::Global => "true",
        }
    }

    pub const fn default_domain(self) -> &'static str {
        match self {
            Self::Cn => "www.codebuddy.cn",
            Self::Global => "www.workbuddy.ai",
        }
    }

    pub fn endpoints(self) -> WorkbuddyEndpoints {
        WorkbuddyEndpoints::for_region(self)
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Cn => "WorkBuddy 国内版",
            Self::Global => "WorkBuddy AI",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WorkbuddyOAuthError {
    #[error("WorkBuddy 上游错误: {message}")]
    Upstream { status: u16, message: String },
    #[error("{0}")]
    RefreshTokenInvalid(String),
    #[error("WorkBuddy 账号需要重新登录: {0}")]
    ReauthRequired(String),
    #[error("网络错误: {0}")]
    NetworkError(String),
    #[error("响应解析失败: {0}")]
    ParseError(String),
    #[error("本地存储读写失败: {0}")]
    IoError(String),
    #[error("WorkBuddy 账号不存在: {0}")]
    AccountNotFound(String),
    #[error("登录会话不存在或已结束，请重新发起登录")]
    LoginSessionNotFound,
    #[error("登录已过期，请重新发起登录")]
    LoginExpired,
    #[error("{0}")]
    InvalidLogin(String),
}

impl WorkbuddyOAuthError {
    fn invalid_refresh_default() -> Self {
        Self::RefreshTokenInvalid("WorkBuddy 刷新令牌已失效，请重新登录该账号".to_string())
    }
}

impl From<reqwest::Error> for WorkbuddyOAuthError {
    fn from(err: reqwest::Error) -> Self {
        Self::NetworkError(err.to_string())
    }
}

impl From<std::io::Error> for WorkbuddyOAuthError {
    fn from(err: std::io::Error) -> Self {
        Self::IoError(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorkbuddyAccountData {
    account_id: String,
    #[serde(default)]
    uid: String,
    #[serde(default)]
    nickname: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    enterprise_id: String,
    access_token: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    expires_at: i64,
    #[serde(default)]
    authenticated_at: i64,
    #[serde(default)]
    requires_reauth: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WorkbuddyOAuthStore {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    accounts: HashMap<String, WorkbuddyAccountData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_account_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WorkbuddyAccountInfo {
    pub id: String,
    pub login: String,
    pub domain: String,
    pub authenticated_at: i64,
    pub is_default: bool,
    pub requires_reauth: bool,
}

#[derive(Debug, Clone)]
pub struct WorkbuddyAuthStatus {
    pub accounts: Vec<WorkbuddyAccountInfo>,
    pub default_account_id: Option<String>,
    pub authenticated: bool,
}

#[derive(Debug, Clone)]
pub struct StartWorkbuddyLogin {
    pub flow_id: String,
    pub auth_url: String,
    pub expires_in: u64,
}

#[derive(Debug, Clone)]
pub struct WorkbuddyAuthMaterial {
    pub account_id: String,
    pub uid: String,
    pub enterprise_id: String,
    pub domain: String,
    pub access_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkbuddyQuotaSnapshot {
    pub success: bool,
    pub available_credits: Option<f64>,
    pub total_credits: Option<f64>,
    pub requires_reauth: bool,
    pub error: Option<String>,
    pub queried_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkbuddyDailyRewardResult {
    /// claimed / already / pending / unavailable
    pub status: String,
    pub points: f64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkbuddyModelInfo {
    pub id: String,
    pub name: String,
}

struct PendingLogin {
    state: String,
    target_account_id: Option<String>,
    cancelled: AtomicBool,
    expires_at_ms: i64,
    last_poll_ms: AtomicI64,
    poll_lock: Mutex<()>,
    completed: StdMutex<Option<WorkbuddyAccountData>>,
}

impl PendingLogin {
    fn is_expired(&self, now_ms: i64) -> bool {
        self.expires_at_ms <= now_ms
    }
}

pub struct WorkbuddyOAuthManager {
    region: WorkbuddyRegion,
    endpoints: WorkbuddyEndpoints,
    accounts: RwLock<HashMap<String, WorkbuddyAccountData>>,
    default_account_id: RwLock<Option<String>>,
    refresh_locks: RwLock<HashMap<String, Arc<Mutex<()>>>>,
    mutation_lock: Mutex<()>,
    pending: Mutex<HashMap<String, Arc<PendingLogin>>>,
    storage_path: PathBuf,
    poll_interval_ms: i64,
}

impl WorkbuddyOAuthManager {
    pub fn new(data_dir: PathBuf, region: WorkbuddyRegion) -> Self {
        Self::with_config(data_dir, region, region.endpoints(), LOGIN_POLL_INTERVAL_MS)
    }

    fn with_config(
        data_dir: PathBuf,
        region: WorkbuddyRegion,
        endpoints: WorkbuddyEndpoints,
        poll_interval_ms: i64,
    ) -> Self {
        let manager = Self {
            region,
            endpoints,
            accounts: RwLock::new(HashMap::new()),
            default_account_id: RwLock::new(None),
            refresh_locks: RwLock::new(HashMap::new()),
            mutation_lock: Mutex::new(()),
            pending: Mutex::new(HashMap::new()),
            storage_path: data_dir.join(region.storage_file_name()),
            poll_interval_ms,
        };
        if let Err(error) = manager.load_from_disk() {
            log::warn!(
                "[WorkBuddyOAuth:{}] 加载存储失败: {error}",
                manager.region.as_str()
            );
        }
        manager
    }

    pub fn region(&self) -> WorkbuddyRegion {
        self.region
    }

    // ---- 登录 ----

    pub async fn start_login(&self) -> Result<StartWorkbuddyLogin, WorkbuddyOAuthError> {
        self.start_login_for_target(None).await
    }

    pub async fn start_login_for_target(
        &self,
        target_account_id: Option<String>,
    ) -> Result<StartWorkbuddyLogin, WorkbuddyOAuthError> {
        {
            let now_ms = chrono::Utc::now().timestamp_millis();
            let mut pending = self.pending.lock().await;
            pending.retain(|_, session| !session.is_expired(now_ms));
        }

        let (state, auth_url) = self.request_login_state().await?;
        let flow_id = format!("workbuddy_{}_{}", self.region.as_str(), random_hex(16));
        let session = Arc::new(PendingLogin {
            state,
            target_account_id: target_account_id
                .map(|id| id.trim().to_string())
                .filter(|id| !id.is_empty()),
            cancelled: AtomicBool::new(false),
            expires_at_ms: chrono::Utc::now().timestamp_millis() + (LOGIN_TTL_SECS as i64) * 1000,
            last_poll_ms: AtomicI64::new(0),
            poll_lock: Mutex::new(()),
            completed: StdMutex::new(None),
        });
        self.pending.lock().await.insert(flow_id.clone(), session);

        Ok(StartWorkbuddyLogin {
            flow_id,
            auth_url,
            expires_in: LOGIN_TTL_SECS,
        })
    }

    pub async fn poll_for_token(
        &self,
        flow_id: &str,
    ) -> Result<Option<WorkbuddyAccountInfo>, WorkbuddyOAuthError> {
        let session = self
            .pending
            .lock()
            .await
            .get(flow_id)
            .cloned()
            .ok_or(WorkbuddyOAuthError::LoginSessionNotFound)?;

        let now_ms = chrono::Utc::now().timestamp_millis();
        if session.is_expired(now_ms) {
            self.remove_pending(flow_id).await;
            return Err(WorkbuddyOAuthError::LoginExpired);
        }
        if let Some(info) = self.completed_info(&session).await {
            return Ok(Some(info));
        }

        let _poll_guard = session.poll_lock.lock().await;
        if session.cancelled.load(Ordering::SeqCst) {
            return Err(WorkbuddyOAuthError::LoginSessionNotFound);
        }
        if let Some(info) = self.completed_info(&session).await {
            return Ok(Some(info));
        }
        let now_ms = chrono::Utc::now().timestamp_millis();
        if session.is_expired(now_ms) {
            self.remove_pending(flow_id).await;
            return Err(WorkbuddyOAuthError::LoginExpired);
        }
        let last_poll = session.last_poll_ms.load(Ordering::SeqCst);
        if last_poll > 0 && now_ms.saturating_sub(last_poll) < self.poll_interval_ms {
            return Ok(None);
        }
        session.last_poll_ms.store(now_ms, Ordering::SeqCst);

        let tokens = match self.exchange_login_token(&session.state).await {
            Ok(tokens) => tokens,
            Err(error) if is_login_pending(&error) => return Ok(None),
            Err(error) => {
                self.remove_pending(flow_id).await;
                return Err(error);
            }
        };

        let account = match self
            .fetch_login_account(&session.state, &tokens.access_token)
            .await
        {
            Ok(account) => account,
            Err(error) => {
                self.remove_pending(flow_id).await;
                return Err(error);
            }
        };

        let data = self
            .commit_login(flow_id, &session, tokens, account)
            .await?;
        if let Ok(mut guard) = session.completed.lock() {
            *guard = Some(data);
        }
        Ok(self.completed_info(&session).await)
    }

    pub async fn cancel_login(&self, flow_id: &str) -> bool {
        // 与最终提交共用 mutation_lock：取消返回后，本次会话不可能再写入账号。
        let _guard = self.mutation_lock.lock().await;
        match self.pending.lock().await.remove(flow_id) {
            Some(session) => {
                session.cancelled.store(true, Ordering::SeqCst);
                true
            }
            None => false,
        }
    }

    async fn remove_pending(&self, flow_id: &str) {
        if let Some(session) = self.pending.lock().await.remove(flow_id) {
            session.cancelled.store(true, Ordering::SeqCst);
        }
    }

    async fn completed_info(&self, session: &PendingLogin) -> Option<WorkbuddyAccountInfo> {
        let data = session.completed.lock().ok()?.clone()?;
        let default_id = self.default_account_id.read().await.clone();
        Some(build_account_info(&data, default_id.as_deref()))
    }

    async fn commit_login(
        &self,
        flow_id: &str,
        session: &Arc<PendingLogin>,
        tokens: LoginTokens,
        account: LoginAccount,
    ) -> Result<WorkbuddyAccountData, WorkbuddyOAuthError> {
        if let Some(expected) = session.target_account_id.as_deref() {
            if account.uid != expected {
                return Err(WorkbuddyOAuthError::InvalidLogin(format!(
                    "本次授权登录的账号与需要重新认证的账号不一致（期望账号 {expected}），未写入任何账号"
                )));
            }
        }

        let data = WorkbuddyAccountData {
            account_id: account.uid.clone(),
            uid: account.uid,
            nickname: account.nickname,
            domain: if account.domain.is_empty() {
                self.region.default_domain().to_string()
            } else {
                account.domain
            },
            enterprise_id: account.enterprise_id,
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            expires_at: 0,
            authenticated_at: chrono::Utc::now().timestamp(),
            requires_reauth: false,
        };

        let _guard = self.mutation_lock.lock().await;
        {
            let pending = self.pending.lock().await;
            let still_active = pending
                .get(flow_id)
                .is_some_and(|current| Arc::ptr_eq(current, session));
            if session.cancelled.load(Ordering::SeqCst)
                || !still_active
                || session.is_expired(chrono::Utc::now().timestamp_millis())
            {
                return Err(WorkbuddyOAuthError::LoginSessionNotFound);
            }
        }

        let mut accounts = self.accounts.read().await.clone();
        accounts.insert(data.account_id.clone(), data.clone());
        let current_default = self.default_account_id.read().await.clone();
        let default_account_id = match current_default {
            Some(id) if accounts.contains_key(&id) => Some(id),
            _ => Some(data.account_id.clone()),
        };
        self.persist_and_commit(accounts, default_account_id)
            .await?;
        Ok(data)
    }

    // ---- 凭据与刷新 ----

    pub async fn get_valid_token(&self) -> Result<String, WorkbuddyOAuthError> {
        let id = self
            .resolve_account_id(None)
            .await
            .ok_or_else(|| WorkbuddyOAuthError::AccountNotFound("default".to_string()))?;
        self.get_valid_token_for_account(&id).await
    }

    pub async fn get_valid_token_for_account(
        &self,
        account_id: &str,
    ) -> Result<String, WorkbuddyOAuthError> {
        self.get_valid_material_for_account(account_id)
            .await
            .map(|material| material.access_token)
    }

    pub async fn get_valid_material_for_account(
        &self,
        account_id: &str,
    ) -> Result<WorkbuddyAuthMaterial, WorkbuddyOAuthError> {
        if let Some(material) = self.fresh_material_for(account_id).await {
            return Ok(material);
        }

        let refresh_lock = self.get_refresh_lock(account_id).await;
        let _refresh_guard = refresh_lock.lock().await;
        if let Some(material) = self.fresh_material_for(account_id).await {
            return Ok(material);
        }

        let account = self
            .accounts
            .read()
            .await
            .get(account_id)
            .cloned()
            .ok_or_else(|| WorkbuddyOAuthError::AccountNotFound(account_id.to_string()))?;
        if account.requires_reauth {
            return Err(WorkbuddyOAuthError::ReauthRequired(account_id.to_string()));
        }
        if account.refresh_token.trim().is_empty() {
            self.mark_reauth_if_snapshot_matches(
                account_id,
                &account.access_token,
                &account.refresh_token,
            )
            .await?;
            return Err(WorkbuddyOAuthError::ReauthRequired(account_id.to_string()));
        }

        let expected_access = account.access_token.clone();
        let expected_refresh = account.refresh_token.clone();
        match self.refresh_upstream(&account).await {
            Ok(tokens) => {
                self.commit_refreshed_tokens(
                    account_id,
                    &expected_access,
                    &expected_refresh,
                    tokens,
                )
                .await
            }
            Err(WorkbuddyOAuthError::RefreshTokenInvalid(_)) => {
                self.handle_invalid_refresh(account_id, &expected_access, &expected_refresh)
                    .await
            }
            Err(error) => Err(error),
        }
    }

    pub async fn force_refresh_token_for_account(
        &self,
        account_id: &str,
    ) -> Result<String, WorkbuddyOAuthError> {
        self.force_refresh_material_for_account(account_id)
            .await
            .map(|material| material.access_token)
    }

    pub async fn force_refresh_material_for_account(
        &self,
        account_id: &str,
    ) -> Result<WorkbuddyAuthMaterial, WorkbuddyOAuthError> {
        let refresh_lock = self.get_refresh_lock(account_id).await;
        let _refresh_guard = refresh_lock.lock().await;
        let account = self
            .accounts
            .read()
            .await
            .get(account_id)
            .cloned()
            .ok_or_else(|| WorkbuddyOAuthError::AccountNotFound(account_id.to_string()))?;
        self.force_refresh_locked(account_id, account).await
    }

    pub async fn refresh_after_upstream_401(
        &self,
        account_id: &str,
        rejected_access_token: &str,
    ) -> Result<String, WorkbuddyOAuthError> {
        self.refresh_material_after_upstream_401(account_id, rejected_access_token)
            .await
            .map(|material| material.access_token)
    }

    pub async fn refresh_material_after_upstream_401(
        &self,
        account_id: &str,
        rejected_access_token: &str,
    ) -> Result<WorkbuddyAuthMaterial, WorkbuddyOAuthError> {
        let refresh_lock = self.get_refresh_lock(account_id).await;
        let _refresh_guard = refresh_lock.lock().await;
        let account = self
            .accounts
            .read()
            .await
            .get(account_id)
            .cloned()
            .ok_or_else(|| WorkbuddyOAuthError::AccountNotFound(account_id.to_string()))?;
        if !account.requires_reauth
            && !account.access_token.trim().is_empty()
            && account.access_token != rejected_access_token
        {
            return Ok(material_from_account(&account));
        }
        self.force_refresh_locked(account_id, account).await
    }

    // ---- 积分 / 余额 ----

    /// 查询账号的可用积分（个人资源包接口；企业账号个人接口为空时回落企业用量接口）。
    /// 凭据失效或上游 401 时强制刷新一次再重试。
    pub async fn fetch_balance_for_account(
        &self,
        account_id: Option<&str>,
    ) -> Result<WorkbuddyQuotaSnapshot, WorkbuddyOAuthError> {
        let queried_at = chrono::Utc::now().timestamp_millis();
        let Some(id) = self.resolve_account_id(account_id).await else {
            return Err(if let Some(requested) = account_id {
                WorkbuddyOAuthError::AccountNotFound(requested.to_string())
            } else {
                WorkbuddyOAuthError::AccountNotFound("default".to_string())
            });
        };
        let material = match self.get_valid_material_for_account(&id).await {
            Ok(material) => material,
            Err(error) => {
                let requires_reauth = matches!(
                    error,
                    WorkbuddyOAuthError::ReauthRequired(_)
                        | WorkbuddyOAuthError::RefreshTokenInvalid(_)
                );
                return Ok(WorkbuddyQuotaSnapshot {
                    success: false,
                    available_credits: None,
                    total_credits: None,
                    requires_reauth,
                    error: Some(error.to_string()),
                    queried_at,
                });
            }
        };

        match self.query_balance_with_material(&material).await {
            Ok((remain, total)) => Ok(WorkbuddyQuotaSnapshot {
                success: true,
                available_credits: Some(remain),
                total_credits: Some(total),
                requires_reauth: false,
                error: None,
                queried_at,
            }),
            Err(WorkbuddyOAuthError::Upstream { status: 401, .. }) => {
                // 上游可能提前吊销了 access_token：强制刷新一次后重试，仍失败再提示重新登录。
                match self
                    .refresh_material_after_upstream_401(&id, &material.access_token)
                    .await
                {
                    Ok(fresh) => match self.query_balance_with_material(&fresh).await {
                        Ok((remain, total)) => Ok(WorkbuddyQuotaSnapshot {
                            success: true,
                            available_credits: Some(remain),
                            total_credits: Some(total),
                            requires_reauth: false,
                            error: None,
                            queried_at,
                        }),
                        Err(error) => Ok(failed_quota_snapshot(&error, queried_at)),
                    },
                    Err(error) => Ok(failed_quota_snapshot(&error, queried_at)),
                }
            }
            Err(error) => Ok(failed_quota_snapshot(&error, queried_at)),
        }
    }

    /// 执行当前区域账号的每日积分领取/活跃签到。
    ///
    /// 国内版走每日签到接口，国际版按 FreeTier 2API 的协议检查成长热力图并在
    /// 未点亮时上报一次活跃信标。上游 401 时刷新令牌后完整重试一次。
    pub async fn claim_daily_reward_for_account(
        &self,
        account_id: &str,
    ) -> Result<WorkbuddyDailyRewardResult, WorkbuddyOAuthError> {
        let material = self.get_valid_material_for_account(account_id).await?;
        match self.claim_daily_reward_with_material(&material).await {
            Err(WorkbuddyOAuthError::Upstream { status: 401, .. }) => {
                let fresh = self
                    .refresh_material_after_upstream_401(account_id, &material.access_token)
                    .await?;
                self.claim_daily_reward_with_material(&fresh).await
            }
            result => result,
        }
    }

    async fn claim_daily_reward_with_material(
        &self,
        material: &WorkbuddyAuthMaterial,
    ) -> Result<WorkbuddyDailyRewardResult, WorkbuddyOAuthError> {
        match self.region {
            WorkbuddyRegion::Cn => self.claim_cn_daily_reward(material).await,
            WorkbuddyRegion::Global => self.claim_global_daily_reward(material).await,
        }
    }

    async fn claim_cn_daily_reward(
        &self,
        material: &WorkbuddyAuthMaterial,
    ) -> Result<WorkbuddyDailyRewardResult, WorkbuddyOAuthError> {
        let status_data = self
            .request_json_data_with_material(
                reqwest::Method::POST,
                &self.endpoints.billing_base,
                CHECKIN_ACTIVITY_STATUS_PATH,
                material,
                Some(&json!({})),
            )
            .await?;
        let status = parse_checkin_activity_status(&status_data)?;
        if !status.active {
            return Ok(WorkbuddyDailyRewardResult {
                status: "unavailable".to_string(),
                points: 0.0,
                message: "签到活动未开启".to_string(),
            });
        }
        if status.today_checked_in {
            return Ok(WorkbuddyDailyRewardResult {
                status: "already".to_string(),
                points: 0.0,
                message: if status.streak_days > 0 {
                    format!("今日已签到（已连续签到 {} 天）", status.streak_days)
                } else {
                    "今日已签到".to_string()
                },
            });
        }

        let mut last_error = None;
        for path in [DAILY_CHECKIN_PATH_V2, DAILY_CHECKIN_PATH_LEGACY] {
            match self
                .request_daily_checkin_with_material(material, path)
                .await
            {
                Ok(response) => return interpret_daily_checkin_response(response),
                Err(error @ WorkbuddyOAuthError::Upstream { status: 404, .. }) => {
                    last_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error.unwrap_or(WorkbuddyOAuthError::Upstream {
            status: 404,
            message: "daily checkin endpoint is unavailable".to_string(),
        }))
    }

    async fn claim_global_daily_reward(
        &self,
        material: &WorkbuddyAuthMaterial,
    ) -> Result<WorkbuddyDailyRewardResult, WorkbuddyOAuthError> {
        let heatmap = self
            .request_json_data_with_material(
                reqwest::Method::GET,
                &self.endpoints.chat_base,
                GROWTH_HEATMAP_PATH,
                material,
                None,
            )
            .await?;
        let today = chrono::Utc::now()
            .with_timezone(
                &chrono::FixedOffset::east_opt(8 * 60 * 60)
                    .expect("UTC+08:00 is a valid fixed offset"),
            )
            .format("%Y-%m-%d")
            .to_string();
        if growth_heatmap_is_lit_today(&heatmap, &today)? {
            return Ok(WorkbuddyDailyRewardResult {
                status: "already".to_string(),
                points: 0.0,
                message: "今日已点亮".to_string(),
            });
        }

        let timestamp = chrono::Utc::now().timestamp_millis();
        let request_id = format!("wb2api-{timestamp}");
        let event = json!([
            {
                "eventCode": "chat_request_send",
                "timestamp": timestamp,
                "reportDelay": 0,
                "mode": "craft",
                "conversationId": request_id,
                "requestId": request_id,
                "inputLength": 12,
                "requestModelId": "deepseek-v4-flash",
                "requestModelName": "DeepSeek V4 Flash",
                "isPlan": false,
                "isAutoExecuteTerminal": false,
                "isAutoModify": false,
                "codebaseEnable": false,
                "maxToken": 0,
                "maxSteps": 0,
                "temperature": 0,
                "maxRetries": 0,
                "mentionContexts": [],
                "codebaseId": "",
                "mentionContextCount": 0,
                "command": "",
                "expertId": "",
                "recommendId": "",
                "skillId": "",
                "skillCount": 0,
                "totalCount": 0,
                "fileUri": "",
                "presentAt": timestamp,
                "traceId": request_id,
                "rootRequestId": request_id,
                "parentConversationId": request_id,
                "agentName": "default",
                "agentType": "conversation",
                "userId": material.uid.trim(),
            }
        ]);
        self.request_json_data_with_material(
            reqwest::Method::POST,
            &self.endpoints.billing_base,
            REPORT_PATH,
            material,
            Some(&event),
        )
        .await?;

        Ok(WorkbuddyDailyRewardResult {
            status: "pending".to_string(),
            points: 0.0,
            message: "活跃信标已上报，奖励积分将在次日凌晨发放".to_string(),
        })
    }

    async fn query_balance_with_material(
        &self,
        material: &WorkbuddyAuthMaterial,
    ) -> Result<(f64, f64), WorkbuddyOAuthError> {
        let now = chrono::Local::now();
        let body = json!({
            "PageNumber": 1,
            "PageSize": 100,
            "ProductCode": "p_tcaca",
            "Status": [0, 3],
            "PackageEndTimeRangeBegin": now.format("%Y-%m-%d %H:%M:%S").to_string(),
            "PackageEndTimeRangeEnd": (now + chrono::Duration::days(365 * 101))
                .format("%Y-%m-%d %H:%M:%S")
                .to_string(),
        });
        let (remain, total) = if self.region == WorkbuddyRegion::Global {
            self.fetch_personal_balance(
                material,
                &[
                    "/billing/meter/get-user-resource",
                    "/v2/billing/meter/get-user-resource",
                ],
                &body,
            )
            .await?
        } else {
            self.fetch_personal_balance(material, &["/v2/billing/meter/get-user-resource"], &body)
                .await?
        };
        // 企业账号请求个人接口得到 HTTP 200 + 空 Accounts，此时改查企业用量接口。
        if total <= 0.0 && !material.enterprise_id.trim().is_empty() {
            let data = if self.region == WorkbuddyRegion::Global {
                self.billing_meter_json(
                    material,
                    &[
                        "/billing/meter/get-enterprise-user-usage",
                        "/v2/billing/meter/get-enterprise-user-usage",
                    ],
                    &json!({}),
                )
                .await?
            } else {
                self.billing_meter_json(
                    material,
                    &["/v2/billing/meter/get-enterprise-user-usage"],
                    &json!({}),
                )
                .await?
            };
            return parse_enterprise_balance(&data);
        }
        Ok((remain, total))
    }

    async fn fetch_personal_balance(
        &self,
        material: &WorkbuddyAuthMaterial,
        paths: &[&str],
        body: &Value,
    ) -> Result<(f64, f64), WorkbuddyOAuthError> {
        let data = self.billing_meter_json(material, paths, body).await?;
        Ok(parse_personal_balance(&data))
    }

    async fn billing_meter_json(
        &self,
        material: &WorkbuddyAuthMaterial,
        paths: &[&str],
        body: &Value,
    ) -> Result<Value, WorkbuddyOAuthError> {
        let billing_base = self.endpoints.billing_base.trim_end_matches('/');
        let mut last_error: Option<WorkbuddyOAuthError> = None;
        for path in paths {
            let url = format!("{billing_base}{path}");
            let mut request = api_client()
                .post(&url)
                .timeout(Duration::from_secs(API_TIMEOUT_SECS));
            for (name, value) in self.billing_headers(material) {
                request = request.header(name, value);
            }
            let response = request.json(body).send().await?;
            let status = response.status().as_u16();
            let payload = read_limited_body(response).await?;
            match parse_login_envelope(status, &payload) {
                Ok(data) => return Ok(data),
                Err(WorkbuddyOAuthError::Upstream { status: 404, .. }) => {
                    last_error = Some(WorkbuddyOAuthError::Upstream {
                        status: 404,
                        message: format!("billing endpoint {path} not found"),
                    });
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error.unwrap_or(WorkbuddyOAuthError::Upstream {
            status: 404,
            message: "billing endpoint is unavailable".to_string(),
        }))
    }

    async fn request_json_data_with_material(
        &self,
        method: reqwest::Method,
        base: &str,
        path: &str,
        material: &WorkbuddyAuthMaterial,
        body: Option<&Value>,
    ) -> Result<Value, WorkbuddyOAuthError> {
        let (status, payload) = self
            .send_json_request_with_material(method, base, path, material, body)
            .await?;
        parse_login_envelope(status, &payload)
    }

    async fn request_daily_checkin_with_material(
        &self,
        material: &WorkbuddyAuthMaterial,
        path: &str,
    ) -> Result<DailyCheckinResponse, WorkbuddyOAuthError> {
        let (status, payload) = self
            .send_json_request_with_material(
                reqwest::Method::POST,
                &self.endpoints.billing_base,
                path,
                material,
                Some(&json!({})),
            )
            .await?;
        if status >= 400 {
            return Err(WorkbuddyOAuthError::Upstream {
                status,
                message: String::from_utf8_lossy(&payload).trim().to_string(),
            });
        }
        let value: Value = serde_json::from_slice(&payload).map_err(|error| {
            WorkbuddyOAuthError::ParseError(format!("解析 WorkBuddy 签到响应失败: {error}"))
        })?;
        let Some(object) = value.as_object() else {
            return Ok(DailyCheckinResponse {
                status,
                code: 0,
                message: String::new(),
                data: value,
            });
        };
        Ok(DailyCheckinResponse {
            status,
            code: object.get("code").and_then(value_as_i64).unwrap_or(0),
            message: object
                .get("msg")
                .or_else(|| object.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string(),
            data: object.get("data").cloned().unwrap_or(Value::Null),
        })
    }

    async fn send_json_request_with_material(
        &self,
        method: reqwest::Method,
        base: &str,
        path: &str,
        material: &WorkbuddyAuthMaterial,
        body: Option<&Value>,
    ) -> Result<(u16, Vec<u8>), WorkbuddyOAuthError> {
        let normalized_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let url = format!("{}{}", base.trim_end_matches('/'), normalized_path);
        let mut request = api_client()
            .request(method, &url)
            .timeout(Duration::from_secs(API_TIMEOUT_SECS));
        for (name, value) in self.billing_headers(material) {
            request = request.header(name, value);
        }
        let response = match body {
            Some(body) => request.json(body).send().await?,
            None => request.send().await?,
        };
        let status = response.status().as_u16();
        let payload = read_limited_body(response).await?;
        Ok((status, payload))
    }

    fn billing_headers(&self, material: &WorkbuddyAuthMaterial) -> Vec<(String, String)> {
        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
            ("X-Requested-With".to_string(), "XMLHttpRequest".to_string()),
            ("Origin".to_string(), self.endpoints.origin.clone()),
            (
                "Referer".to_string(),
                format!("{}/", self.endpoints.origin.trim_end_matches('/')),
            ),
            (
                "User-Agent".to_string(),
                format!("WorkBuddy/{}", self.endpoints.client_version),
            ),
            (
                "Accept-Language".to_string(),
                self.endpoints.accept_language.clone(),
            ),
            ("X-CodeBuddy-Request".to_string(), "1".to_string()),
            ("X-Product".to_string(), "SaaS".to_string()),
            (
                "X-Product-Code".to_string(),
                if self.region == WorkbuddyRegion::Global {
                    "workbuddy".to_string()
                } else {
                    "codebuddy".to_string()
                },
            ),
        ];
        let token = material.access_token.trim();
        if token.is_empty() {
            headers.push(("X-No-Authorization".to_string(), "1".to_string()));
        } else {
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
        }
        let uid = material.uid.trim();
        if uid.is_empty() {
            headers.push(("X-No-User-Id".to_string(), "1".to_string()));
        } else {
            headers.push(("X-User-Id".to_string(), uid.to_string()));
            headers.push((
                "X-Machine-ID".to_string(),
                derive_device_id(self.region, "machine", uid),
            ));
            headers.push((
                "X-Session-ID".to_string(),
                derive_device_id(self.region, "session", uid),
            ));
        }
        let enterprise = material.enterprise_id.trim();
        if enterprise.is_empty() {
            headers.push(("X-No-Enterprise-Id".to_string(), "1".to_string()));
        } else {
            headers.push(("X-Enterprise-Id".to_string(), enterprise.to_string()));
            headers.push(("X-Tenant-Id".to_string(), enterprise.to_string()));
        }
        let domain = if material.domain.trim().is_empty() {
            url::Url::parse(&self.endpoints.chat_base)
                .ok()
                .and_then(|parsed| parsed.host_str().map(str::to_string))
                .unwrap_or_default()
        } else {
            material.domain.trim().to_string()
        };
        if !domain.is_empty() {
            headers.push(("X-Domain".to_string(), domain));
        }
        headers
    }

    // ---- 模型目录 ----

    /// 拉取账号可用的对话模型：`/v3/config`（IDE UA；国际版再探一次 CLI UA）+ 企业目录补缺。
    pub async fn fetch_models_for_account(
        &self,
        account_id: Option<&str>,
    ) -> Result<Vec<WorkbuddyModelInfo>, WorkbuddyOAuthError> {
        let Some(id) = self.resolve_account_id(account_id).await else {
            return Err(if let Some(requested) = account_id {
                WorkbuddyOAuthError::AccountNotFound(requested.to_string())
            } else {
                WorkbuddyOAuthError::AccountNotFound("default".to_string())
            });
        };
        let material = self.get_valid_material_for_account(&id).await?;
        match self.fetch_models_with_material(&material).await {
            Ok(models) => Ok(models),
            Err(WorkbuddyOAuthError::Upstream { status: 401, .. }) => {
                let fresh = self
                    .refresh_material_after_upstream_401(&id, &material.access_token)
                    .await?;
                self.fetch_models_with_material(&fresh).await
            }
            Err(error) => Err(error),
        }
    }

    async fn fetch_models_with_material(
        &self,
        material: &WorkbuddyAuthMaterial,
    ) -> Result<Vec<WorkbuddyModelInfo>, WorkbuddyOAuthError> {
        let mut primary: Vec<WorkbuddyModelInfo> = Vec::new();
        let mut first_error: Option<WorkbuddyOAuthError> = None;
        match self.probe_v3_config(material, CODEBUDDY_IDE_UA).await {
            Ok(models) => primary.extend(models),
            Err(error) => first_error = Some(error),
        }
        if self.region == WorkbuddyRegion::Global {
            match self.probe_v3_config(material, CODEBUDDY_CLI_UA).await {
                Ok(models) => primary.extend(models),
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        let mut merged = dedupe_models(primary);
        match self.probe_enterprise_models(material).await {
            Ok(models) => {
                for model in models {
                    if !merged.iter().any(|existing| existing.id == model.id) {
                        merged.push(model);
                    }
                }
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        if merged.is_empty() {
            return Err(first_error.unwrap_or(WorkbuddyOAuthError::Upstream {
                status: 502,
                message: format!(
                    "probe models for {}: no models returned",
                    self.region.as_str()
                ),
            }));
        }
        Ok(merged)
    }

    async fn probe_v3_config(
        &self,
        material: &WorkbuddyAuthMaterial,
        user_agent: &str,
    ) -> Result<Vec<WorkbuddyModelInfo>, WorkbuddyOAuthError> {
        let url = format!(
            "{}/v3/config",
            self.endpoints.chat_base.trim_end_matches('/')
        );
        let mut request = api_client()
            .get(&url)
            .timeout(Duration::from_secs(API_TIMEOUT_SECS));
        for (name, value) in self.v3_config_headers(material, user_agent) {
            request = request.header(name, value);
        }
        let response = request.send().await?;
        let status = response.status().as_u16();
        let payload = read_limited_body_with_limit(response, MAX_MODELS_BODY_BYTES).await?;
        let data = parse_login_envelope(status, &payload)?;
        Ok(parse_v3_config_models(&data))
    }

    async fn probe_enterprise_models(
        &self,
        material: &WorkbuddyAuthMaterial,
    ) -> Result<Vec<WorkbuddyModelInfo>, WorkbuddyOAuthError> {
        let chat_base = self.endpoints.chat_base.trim_end_matches('/');
        let paths: &[&str] = if self.region == WorkbuddyRegion::Global {
            &[
                "/v2/enterprises/personal/models",
                "/console/enterprises/personal/models",
            ]
        } else {
            &["/console/enterprises/personal/models"]
        };
        let mut last_error: Option<WorkbuddyOAuthError> = None;
        for path in paths {
            let url = format!("{chat_base}{path}");
            let mut request = api_client()
                .get(&url)
                .timeout(Duration::from_secs(API_TIMEOUT_SECS));
            for (name, value) in self.v3_config_headers(material, CODEBUDDY_IDE_UA) {
                request = request.header(name, value);
            }
            let response = request.send().await?;
            let status = response.status().as_u16();
            let payload = read_limited_body_with_limit(response, MAX_MODELS_BODY_BYTES).await?;
            match parse_login_envelope(status, &payload) {
                Ok(data) => return Ok(parse_enterprise_models(&data)),
                Err(WorkbuddyOAuthError::Upstream { status: 404, .. }) => {
                    last_error = Some(WorkbuddyOAuthError::Upstream {
                        status: 404,
                        message: format!("enterprise models endpoint {path} not found"),
                    });
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error.unwrap_or(WorkbuddyOAuthError::Upstream {
            status: 404,
            message: "enterprise models endpoint is unavailable".to_string(),
        }))
    }

    fn v3_config_headers(
        &self,
        material: &WorkbuddyAuthMaterial,
        user_agent: &str,
    ) -> Vec<(String, String)> {
        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Accept".to_string(),
                "application/json, text/plain, */*".to_string(),
            ),
            ("X-Requested-With".to_string(), "XMLHttpRequest".to_string()),
            ("Origin".to_string(), self.endpoints.origin.clone()),
            (
                "Referer".to_string(),
                format!("{}/", self.endpoints.origin.trim_end_matches('/')),
            ),
            ("User-Agent".to_string(), user_agent.to_string()),
            (
                "Accept-Language".to_string(),
                self.endpoints.accept_language.clone(),
            ),
            ("X-CodeBuddy-Request".to_string(), "1".to_string()),
            ("X-Product".to_string(), "SaaS".to_string()),
        ];
        let token = material.access_token.trim();
        if token.is_empty() {
            headers.push(("X-No-Authorization".to_string(), "1".to_string()));
        } else {
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
        }
        let uid = material.uid.trim();
        if uid.is_empty() {
            headers.push(("X-No-User-Id".to_string(), "1".to_string()));
        } else {
            headers.push(("X-User-Id".to_string(), uid.to_string()));
            headers.push((
                "X-Machine-ID".to_string(),
                derive_device_id(self.region, "machine", uid),
            ));
            headers.push((
                "X-Session-ID".to_string(),
                derive_device_id(self.region, "session", uid),
            ));
        }
        let mut domain = material.domain.trim().to_string();
        for prefix in ["https://", "http://"] {
            if let Some(rest) = domain.strip_prefix(prefix) {
                domain = rest.to_string();
            }
        }
        let domain = domain.trim_end_matches('/').to_string();
        let domain = if domain.is_empty() {
            url::Url::parse(&self.endpoints.chat_base)
                .ok()
                .and_then(|parsed| parsed.host_str().map(str::to_string))
                .unwrap_or_default()
        } else {
            domain
        };
        if !domain.is_empty() {
            headers.push(("X-Domain".to_string(), domain));
        }
        headers
    }

    async fn force_refresh_locked(
        &self,
        account_id: &str,
        account: WorkbuddyAccountData,
    ) -> Result<WorkbuddyAuthMaterial, WorkbuddyOAuthError> {
        if account.requires_reauth || account.refresh_token.trim().is_empty() {
            return Err(WorkbuddyOAuthError::ReauthRequired(account_id.to_string()));
        }
        let expected_access = account.access_token.clone();
        let expected_refresh = account.refresh_token.clone();
        match self.refresh_upstream(&account).await {
            Ok(tokens) => {
                self.commit_refreshed_tokens(
                    account_id,
                    &expected_access,
                    &expected_refresh,
                    tokens,
                )
                .await
            }
            Err(WorkbuddyOAuthError::RefreshTokenInvalid(_)) => {
                self.handle_invalid_refresh(account_id, &expected_access, &expected_refresh)
                    .await
            }
            Err(error) => Err(error),
        }
    }

    async fn commit_refreshed_tokens(
        &self,
        account_id: &str,
        expected_access: &str,
        expected_refresh: &str,
        tokens: RefreshedTokens,
    ) -> Result<WorkbuddyAuthMaterial, WorkbuddyOAuthError> {
        let _guard = self.mutation_lock.lock().await;
        let current = self
            .accounts
            .read()
            .await
            .get(account_id)
            .cloned()
            .ok_or_else(|| WorkbuddyOAuthError::AccountNotFound(account_id.to_string()))?;
        if current.access_token != expected_access || current.refresh_token != expected_refresh {
            if !current.requires_reauth && !current.access_token.trim().is_empty() {
                return Ok(material_from_account(&current));
            }
            return Err(WorkbuddyOAuthError::InvalidLogin(
                "账号认证状态已变化，请重试请求".to_string(),
            ));
        }
        if current.requires_reauth {
            return Err(WorkbuddyOAuthError::ReauthRequired(account_id.to_string()));
        }

        let mut updated = current;
        updated.access_token = tokens.access_token;
        if !tokens.refresh_token.trim().is_empty() {
            updated.refresh_token = tokens.refresh_token;
        }
        if !tokens.domain.trim().is_empty() {
            updated.domain = tokens.domain;
        }
        if let Some(expires_in) = tokens
            .expires_in
            .filter(|value| *value > 0 && *value <= MAX_REFRESH_EXPIRES_IN)
        {
            updated.expires_at = chrono::Utc::now().timestamp() + expires_in;
        }
        updated.requires_reauth = false;
        let material = material_from_account(&updated);

        let mut accounts = self.accounts.read().await.clone();
        accounts.insert(account_id.to_string(), updated);
        let default_account_id = self.default_account_id.read().await.clone();
        self.persist_and_commit(accounts, default_account_id)
            .await?;
        Ok(material)
    }

    async fn mark_reauth_if_snapshot_matches(
        &self,
        account_id: &str,
        expected_access: &str,
        expected_refresh: &str,
    ) -> Result<bool, WorkbuddyOAuthError> {
        let _guard = self.mutation_lock.lock().await;
        let Some(current) = self.accounts.read().await.get(account_id).cloned() else {
            return Ok(false);
        };
        if current.access_token != expected_access || current.refresh_token != expected_refresh {
            return Ok(false);
        }
        if !current.requires_reauth {
            let mut updated = current;
            updated.requires_reauth = true;
            let mut accounts = self.accounts.read().await.clone();
            accounts.insert(account_id.to_string(), updated);
            let default_account_id = self.default_account_id.read().await.clone();
            self.persist_and_commit(accounts, default_account_id)
                .await?;
        }
        Ok(true)
    }

    async fn handle_invalid_refresh(
        &self,
        account_id: &str,
        expected_access: &str,
        expected_refresh: &str,
    ) -> Result<WorkbuddyAuthMaterial, WorkbuddyOAuthError> {
        if self
            .mark_reauth_if_snapshot_matches(account_id, expected_access, expected_refresh)
            .await?
        {
            return Err(WorkbuddyOAuthError::ReauthRequired(account_id.to_string()));
        }
        let current = self
            .accounts
            .read()
            .await
            .get(account_id)
            .cloned()
            .ok_or_else(|| WorkbuddyOAuthError::AccountNotFound(account_id.to_string()))?;
        if current.requires_reauth {
            return Err(WorkbuddyOAuthError::ReauthRequired(account_id.to_string()));
        }
        if let Some(material) = self.fresh_material_for(account_id).await {
            return Ok(material);
        }
        Err(WorkbuddyOAuthError::InvalidLogin(
            "账号认证状态已变化，请重试请求".to_string(),
        ))
    }

    async fn fresh_material_for(&self, account_id: &str) -> Option<WorkbuddyAuthMaterial> {
        let accounts = self.accounts.read().await;
        let account = accounts.get(account_id)?;
        if account.requires_reauth || account.access_token.trim().is_empty() {
            return None;
        }
        // expires_at == 0 表示过期时间未知，按约定永不主动刷新。
        if account.expires_at == 0
            || account.expires_at - chrono::Utc::now().timestamp() > TOKEN_REFRESH_BUFFER_SECS
        {
            Some(material_from_account(account))
        } else {
            None
        }
    }

    async fn refresh_upstream(
        &self,
        account: &WorkbuddyAccountData,
    ) -> Result<RefreshedTokens, WorkbuddyOAuthError> {
        let url = format!(
            "{}{}",
            self.endpoints.chat_base.trim_end_matches('/'),
            AUTH_REFRESH_PATH
        );
        let mut headers = self.common_api_headers(&account.uid)?;
        headers.push(("X-Refresh-Token".to_string(), account.refresh_token.clone()));
        headers.push(("X-Auth-Refresh-Source".to_string(), "plugin".to_string()));

        let mut request = api_client()
            .post(&url)
            .timeout(Duration::from_secs(API_TIMEOUT_SECS));
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await?;
        let status = response.status().as_u16();
        let body = read_limited_body(response).await?;
        let body_text = String::from_utf8_lossy(&body).to_string();

        if status >= 400 {
            return Err(classify_refresh_error(status, &body_text));
        }

        let parsed: Option<Value> = serde_json::from_slice(&body).ok();
        if let Some(root) = parsed.as_ref().and_then(Value::as_object) {
            if let Some(code) = root.get("code").and_then(value_as_i64) {
                if code == 0 {
                    if let Some(data) = root.get("data").and_then(Value::as_object) {
                        if let Some(tokens) = parse_refreshed_tokens(data) {
                            return Ok(tokens);
                        }
                    }
                } else {
                    let msg = root
                        .get("msg")
                        .or_else(|| root.get("message"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let message = format!("{code} {}", msg.trim());
                    if is_invalid_refresh_message(&message) {
                        return Err(WorkbuddyOAuthError::RefreshTokenInvalid(message));
                    }
                    return Err(WorkbuddyOAuthError::Upstream { status, message });
                }
            }
            if let Some(tokens) = parse_refreshed_tokens(root) {
                return Ok(tokens);
            }
        }

        Err(WorkbuddyOAuthError::RefreshTokenInvalid(
            "refresh failed: no accessToken in response — re-login required".to_string(),
        ))
    }

    async fn get_refresh_lock(&self, account_id: &str) -> Arc<Mutex<()>> {
        if let Some(lock) = self.refresh_locks.read().await.get(account_id).cloned() {
            return lock;
        }
        let mut locks = self.refresh_locks.write().await;
        locks
            .entry(account_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    // ---- 账号管理 ----

    pub async fn list_accounts(&self) -> Vec<WorkbuddyAccountInfo> {
        let accounts = self.accounts.read().await;
        let default_id = self.default_account_id.read().await.clone();
        let mut infos: Vec<WorkbuddyAccountInfo> = accounts
            .values()
            .map(|data| build_account_info(data, default_id.as_deref()))
            .collect();
        infos.sort_by(|a, b| {
            b.is_default
                .cmp(&a.is_default)
                .then(a.authenticated_at.cmp(&b.authenticated_at))
                .then(a.id.cmp(&b.id))
        });
        infos
    }

    pub async fn get_status(&self) -> WorkbuddyAuthStatus {
        let accounts = self.list_accounts().await;
        let default_account_id = self.resolve_default_account_id().await;
        let authenticated = accounts.iter().any(|account| !account.requires_reauth);
        WorkbuddyAuthStatus {
            accounts,
            default_account_id,
            authenticated,
        }
    }

    pub async fn default_account_id(&self) -> Option<String> {
        self.resolve_default_account_id().await
    }

    async fn resolve_default_account_id(&self) -> Option<String> {
        self.resolve_account_id(None).await
    }

    pub async fn resolve_account_id(&self, requested: Option<&str>) -> Option<String> {
        let accounts = self.accounts.read().await;
        if let Some(id) = requested.map(str::trim).filter(|value| !value.is_empty()) {
            return accounts.contains_key(id).then(|| id.to_string());
        }
        let default_id = self.default_account_id.read().await.clone();
        if let Some(id) = default_id {
            if accounts.get(&id).is_some_and(|data| !data.requires_reauth) {
                return Some(id);
            }
        }
        let mut fallback: Vec<&WorkbuddyAccountData> = accounts
            .values()
            .filter(|data| !data.requires_reauth)
            .collect();
        fallback.sort_by(|a, b| a.account_id.cmp(&b.account_id));
        fallback.first().map(|data| data.account_id.clone())
    }

    pub async fn set_default_account(&self, account_id: &str) -> Result<(), WorkbuddyOAuthError> {
        let _guard = self.mutation_lock.lock().await;
        {
            let accounts = self.accounts.read().await;
            let Some(account) = accounts.get(account_id) else {
                return Err(WorkbuddyOAuthError::AccountNotFound(account_id.to_string()));
            };
            if account.requires_reauth {
                return Err(WorkbuddyOAuthError::ReauthRequired(account_id.to_string()));
            }
        }
        let accounts = self.accounts.read().await.clone();
        self.persist_and_commit(accounts, Some(account_id.to_string()))
            .await
    }

    pub async fn remove_account(&self, account_id: &str) -> Result<(), WorkbuddyOAuthError> {
        let _guard = self.mutation_lock.lock().await;
        let mut accounts = self.accounts.read().await.clone();
        if accounts.remove(account_id).is_none() {
            return Err(WorkbuddyOAuthError::AccountNotFound(account_id.to_string()));
        }
        let current_default = self.default_account_id.read().await.clone();
        let default_account_id = match current_default {
            Some(id) if accounts.contains_key(&id) => Some(id),
            _ => {
                let mut keys: Vec<String> = accounts.keys().cloned().collect();
                keys.sort();
                keys.into_iter().next()
            }
        };
        self.persist_and_commit(accounts, default_account_id)
            .await?;
        self.refresh_locks.write().await.remove(account_id);
        Ok(())
    }

    pub async fn clear_auth(&self) -> Result<(), WorkbuddyOAuthError> {
        let _guard = self.mutation_lock.lock().await;
        let sessions: Vec<Arc<PendingLogin>> = {
            let mut pending = self.pending.lock().await;
            pending.drain().map(|(_, session)| session).collect()
        };
        for session in sessions {
            session.cancelled.store(true, Ordering::SeqCst);
        }
        self.persist_and_commit(HashMap::new(), None).await?;
        self.refresh_locks.write().await.clear();
        Ok(())
    }

    // ---- 登录协议 ----

    fn login_headers(&self) -> Vec<(String, String)> {
        vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Accept".to_string(),
                "application/json, text/plain, */*".to_string(),
            ),
            ("X-Requested-With".to_string(), "XMLHttpRequest".to_string()),
            ("Origin".to_string(), self.endpoints.origin.clone()),
            (
                "Referer".to_string(),
                format!("{}/", self.endpoints.origin.trim_end_matches('/')),
            ),
            ("User-Agent".to_string(), LOGIN_UA.to_string()),
            ("X-CodeBuddy-Request".to_string(), "1".to_string()),
        ]
    }

    fn common_api_headers(&self, uid: &str) -> Result<Vec<(String, String)>, WorkbuddyOAuthError> {
        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
            ("X-Requested-With".to_string(), "XMLHttpRequest".to_string()),
            ("Origin".to_string(), self.endpoints.origin.clone()),
            (
                "Referer".to_string(),
                format!("{}/", self.endpoints.origin.trim_end_matches('/')),
            ),
            ("User-Agent".to_string(), self.endpoints.user_agent()),
            (
                "Accept-Language".to_string(),
                self.endpoints.accept_language.clone(),
            ),
            ("X-CodeBuddy-Request".to_string(), "1".to_string()),
        ];
        let uid = uid.trim();
        if !uid.is_empty() {
            headers.push((
                "X-Machine-ID".to_string(),
                derive_device_id(self.region, "machine", uid),
            ));
            headers.push((
                "X-Session-ID".to_string(),
                derive_device_id(self.region, "session", uid),
            ));
        }
        Ok(headers)
    }

    async fn request_login_state(&self) -> Result<(String, String), WorkbuddyOAuthError> {
        let url = format!(
            "{}{}?platform=CLI",
            self.endpoints.chat_base.trim_end_matches('/'),
            AUTH_STATE_PATH
        );
        let mut request = api_client()
            .post(&url)
            .timeout(Duration::from_secs(API_TIMEOUT_SECS));
        for (name, value) in self.login_headers() {
            request = request.header(name, value);
        }
        let response = request.json(&json!({})).send().await?;
        let status = response.status().as_u16();
        let body = read_limited_body(response).await?;
        let payload = parse_login_envelope(status, &body)?;
        let Some(object) = payload.as_object() else {
            return Err(WorkbuddyOAuthError::ParseError(
                "login state response is not a JSON object".to_string(),
            ));
        };
        let state = object
            .get("state")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let auth_url = ["url", "authUrl", "loginUrl"]
            .iter()
            .find_map(|key| {
                object
                    .get(*key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
            })
            .unwrap_or("");
        if state.is_empty() || auth_url.is_empty() {
            return Err(WorkbuddyOAuthError::ParseError(
                "login state response is incomplete".to_string(),
            ));
        }
        Ok((state.to_string(), auth_url.to_string()))
    }

    async fn exchange_login_token(&self, state: &str) -> Result<LoginTokens, WorkbuddyOAuthError> {
        let url = format!(
            "{}{}?state={}",
            self.endpoints.chat_base.trim_end_matches('/'),
            AUTH_TOKEN_PATH,
            urlencoding(state)
        );
        let mut request = api_client()
            .get(&url)
            .timeout(Duration::from_secs(API_TIMEOUT_SECS));
        for (name, value) in self.login_headers() {
            request = request.header(name, value);
        }
        let response = request.send().await?;
        let status = response.status().as_u16();
        let body = read_limited_body(response).await?;
        let payload = parse_login_envelope(status, &body)?;
        let Some(object) = payload.as_object() else {
            return Err(WorkbuddyOAuthError::ParseError(
                "login token response is not a JSON object".to_string(),
            ));
        };
        let access_token = object
            .get("accessToken")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if access_token.is_empty() {
            return Err(WorkbuddyOAuthError::InvalidLogin(
                "login token response has no accessToken".to_string(),
            ));
        }
        let refresh_token = object
            .get("refreshToken")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        Ok(LoginTokens {
            access_token: access_token.to_string(),
            refresh_token,
        })
    }

    async fn fetch_login_account(
        &self,
        state: &str,
        access_token: &str,
    ) -> Result<LoginAccount, WorkbuddyOAuthError> {
        let url = format!(
            "{}{}?state={}",
            self.endpoints.chat_base.trim_end_matches('/'),
            AUTH_ACCOUNT_PATH,
            urlencoding(state)
        );
        let mut request = api_client()
            .get(&url)
            .timeout(Duration::from_secs(API_TIMEOUT_SECS));
        for (name, value) in self.login_headers() {
            request = request.header(name, value);
        }
        if !access_token.trim().is_empty() {
            request = request.header("Authorization", format!("Bearer {}", access_token.trim()));
        }
        let response = request.send().await?;
        let status = response.status().as_u16();
        let body = read_limited_body(response).await?;
        let payload = parse_login_envelope(status, &body)?;
        let Some(object) = payload.as_object() else {
            return Err(WorkbuddyOAuthError::ParseError(
                "login account response is not a JSON object".to_string(),
            ));
        };
        let field = |key: &str| {
            object
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("")
                .to_string()
        };
        let account = LoginAccount {
            uid: field("uid"),
            nickname: field("nickname"),
            domain: field("domain"),
            enterprise_id: field("enterpriseId"),
        };
        if account.uid.is_empty() {
            return Err(WorkbuddyOAuthError::InvalidLogin(
                "login account response has no uid; credential was not saved".to_string(),
            ));
        }
        Ok(account)
    }

    // ---- 持久化 ----

    fn load_from_disk(&self) -> Result<(), WorkbuddyOAuthError> {
        let content = match fs::read_to_string(&self.storage_path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(WorkbuddyOAuthError::IoError(error.to_string())),
        };
        let store: WorkbuddyOAuthStore = serde_json::from_str(&content)
            .map_err(|error| WorkbuddyOAuthError::ParseError(error.to_string()))?;
        let default_account_id = match store.default_account_id {
            Some(id) if store.accounts.get(&id).is_some_and(|a| !a.requires_reauth) => Some(id),
            _ => {
                let mut usable: Vec<&WorkbuddyAccountData> = store
                    .accounts
                    .values()
                    .filter(|a| !a.requires_reauth)
                    .collect();
                usable.sort_by(|a, b| a.account_id.cmp(&b.account_id));
                usable.first().map(|a| a.account_id.clone())
            }
        };
        if let Ok(mut accounts) = self.accounts.try_write() {
            *accounts = store.accounts;
        }
        if let Ok(mut default_id) = self.default_account_id.try_write() {
            *default_id = default_account_id;
        }
        Ok(())
    }

    async fn persist_and_commit(
        &self,
        accounts: HashMap<String, WorkbuddyAccountData>,
        default_account_id: Option<String>,
    ) -> Result<(), WorkbuddyOAuthError> {
        let store = WorkbuddyOAuthStore {
            version: 1,
            accounts: accounts.clone(),
            default_account_id: default_account_id.clone(),
        };
        let content = serde_json::to_string_pretty(&store)
            .map_err(|error| WorkbuddyOAuthError::ParseError(error.to_string()))?;
        let path = self.storage_path.clone();
        tokio::task::spawn_blocking(move || write_store_atomic(&path, &content))
            .await
            .map_err(|error| WorkbuddyOAuthError::IoError(error.to_string()))??;

        *self.accounts.write().await = accounts;
        *self.default_account_id.write().await = default_account_id;
        Ok(())
    }
}

struct LoginTokens {
    access_token: String,
    refresh_token: String,
}

struct LoginAccount {
    uid: String,
    nickname: String,
    domain: String,
    enterprise_id: String,
}

struct RefreshedTokens {
    access_token: String,
    refresh_token: String,
    expires_in: Option<i64>,
    domain: String,
}

struct CheckinActivityStatus {
    active: bool,
    today_checked_in: bool,
    streak_days: i64,
}

struct DailyCheckinResponse {
    status: u16,
    code: i64,
    message: String,
    data: Value,
}

fn api_client() -> reqwest::Client {
    crate::proxy::http_client::get().clone()
}

async fn read_limited_body(response: reqwest::Response) -> Result<Vec<u8>, WorkbuddyOAuthError> {
    read_limited_body_with_limit(response, MAX_API_BODY_BYTES).await
}

async fn read_limited_body_with_limit(
    response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, WorkbuddyOAuthError> {
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(WorkbuddyOAuthError::ParseError(
            "WorkBuddy 响应体超过 1 MiB 上限".to_string(),
        ));
    }
    let mut response = response;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > limit {
            return Err(WorkbuddyOAuthError::ParseError(format!(
                "WorkBuddy 响应体超过 {} 字节上限",
                limit
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

// ---- 模型目录解析 ----

fn model_entry_id(entry: &Value) -> String {
    for key in ["id", "modelId", "model", "name"] {
        if let Some(text) = entry.get(key).and_then(Value::as_str) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

fn is_non_chat_model(entry: &Value, id: &str) -> bool {
    let lower = id.to_ascii_lowercase();
    if ["nes-", "completion-", "codewise-"]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    const VIDEO_FAMILIES: &[&str] = &[
        "kling",
        "seedance",
        "sora",
        "veo-",
        "veo2",
        "veo3",
        "hailuo",
        "jimeng",
        "vidu",
        "pixverse",
        "runway",
        "luma",
        "cogvideo",
        "wan2",
        "hunyuanvideo",
        "minimax-video",
    ];
    if VIDEO_FAMILIES.iter().any(|family| lower.contains(family)) {
        return true;
    }
    let max_output = entry
        .get("maxOutputTokens")
        .and_then(value_as_i64)
        .unwrap_or(0);
    if max_output > 0 && max_output <= 256 {
        return true;
    }
    if let Some(tags) = entry.get("tags").and_then(Value::as_array) {
        for tag in tags {
            if let Some(tag) = tag.as_str() {
                let tag = tag.trim().to_ascii_lowercase();
                if matches!(
                    tag.as_str(),
                    "text-to-image"
                        | "text-to-video"
                        | "image-to-video"
                        | "video-generation"
                        | "text-to-speech"
                        | "audio-generation"
                ) {
                    return true;
                }
            }
        }
    }
    false
}

fn model_from_dyn_entry(entry: &Value) -> Option<WorkbuddyModelInfo> {
    let id = model_entry_id(entry);
    if id.is_empty() {
        return None;
    }
    if entry
        .get("disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }
    if is_non_chat_model(entry, &id) {
        return None;
    }
    let name = entry
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| id.clone());
    Some(WorkbuddyModelInfo { id, name })
}

fn parse_v3_config_models(data: &Value) -> Vec<WorkbuddyModelInfo> {
    let mut models = Vec::new();
    if let Some(entries) = data.get("models").and_then(Value::as_array) {
        for entry in entries {
            if let Some(model) = model_from_dyn_entry(entry) {
                models.push(model);
            }
        }
    }
    // 限时试用模型只出现在横幅里，不在 models 列表，但实际可调用。
    if let Some(banners) = data
        .get("productFeaturesConfig")
        .and_then(|config| config.get("ModelTrialBanner"))
        .and_then(|banner| banner.get("banners"))
        .and_then(Value::as_array)
    {
        for banner in banners {
            let trial_id = banner
                .get("modelId")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if trial_id.is_empty() || models.iter().any(|model| model.id == trial_id) {
                continue;
            }
            models.push(WorkbuddyModelInfo {
                id: trial_id.to_string(),
                name: trial_id.to_string(),
            });
        }
    }
    models
}

fn parse_enterprise_models(data: &Value) -> Vec<WorkbuddyModelInfo> {
    let empty = Vec::new();
    let entries = data
        .get("models")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let mut by_id: HashMap<String, &Value> = HashMap::new();
    for entry in entries {
        let id = model_entry_id(entry);
        if !id.is_empty() {
            by_id.insert(id, entry);
        }
    }
    let mut order: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if let Some(agents) = data.get("agents").and_then(Value::as_array) {
        for agent in agents {
            let is_cli = agent
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|name| name.eq_ignore_ascii_case("cli"));
            if !is_cli {
                continue;
            }
            if let Some(models) = agent.get("models").and_then(Value::as_array) {
                for id in models {
                    let Some(id) = id.as_str() else { continue };
                    let trimmed = id.trim();
                    if trimmed.is_empty() || !seen.insert(trimmed.to_string()) {
                        continue;
                    }
                    order.push(trimmed.to_string());
                }
            }
        }
    }
    if order.is_empty() {
        for entry in entries {
            let id = model_entry_id(entry);
            if !id.is_empty() && seen.insert(id.clone()) {
                order.push(id);
            }
        }
    }
    let mut out = Vec::new();
    for id in order {
        match by_id.get(&id) {
            Some(entry) => {
                if let Some(model) = model_from_dyn_entry(entry) {
                    out.push(model);
                }
            }
            None => out.push(WorkbuddyModelInfo {
                id: id.clone(),
                name: id,
            }),
        }
    }
    out
}

fn dedupe_models(models: Vec<WorkbuddyModelInfo>) -> Vec<WorkbuddyModelInfo> {
    let mut out = Vec::with_capacity(models.len());
    let mut seen: HashSet<String> = HashSet::new();
    for model in models {
        let id = model.id.trim().to_string();
        if id.is_empty() || !seen.insert(id) {
            continue;
        }
        out.push(model);
    }
    out
}

fn parse_login_envelope(status: u16, body: &[u8]) -> Result<Value, WorkbuddyOAuthError> {
    let text = String::from_utf8_lossy(body).to_string();
    if status >= 400 {
        return Err(WorkbuddyOAuthError::Upstream {
            status,
            message: if text.trim().is_empty() {
                format!("HTTP {status}")
            } else {
                text.trim().to_string()
            },
        });
    }
    let parsed: Result<Value, _> = serde_json::from_slice(body);
    let value = match parsed {
        Ok(value) => value,
        Err(_) => return Ok(Value::String(text)),
    };
    if let Some(object) = value.as_object() {
        if let Some(code) = object.get("code").and_then(value_as_i64) {
            if code != 0 {
                let msg = object
                    .get("msg")
                    .or_else(|| object.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                return Err(WorkbuddyOAuthError::Upstream {
                    status,
                    message: format!("{code} {msg}"),
                });
            }
            if let Some(data) = object.get("data").filter(|data| !data.is_null()) {
                return Ok(data.clone());
            }
        }
    }
    Ok(value)
}

fn parse_checkin_activity_status(
    data: &Value,
) -> Result<CheckinActivityStatus, WorkbuddyOAuthError> {
    let Some(object) = data.as_object() else {
        return Err(WorkbuddyOAuthError::ParseError(
            "WorkBuddy 签到状态响应不是 JSON 对象".to_string(),
        ));
    };
    Ok(CheckinActivityStatus {
        active: object
            .get("active")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        today_checked_in: object
            .get("today_checked_in")
            .or_else(|| object.get("todayCheckedIn"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        streak_days: object
            .get("streak_days")
            .or_else(|| object.get("streakDays"))
            .and_then(value_as_i64)
            .unwrap_or(0),
    })
}

fn interpret_daily_checkin_response(
    response: DailyCheckinResponse,
) -> Result<WorkbuddyDailyRewardResult, WorkbuddyOAuthError> {
    let message = response.message.trim();
    let lower = message.to_ascii_lowercase();
    if (response.code == 10001 || response.code == 1001)
        && !contains_any(message, &["失败", "fail", "error"])
    {
        return Ok(WorkbuddyDailyRewardResult {
            status: "already".to_string(),
            points: 0.0,
            message: if message.is_empty() {
                "今日已签到".to_string()
            } else {
                message.to_string()
            },
        });
    }
    if response.code == 1002 || response.code == 1003 {
        return Ok(WorkbuddyDailyRewardResult {
            status: "unavailable".to_string(),
            points: 0.0,
            message: if message.is_empty() {
                "当前无领取资格".to_string()
            } else {
                message.to_string()
            },
        });
    }
    if response.code != 0 {
        return Err(WorkbuddyOAuthError::Upstream {
            status: response.status,
            message: format!("{} {}", response.code, message),
        });
    }
    if contains_any(message, &["失败", "fail", "error"]) {
        return Err(WorkbuddyOAuthError::Upstream {
            status: response.status,
            message: message.to_string(),
        });
    }
    if contains_any(
        message,
        &[
            "处理中",
            "请勿重复操作",
            "系统繁忙",
            "稍后再试",
            "processing",
            "try later",
        ],
    ) || lower.contains("pending")
    {
        return Ok(WorkbuddyDailyRewardResult {
            status: "pending".to_string(),
            points: 0.0,
            message: if message.is_empty() {
                "签到请求已提交，积分稍后到账".to_string()
            } else {
                message.to_string()
            },
        });
    }

    let points = ["credit", "points", "energy"]
        .iter()
        .find_map(|key| response.data.get(*key).and_then(value_as_f64))
        .unwrap_or(0.0);
    let data_message = response
        .data
        .get("message")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("");
    Ok(WorkbuddyDailyRewardResult {
        status: "claimed".to_string(),
        points,
        message: if !data_message.is_empty() {
            data_message.to_string()
        } else if !message.is_empty() {
            message.to_string()
        } else {
            "签到成功".to_string()
        },
    })
}

fn growth_heatmap_is_lit_today(data: &Value, today: &str) -> Result<bool, WorkbuddyOAuthError> {
    if let Some(cells) = data.get("cells").and_then(Value::as_array) {
        if cells.is_empty() {
            return Err(WorkbuddyOAuthError::ParseError(
                "WorkBuddy 成长热力图为空".to_string(),
            ));
        }
        return Ok(cells.iter().any(|cell| {
            cell.get("date")
                .and_then(Value::as_str)
                .is_some_and(|date| date.trim() == today)
                && cell.get("score").and_then(value_as_i64).unwrap_or(0) > 0
        }));
    }

    let Some(object) = data.as_object() else {
        return Err(WorkbuddyOAuthError::ParseError(
            "WorkBuddy 成长热力图格式无法识别".to_string(),
        ));
    };
    if object.is_empty() {
        return Err(WorkbuddyOAuthError::ParseError(
            "WorkBuddy 成长热力图为空".to_string(),
        ));
    }
    let Some(today_value) = object.get(today) else {
        return Ok(false);
    };
    Ok(today_value.get("score").and_then(value_as_i64).unwrap_or(0) > 0)
}

fn contains_any(value: &str, markers: &[&str]) -> bool {
    markers.iter().any(|marker| value.contains(marker))
}

fn is_login_pending(error: &WorkbuddyOAuthError) -> bool {
    let WorkbuddyOAuthError::Upstream { status, message } = error else {
        return false;
    };
    if *status == 404 {
        return true;
    }
    let lower = message.to_ascii_lowercase();
    [
        "11217",
        "login ing",
        "pending",
        "not authorized",
        "waiting",
        "authorizing",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn value_as_i64(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|value| i64::try_from(value).ok()))
        .or_else(|| value.as_str().and_then(|value| value.trim().parse().ok()))
}

fn failed_quota_snapshot(error: &WorkbuddyOAuthError, queried_at: i64) -> WorkbuddyQuotaSnapshot {
    let requires_reauth = matches!(
        error,
        WorkbuddyOAuthError::ReauthRequired(_) | WorkbuddyOAuthError::RefreshTokenInvalid(_)
    );
    WorkbuddyQuotaSnapshot {
        success: false,
        available_credits: None,
        total_credits: None,
        requires_reauth,
        error: Some(error.to_string()),
        queried_at,
    }
}

fn value_as_f64(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

fn parse_personal_balance(data: &Value) -> (f64, f64) {
    let Some(accounts) = data
        .get("Response")
        .and_then(|response| response.get("Data"))
        .and_then(|inner| inner.get("Accounts"))
        .and_then(Value::as_array)
    else {
        return (0.0, 0.0);
    };
    let mut remain = 0.0;
    let mut total = 0.0;
    for account in accounts {
        let (account_remain, account_size) = package_remain_used(account);
        remain += account_remain as f64;
        total += account_size as f64;
    }
    (remain, total)
}

fn package_remain_used(account: &Value) -> (i64, i64) {
    let get = |key: &str| account.get(key).and_then(value_as_i64).unwrap_or(0);
    let cycle_size = get("CycleCapacitySize");
    if cycle_size > 0 {
        let mut remain = get("CycleCapacityRemain").clamp(0, cycle_size);
        let mut used = cycle_size - remain;
        let cycle_used = get("CycleCapacityUsed");
        if cycle_used > used {
            used = cycle_used;
            if cycle_size >= used {
                remain = cycle_size - used;
            }
        }
        return (remain, cycle_size);
    }
    (get("CapacityRemain"), get("CapacitySize"))
}

fn parse_enterprise_balance(data: &Value) -> Result<(f64, f64), WorkbuddyOAuthError> {
    let limit = data.get("limitNum").and_then(value_as_f64).ok_or_else(|| {
        WorkbuddyOAuthError::ParseError("decode enterprise balance: missing limitNum".to_string())
    })?;
    let used = data.get("credit").and_then(value_as_f64).unwrap_or(0.0);
    let mut remain = limit - used;
    if remain < 0.0 {
        remain = 0.0;
    }
    if remain > limit {
        remain = limit;
    }
    Ok((remain, limit))
}

fn parse_refreshed_tokens(object: &serde_json::Map<String, Value>) -> Option<RefreshedTokens> {
    let access_token = object
        .get("accessToken")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())?
        .to_string();
    Some(RefreshedTokens {
        access_token,
        refresh_token: object
            .get("refreshToken")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
        expires_in: object.get("expiresIn").and_then(value_as_i64),
        domain: object
            .get("domain")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
    })
}

fn classify_refresh_error(status: u16, body: &str) -> WorkbuddyOAuthError {
    if matches!(status, 401 | 403) || is_invalid_refresh_message(body) {
        return WorkbuddyOAuthError::RefreshTokenInvalid(body.trim().to_string());
    }
    WorkbuddyOAuthError::Upstream {
        status,
        message: body.trim().to_string(),
    }
}

fn is_invalid_refresh_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    [
        "12153",
        "offline user session not found",
        "token_expire",
        "token expired",
        "invalid refresh",
        "refresh token",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn material_from_account(account: &WorkbuddyAccountData) -> WorkbuddyAuthMaterial {
    WorkbuddyAuthMaterial {
        account_id: account.account_id.clone(),
        uid: account.uid.clone(),
        enterprise_id: account.enterprise_id.clone(),
        domain: account.domain.clone(),
        access_token: account.access_token.clone(),
    }
}

fn build_account_info(
    data: &WorkbuddyAccountData,
    default_account_id: Option<&str>,
) -> WorkbuddyAccountInfo {
    WorkbuddyAccountInfo {
        id: data.account_id.clone(),
        login: if data.nickname.is_empty() {
            data.uid.clone()
        } else {
            data.nickname.clone()
        },
        domain: if data.domain.is_empty() {
            "".to_string()
        } else {
            data.domain.clone()
        },
        authenticated_at: data.authenticated_at,
        is_default: default_account_id == Some(data.account_id.as_str()),
        requires_reauth: data.requires_reauth,
    }
}

fn random_hex(bytes: usize) -> String {
    let mut out = String::with_capacity(bytes * 2);
    while out.len() < bytes * 2 {
        let id = Uuid::new_v4();
        for byte in id.as_bytes() {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
            if out.len() >= bytes * 2 {
                break;
            }
        }
    }
    out
}

fn derive_device_id(region: WorkbuddyRegion, purpose: &str, uid: &str) -> String {
    let seed = format!("wb2a:{purpose}:{uid}:{}", region.machine_salt());
    let digest = Sha256::digest(seed.as_bytes());
    digest[..18]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn urlencoding(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn write_store_atomic(path: &Path, content: &str) -> Result<(), WorkbuddyOAuthError> {
    crate::config::stage_write(path, content.as_bytes(), Some(0o600), true)
        .and_then(crate::config::StagedWrite::commit)
        .map_err(|error| WorkbuddyOAuthError::IoError(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::Query,
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };
    use std::sync::atomic::AtomicUsize;
    use tempfile::tempdir;

    struct MockState {
        token_calls: AtomicUsize,
        account_calls: AtomicUsize,
        state_calls: AtomicUsize,
        refresh_calls: AtomicUsize,
        fail_account: AtomicBool,
        empty_uid: AtomicBool,
        refresh_invalid: AtomicBool,
        pending_first: AtomicUsize,
        refresh_headers: StdMutex<Vec<(String, String)>>,
        checkin_status: StdMutex<Value>,
        checkin_claim: StdMutex<Value>,
        checkin_calls: AtomicUsize,
        heatmap: StdMutex<Value>,
        heatmap_calls: AtomicUsize,
        report_calls: AtomicUsize,
        report_bodies: StdMutex<Vec<Value>>,
    }

    impl Default for MockState {
        fn default() -> Self {
            Self {
                token_calls: AtomicUsize::new(0),
                account_calls: AtomicUsize::new(0),
                state_calls: AtomicUsize::new(0),
                refresh_calls: AtomicUsize::new(0),
                fail_account: AtomicBool::new(false),
                empty_uid: AtomicBool::new(false),
                refresh_invalid: AtomicBool::new(false),
                pending_first: AtomicUsize::new(0),
                refresh_headers: StdMutex::new(Vec::new()),
                checkin_status: StdMutex::new(json!({
                    "code": 0,
                    "data": {
                        "active": true,
                        "today_checked_in": false,
                        "streak_days": 1
                    }
                })),
                checkin_claim: StdMutex::new(json!({
                    "code": 0,
                    "data": { "credit": 100, "message": "签到成功" }
                })),
                checkin_calls: AtomicUsize::new(0),
                heatmap: StdMutex::new(json!({
                    "cells": [{ "date": "2000-01-01", "score": 0 }]
                })),
                heatmap_calls: AtomicUsize::new(0),
                report_calls: AtomicUsize::new(0),
                report_bodies: StdMutex::new(Vec::new()),
            }
        }
    }

    async fn spawn_mock() -> (
        WorkbuddyEndpoints,
        Arc<MockState>,
        tokio::task::JoinHandle<()>,
    ) {
        let state = Arc::new(MockState::default());
        let app_state = state.clone();
        let app = Router::new()
            .route(
                "/v2/plugin/auth/state",
                post(move || async move {
                    app_state.state_calls.fetch_add(1, Ordering::SeqCst);
                    Json(json!({
                        "code": 0,
                        "data": {
                            "state": "st-1",
                            "authUrl": "https://auth.example/authorize?state=st-1"
                        }
                    }))
                }),
            )
            .route(
                "/v2/plugin/auth/token",
                get(
                    |Query(params): Query<HashMap<String, String>>,
                     state: axum::extract::State<Arc<MockState>>| async move {
                        let _ = params;
                        let calls = state.token_calls.fetch_add(1, Ordering::SeqCst) + 1;
                        if calls <= state.pending_first.load(Ordering::SeqCst) {
                            return (
                                StatusCode::OK,
                                Json(json!({ "code": 11217, "msg": "login ing" })),
                            )
                                .into_response();
                        }
                        Json(json!({
                            "code": 0,
                            "data": {
                                "accessToken": " at-1 ",
                                "refreshToken": " rt-1 "
                            }
                        }))
                        .into_response()
                    },
                )
                .with_state(state.clone()),
            )
            .route(
                "/v2/plugin/login/account",
                get(
                    |headers: HeaderMap, state: axum::extract::State<Arc<MockState>>| async move {
                        state.account_calls.fetch_add(1, Ordering::SeqCst);
                        if state.fail_account.load(Ordering::SeqCst) {
                            return (
                                StatusCode::BAD_GATEWAY,
                                Json(json!({ "code": 500, "msg": "account failed" })),
                            )
                                .into_response();
                        }
                        let auth = headers
                            .get("authorization")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, "Bearer at-1");
                        let uid = if state.empty_uid.load(Ordering::SeqCst) {
                            "  "
                        } else {
                            " uid-1 "
                        };
                        Json(json!({
                            "code": 0,
                            "data": {
                                "uid": uid,
                                "nickname": " 小明 ",
                                "domain": " www.codebuddy.cn ",
                                "enterpriseId": " ent-1 "
                            }
                        }))
                        .into_response()
                    },
                )
                .with_state(state.clone()),
            )
            .route(
                "/v2/plugin/auth/token/refresh",
                post(
                    |headers: HeaderMap, state: axum::extract::State<Arc<MockState>>| async move {
                        state.refresh_calls.fetch_add(1, Ordering::SeqCst);
                        {
                            let mut captured = state.refresh_headers.lock().unwrap();
                            captured.clear();
                            for name in [
                                "authorization",
                                "x-user-id",
                                "x-refresh-token",
                                "x-auth-refresh-source",
                                "x-machine-id",
                                "x-session-id",
                            ] {
                                captured.push((
                                    name.to_string(),
                                    headers
                                        .get(name)
                                        .and_then(|value| value.to_str().ok())
                                        .unwrap_or("")
                                        .to_string(),
                                ));
                            }
                        }
                        if state.refresh_invalid.load(Ordering::SeqCst) {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({ "code": 401, "msg": "unauthorized" })),
                            )
                                .into_response();
                        }
                        Json(json!({
                            "code": 0,
                            "data": {
                                "accessToken": "at-2",
                                "refreshToken": "rt-2",
                                "expiresIn": 3600,
                                "domain": "www.workbuddy.ai"
                            }
                        }))
                        .into_response()
                    },
                )
                .with_state(state.clone()),
            );
        let app = app
            .route(
                CHECKIN_ACTIVITY_STATUS_PATH,
                post(|state: axum::extract::State<Arc<MockState>>| async move {
                    Json(state.checkin_status.lock().unwrap().clone())
                })
                .with_state(state.clone()),
            )
            .route(
                DAILY_CHECKIN_PATH_V2,
                post(|state: axum::extract::State<Arc<MockState>>| async move {
                    state.checkin_calls.fetch_add(1, Ordering::SeqCst);
                    Json(state.checkin_claim.lock().unwrap().clone())
                })
                .with_state(state.clone()),
            )
            .route(
                DAILY_CHECKIN_PATH_LEGACY,
                post(|state: axum::extract::State<Arc<MockState>>| async move {
                    state.checkin_calls.fetch_add(1, Ordering::SeqCst);
                    Json(state.checkin_claim.lock().unwrap().clone())
                })
                .with_state(state.clone()),
            )
            .route(
                GROWTH_HEATMAP_PATH,
                get(|state: axum::extract::State<Arc<MockState>>| async move {
                    state.heatmap_calls.fetch_add(1, Ordering::SeqCst);
                    Json(state.heatmap.lock().unwrap().clone())
                })
                .with_state(state.clone()),
            )
            .route(
                REPORT_PATH,
                post(
                    |state: axum::extract::State<Arc<MockState>>, body: String| async move {
                        state.report_calls.fetch_add(1, Ordering::SeqCst);
                        let body = serde_json::from_str(&body).unwrap_or(Value::String(body));
                        state.report_bodies.lock().unwrap().push(body);
                        Json(json!({ "code": 0, "data": {} }))
                    },
                )
                .with_state(state.clone()),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let endpoints = WorkbuddyEndpoints {
            chat_base: format!("http://{addr}"),
            billing_base: format!("http://{addr}"),
            origin: format!("http://{addr}"),
            accept_language: "zh-CN".to_string(),
            platform_label: "WorkBuddy".to_string(),
            client_version: "5.8.3".to_string(),
            cli_version: "2.179.0".to_string(),
        };
        (endpoints, state, handle)
    }

    fn manager(
        dir: &Path,
        region: WorkbuddyRegion,
        endpoints: WorkbuddyEndpoints,
    ) -> WorkbuddyOAuthManager {
        WorkbuddyOAuthManager::with_config(dir.to_path_buf(), region, endpoints, 0)
    }

    #[tokio::test]
    async fn login_requires_uid_and_persists_nothing_on_account_failure() {
        let (endpoints, mock, handle) = spawn_mock().await;
        let temp = tempdir().unwrap();
        let manager = manager(temp.path(), WorkbuddyRegion::Cn, endpoints);

        mock.fail_account.store(true, Ordering::SeqCst);
        let login = manager.start_login().await.unwrap();
        assert!(login.flow_id.starts_with("workbuddy_cn_"));
        assert!(matches!(
            manager.poll_for_token(&login.flow_id).await,
            Err(WorkbuddyOAuthError::Upstream { .. })
        ));
        assert!(manager.list_accounts().await.is_empty());
        assert!(!temp.path().join("workbuddy_cn_oauth_auth.json").exists());

        mock.fail_account.store(false, Ordering::SeqCst);
        mock.empty_uid.store(true, Ordering::SeqCst);
        let login = manager.start_login().await.unwrap();
        assert!(matches!(
            manager.poll_for_token(&login.flow_id).await,
            Err(WorkbuddyOAuthError::InvalidLogin(_))
        ));
        assert!(manager.list_accounts().await.is_empty());
        assert!(!temp.path().join("workbuddy_cn_oauth_auth.json").exists());

        handle.abort();
    }

    #[tokio::test]
    async fn pending_poll_is_throttled_and_completes_login() {
        let (endpoints, mock, handle) = spawn_mock().await;
        let temp = tempdir().unwrap();
        let manager = Arc::new(WorkbuddyOAuthManager::with_config(
            temp.path().to_path_buf(),
            WorkbuddyRegion::Cn,
            endpoints,
            50,
        ));
        mock.pending_first.store(1, Ordering::SeqCst);
        let login = manager.start_login().await.unwrap();

        assert!(manager
            .poll_for_token(&login.flow_id)
            .await
            .unwrap()
            .is_none());
        assert_eq!(mock.token_calls.load(Ordering::SeqCst), 1);
        assert!(manager
            .poll_for_token(&login.flow_id)
            .await
            .unwrap()
            .is_none());
        assert_eq!(mock.token_calls.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(60)).await;
        let info = manager
            .poll_for_token(&login.flow_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(info.id, "uid-1");
        assert_eq!(info.login, "小明");
        assert_eq!(info.domain, "www.codebuddy.cn");
        assert_eq!(mock.account_calls.load(Ordering::SeqCst), 1);

        let reloaded = WorkbuddyOAuthManager::new(temp.path().to_path_buf(), WorkbuddyRegion::Cn);
        assert_eq!(reloaded.list_accounts().await.len(), 1);
        handle.abort();
    }

    #[tokio::test]
    async fn same_uid_is_isolated_between_cn_and_global() {
        let (endpoints, mock, handle) = spawn_mock().await;
        let cn_dir = tempdir().unwrap();
        let global_dir = tempdir().unwrap();
        let cn = manager(cn_dir.path(), WorkbuddyRegion::Cn, endpoints.clone());
        let global = manager(global_dir.path(), WorkbuddyRegion::Global, endpoints);

        for manager in [&cn, &global] {
            let login = manager.start_login().await.unwrap();
            manager
                .poll_for_token(&login.flow_id)
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(cn.get_status().await.accounts.len(), 1);
        assert_eq!(global.get_status().await.accounts.len(), 1);
        assert!(cn_dir.path().join("workbuddy_cn_oauth_auth.json").exists());
        assert!(global_dir
            .path()
            .join("workbuddy_global_oauth_auth.json")
            .exists());
        assert_ne!(cn.storage_path, global.storage_path);

        cn.remove_account("uid-1").await.unwrap();
        assert!(cn.list_accounts().await.is_empty());
        assert_eq!(global.list_accounts().await.len(), 1);
        handle.abort();
    }

    #[tokio::test]
    async fn cancel_blocks_inflight_login_commit() {
        let (endpoints, mock, handle) = spawn_mock().await;
        let temp = tempdir().unwrap();
        let manager = Arc::new(manager(temp.path(), WorkbuddyRegion::Cn, endpoints));
        let login = manager.start_login().await.unwrap();
        let poll_manager = manager.clone();
        let flow_id = login.flow_id.clone();
        let task = tokio::spawn(async move { poll_manager.poll_for_token(&flow_id).await });
        assert!(manager.cancel_login(&login.flow_id).await);
        let result = task.await.unwrap();
        assert!(matches!(
            result,
            Err(WorkbuddyOAuthError::LoginSessionNotFound)
        ));
        assert!(manager.list_accounts().await.is_empty());
        assert!(!temp.path().join("workbuddy_cn_oauth_auth.json").exists());
        let _ = mock;
        handle.abort();
    }

    #[tokio::test]
    async fn refresh_uses_snapshot_headers_and_marks_invalid_refresh() {
        let (endpoints, mock, handle) = spawn_mock().await;
        let temp = tempdir().unwrap();
        let manager = manager(temp.path(), WorkbuddyRegion::Cn, endpoints);
        let login = manager.start_login().await.unwrap();
        manager
            .poll_for_token(&login.flow_id)
            .await
            .unwrap()
            .unwrap();

        // 登录得到的 expires_at == 0：不会主动刷新。
        assert_eq!(mock.refresh_calls.load(Ordering::SeqCst), 0);
        assert_eq!(manager.get_valid_token().await.unwrap(), "at-1");

        let token = manager
            .force_refresh_token_for_account("uid-1")
            .await
            .unwrap();
        assert_eq!(token, "at-2");
        let captured = mock.refresh_headers.lock().unwrap().clone();
        assert_eq!(captured[0].1, "");
        assert_eq!(captured[1].1, "");
        assert_eq!(captured[2].1, "rt-1");
        assert_eq!(captured[3].1, "plugin");
        assert_eq!(captured[4].1.len(), 36);
        assert_eq!(captured[5].1.len(), 36);
        assert_eq!(manager.list_accounts().await[0].domain, "www.workbuddy.ai");

        mock.refresh_invalid.store(true, Ordering::SeqCst);
        assert!(matches!(
            manager.refresh_after_upstream_401("uid-1", "at-2").await,
            Err(WorkbuddyOAuthError::ReauthRequired(_))
        ));
        let reloaded = WorkbuddyOAuthManager::new(temp.path().to_path_buf(), WorkbuddyRegion::Cn);
        assert!(reloaded.list_accounts().await[0].requires_reauth);
        handle.abort();
    }

    #[tokio::test]
    async fn cn_daily_reward_uses_status_and_treats_already_as_success() {
        let (endpoints, mock, handle) = spawn_mock().await;
        let temp = tempdir().unwrap();
        let manager = manager(temp.path(), WorkbuddyRegion::Cn, endpoints);
        let login = manager.start_login().await.unwrap();
        manager
            .poll_for_token(&login.flow_id)
            .await
            .unwrap()
            .unwrap();

        let claimed = manager
            .claim_daily_reward_for_account("uid-1")
            .await
            .unwrap();
        assert_eq!(claimed.status, "claimed");
        assert_eq!(claimed.points, 100.0);
        assert_eq!(mock.checkin_calls.load(Ordering::SeqCst), 1);

        *mock.checkin_status.lock().unwrap() = json!({
            "code": 0,
            "data": {
                "active": true,
                "today_checked_in": true,
                "streak_days": 2
            }
        });
        let already = manager
            .claim_daily_reward_for_account("uid-1")
            .await
            .unwrap();
        assert_eq!(already.status, "already");
        assert!(already.message.contains("2"));
        assert_eq!(mock.checkin_calls.load(Ordering::SeqCst), 1);

        handle.abort();
    }

    #[tokio::test]
    async fn global_daily_reward_reports_once_when_heatmap_is_unlit() {
        let (endpoints, mock, handle) = spawn_mock().await;
        let temp = tempdir().unwrap();
        let manager = manager(temp.path(), WorkbuddyRegion::Global, endpoints);
        let login = manager.start_login().await.unwrap();
        manager
            .poll_for_token(&login.flow_id)
            .await
            .unwrap()
            .unwrap();
        let today = chrono::Utc::now()
            .with_timezone(
                &chrono::FixedOffset::east_opt(8 * 60 * 60)
                    .expect("UTC+08:00 is a valid fixed offset"),
            )
            .format("%Y-%m-%d")
            .to_string();
        *mock.heatmap.lock().unwrap() = json!({
            "cells": [{ "date": today, "score": 0 }]
        });

        let submitted = manager
            .claim_daily_reward_for_account("uid-1")
            .await
            .unwrap();
        assert_eq!(submitted.status, "pending");
        assert!(submitted.message.contains("次日凌晨"));
        assert_eq!(mock.report_calls.load(Ordering::SeqCst), 1);
        let bodies = mock.report_bodies.lock().unwrap().clone();
        let event = &bodies[0][0];
        assert_eq!(event["eventCode"], "chat_request_send");
        assert_eq!(event["userId"], "uid-1");
        assert!(event.get("knowledgeId").is_none());
        assert!(event.get("knowledgeName").is_none());

        *mock.heatmap.lock().unwrap() = json!({
            "cells": [{ "date": today, "score": 1 }]
        });
        let already = manager
            .claim_daily_reward_for_account("uid-1")
            .await
            .unwrap();
        assert_eq!(already.status, "already");
        assert_eq!(mock.report_calls.load(Ordering::SeqCst), 1);

        handle.abort();
    }

    #[test]
    fn atomic_write_and_device_ids_are_stable() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("store.json");
        write_store_atomic(&path, "{\"v\":1}").unwrap();
        write_store_atomic(&path, "{\"v\":2}").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"v\":2}");
        let files: Vec<_> = fs::read_dir(temp.path()).unwrap().collect();
        assert_eq!(files.len(), 1);

        let cn = derive_device_id(WorkbuddyRegion::Cn, "machine", "u1");
        let global = derive_device_id(WorkbuddyRegion::Global, "machine", "u1");
        assert_eq!(cn.len(), 36);
        assert_ne!(cn, global);
    }

    #[test]
    fn parse_personal_balance_matches_upstream_shape() {
        let payload = json!({
            "Response": {
                "Data": {
                    "Accounts": [
                        {
                            "PackageName": "基础套餐",
                            "CycleCapacitySize": 1000,
                            "CycleCapacityRemain": 400,
                            "CycleCapacityUsed": 600
                        },
                        {
                            "PackageName": "加油包",
                            "CapacitySize": 500,
                            "CapacityRemain": 500
                        }
                    ]
                }
            }
        });
        let (remain, total) = parse_personal_balance(&payload);
        assert_eq!(total, 1500.0);
        assert_eq!(remain, 900.0);
    }

    #[test]
    fn package_remain_used_prefers_cycle_used() {
        let account = json!({
            "CycleCapacitySize": 1000,
            "CycleCapacityRemain": 900,
            "CycleCapacityUsed": 300
        });
        assert_eq!(package_remain_used(&account), (700, 1000));
    }

    #[test]
    fn parse_enterprise_balance_subtracts_used_and_clamps() {
        let payload = json!({
            "credit": 4.11,
            "limitNum": 2000,
            "cycleStartTime": "2026-10-01 00:00:00"
        });
        let (remain, total) = parse_enterprise_balance(&payload).unwrap();
        assert_eq!(total, 2000.0);
        assert!((remain - 1995.89).abs() < 1e-6);

        assert!(parse_enterprise_balance(&json!({ "credit": 1 })).is_err());

        let over = parse_enterprise_balance(&json!({ "credit": 9999, "limitNum": 100 })).unwrap();
        assert_eq!(over, (0.0, 100.0));
    }

    #[test]
    fn parse_v3_config_models_filters_non_chat_and_keeps_trial_banner() {
        let data = json!({
            "models": [
                { "id": "glm-5.3", "name": "GLM 5.3" },
                { "id": "disabled-model", "name": "X", "disabled": true },
                { "id": "nes-fast", "name": "NES" },
                { "id": "kling-video-v3", "name": "Kling" },
                { "id": "tiny-model", "name": "Tiny", "maxOutputTokens": 128 },
                { "id": "image-model", "name": "Image", "tags": ["text-to-image"] },
                { "modelId": "deepseek-v4.1-flash" }
            ],
            "productFeaturesConfig": {
                "ModelTrialBanner": {
                    "banners": [
                        { "modelId": "trial-x" },
                        { "modelId": "glm-5.3" }
                    ]
                }
            }
        });
        let models = parse_v3_config_models(&data);
        let ids: Vec<&str> = models.iter().map(|model| model.id.as_str()).collect();
        assert_eq!(ids, vec!["glm-5.3", "deepseek-v4.1-flash", "trial-x"]);
        assert_eq!(models[0].name, "GLM 5.3");
        assert_eq!(models[1].name, "deepseek-v4.1-flash");
    }

    #[test]
    fn parse_enterprise_models_keeps_cli_whitelist_order() {
        let data = json!({
            "agents": [
                { "name": "cli", "models": ["b-model", "a-model", "missing"] },
                { "name": "other", "models": ["c-model"] }
            ],
            "models": [
                { "id": "a-model", "name": "A" },
                { "id": "b-model", "name": "B" },
                { "id": "c-model" }
            ]
        });
        let models = parse_enterprise_models(&data);
        let ids: Vec<&str> = models.iter().map(|model| model.id.as_str()).collect();
        assert_eq!(ids, vec!["b-model", "a-model", "missing"]);
    }
}
