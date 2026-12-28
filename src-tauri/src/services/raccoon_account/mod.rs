//! 小浣熊桌面客户端（商汤小浣熊，`@raccoon/office-desktop`）的官方账号：在 CC Switch 里收录、切换。
//!
//! 小浣熊客户端自己完成登录，登录态只落在一个文件里（路径见 [`client`]）：
//!
//! ```text
//! ~/.office-raccoon/agent/config/auth.json   （Windows；macOS / Linux 走 appData，见 client 模块）
//! {"access_token": "<JWT>", "office_identity": "personal"}
//! ```
//!
//! JWT（`iss` 以 `/iam` 结尾）的 `sub`（`pu-…`）是账号的唯一标识，`exp` 是这份登录的到期时间。
//! 客户端启动时拿它调 `/api/web/auth/v1/user_info` 校验，401 / 业务码失效就当作已登出并删掉
//! `auth.json`。IAM token 不能续期：过期后客户端会清掉登录、回到登录页。
//!
//! 所以：
//! - 「切换账号」= 客户端退出时把目标账号快照里的 `auth.json` 原样写回去，用户重新打开客户端就是
//!   那个账号；
//! - 「登录另一个账号」= 先收录当前登录，再删掉 `auth.json`，客户端下次打开停在登录页；
//! - 「重新登录」= 同上的流程并记住目标账号，之后登回它时用新的登录替换旧快照（账号 id 不变，
//!   到期时间刷新、过期标记清掉；显示名等资料保留），登进了别的号按普通收录处理。
//!
//! 几条规矩（与 WorkBuddy 客户端账号一致）：
//! - 快照只在本机有效：账号表存在 CC Switch 配置目录（`raccoon_accounts.json`，0600），不参与云同步。
//! - 切换前客户端必须已退出：运行中的客户端会把内存里的登录写回去，覆盖刚写好的快照。
//! - 切换前先把当前那份 `auth.json` 收回到它对应账号的副本（客户端可能已经换过 token）；
//!   认不出账号的原样暂存到 stash 文件，切走也不会丢。
//! - 查看状态只刷新已收录的号：客户端没收录过的登录不自动收进账号表，由用户点「收录」显式收进来。
//!   用户主动发起的新登录和重新登录照常收录。
//! - 从 CC Switch 删账号只删自己的副本，不替客户端登出。
//! - 显示名（昵称 / 头像 / 数字 uid）来自 `user_info`，由命令层在收录后异步补上；离线时退回
//!   `小浣熊 (sub 前 8 位)`，下次再收录时更新，不会因为查不到资料而收不进来。

pub(crate) mod client;
#[cfg(test)]
mod tests;

use crate::sync_utils::MutexExt;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::AppError;

const STORE_FILENAME: &str = "raccoon_accounts.json";
/// 认不出账号的 `auth.json` 被换掉前原样暂存到这里（同目录）。
const STASH_FILENAME: &str = "raccoon_account_stash.json";
/// 点「重新登录」后这么久内出现的新登录才按重新登录处理，过了就当普通收录。
const REAUTH_WINDOW: Duration = Duration::from_secs(30 * 60);
/// 「重新登录」的结果留这么久给界面读（界面按 `id` 只提示一次）。
const REAUTH_NOTICE: Duration = Duration::from_secs(10 * 60);

/// 客户端凭据文件路径。测试用临时目录覆盖，绝不碰真实文件。
#[derive(Debug, Clone)]
pub struct RaccoonPaths {
    /// `<profile 根>/agent/config/auth.json`
    pub auth_json: PathBuf,
}

impl RaccoonPaths {
    pub fn system() -> Self {
        Self {
            auth_json: client::auth_json_path(),
        }
    }
}

/// 客户端 `auth.json` 的原样字节（base64 存在账号表里）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Bundle {
    auth_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccountData {
    /// JWT 的 `sub`（`pu-…`），账号的唯一标识
    id: String,
    /// `user_info` 返回的数字 uid（只用于展示 / 对照，不参与识别）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uid: Option<String>,
    /// 显示名（`user_info` 的 `name`）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nickname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    avatar_url: Option<String>,
    /// `personal` / 企业身份等（来自 `auth.json` 或 `user_info`）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    office_identity: Option<String>,
    /// JWT 的 `exp`（秒）；过了客户端会清掉登录，需要重新登录
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    bundle: Bundle,
    /// 第一次收录的时间（秒）
    added_at: i64,
    /// 最近一次收回副本的时间（秒）
    captured_at: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    accounts: BTreeMap<String, AccountData>,
    /// 用户手动删掉的账号 id：别再被自动收录悄悄加回来（切换时例外，见 `absorb_known`）。
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    dismissed: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RaccoonAccount {
    pub id: String,
    /// 界面上显示的名字：昵称 > `小浣熊 (sub 前 8 位)`
    pub login: String,
    pub avatar_url: Option<String>,
    pub office_identity: Option<String>,
    pub expires_at: Option<i64>,
    pub added_at: i64,
    pub captured_at: i64,
    /// 登录已经过期（JWT `exp` 已过）：客户端会当作未登录，切不过去
    pub expired: bool,
}

impl RaccoonAccount {
    pub fn label(&self) -> String {
        self.login.clone()
    }
}

impl From<&AccountData> for RaccoonAccount {
    fn from(data: &AccountData) -> Self {
        Self {
            id: data.id.clone(),
            login: account_label(data.nickname.as_deref(), &data.id),
            avatar_url: data.avatar_url.clone(),
            office_identity: data.office_identity.clone(),
            expires_at: data.expires_at,
            added_at: data.added_at,
            captured_at: data.captured_at,
            expired: data
                .expires_at
                .is_some_and(|at| at <= chrono::Utc::now().timestamp()),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RaccoonAccountStatus {
    pub accounts: Vec<RaccoonAccount>,
    /// 客户端当前登录的已收录账号 id
    pub current_account_id: Option<String>,
}

/// 小浣熊客户端此刻的运行与登录状态（界面提示用）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RaccoonLiveState {
    /// 检测到安装包、数据目录、凭据文件或运行中进程
    pub installed: bool,
    pub running: bool,
    /// `auth.json` 在且能读出登录凭据
    pub signed_in: bool,
    /// 认得出当前登录的账号（JWT 里有 `sub`）
    pub recognized: bool,
    /// 当前登录已经收录过
    pub imported: bool,
    /// 当前登录还没收录时给出它的显示名，界面凭它提示用户点「收录」
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uncollected_login: Option<String>,
    /// 最近一次「重新登录」的结果（留一会儿，界面按 `id` 只提示一次）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reauth: Option<RaccoonReauthOutcome>,
}

/// 「重新登录」的结果：登回了原来的号（替换了它的快照），还是登进了别的号（按普通收录处理）。
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RaccoonReauthOutcome {
    /// 这次结果的标识（完成时刻，毫秒）
    pub id: i64,
    /// 发起重新登录的账号
    pub target_id: String,
    pub target_login: String,
    /// 实际登进来的账号
    pub account_id: String,
    pub login: String,
    /// 登回的就是目标账号
    pub same_account: bool,
    /// 登进了别的号，而且是新收录的
    pub created: bool,
}

/// `user_info` 里补显示名用的资料（非敏感）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RaccoonProfileInfo {
    pub uid: Option<String>,
    pub nickname: Option<String>,
    pub avatar_url: Option<String>,
    pub office_identity: Option<String>,
}

/// 等着客户端出现新登录的「重新登录」或「登录另一个账号」：用户自己点的加号流程，
/// 登进来的新号照常收录（查看状态不自动收录没见过的号，这两个流程是例外）。
struct PendingReauth {
    /// 重新登录的账号；`None` 是「登录另一个账号」，只等一个发起时之外的号
    target: Option<String>,
    /// 发起时客户端这边那份登录（`auth.json` 的 base64）和它的账号 id：没变就不算新登录
    baseline_bundle: Option<Bundle>,
    baseline_id: Option<String>,
    started: Instant,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportOutcome {
    pub account: RaccoonAccount,
    /// 新收录的（否则是更新了已有账号的副本）
    pub created: bool,
}

/// 从 `auth.json` 的 JWT 里认出来的身份。
#[derive(Debug, Clone, PartialEq)]
struct Identity {
    id: String,
    expires_at: Option<i64>,
    office_identity: Option<String>,
}

enum LiveLogin {
    /// 没有 `auth.json`
    None,
    Known {
        bundle: Bundle,
        identity: Identity,
    },
    /// 读得到 `auth.json` 但认不出账号（没有 JWT `sub`、格式变了）
    Unrecognized(Bundle),
}

pub type RunningCheck = Arc<dyn Fn() -> bool + Send + Sync>;
pub type InstalledCheck = Arc<dyn Fn() -> bool + Send + Sync>;

enum PathsSource {
    System,
    Fixed(Box<RaccoonPaths>),
}

impl PathsSource {
    fn resolve(&self) -> RaccoonPaths {
        match self {
            Self::System => RaccoonPaths::system(),
            Self::Fixed(paths) => (**paths).clone(),
        }
    }
}

pub struct RaccoonAccountManager {
    data_dir: PathBuf,
    paths: PathsSource,
    running: RunningCheck,
    installed: InstalledCheck,
    /// 账号表；同时充当所有改动（含写客户端 `auth.json`）的互斥锁
    store: Mutex<StoreFile>,
    /// 进行中的「重新登录」（只在内存里；先拿 `store` 锁再拿它）
    reauth: Mutex<Option<PendingReauth>>,
    /// 最近一次「重新登录」的结果和完成时刻
    reauth_outcome: Mutex<Option<(Instant, RaccoonReauthOutcome)>>,
}

impl RaccoonAccountManager {
    pub fn new(data_dir: PathBuf) -> Self {
        Self::with_source(
            data_dir,
            PathsSource::System,
            Arc::new(client::is_running),
            Arc::new(client::is_installed),
        )
    }

    pub fn with_checks(
        data_dir: PathBuf,
        paths: RaccoonPaths,
        running: RunningCheck,
        installed: InstalledCheck,
    ) -> Self {
        Self::with_source(
            data_dir,
            PathsSource::Fixed(Box::new(paths)),
            running,
            installed,
        )
    }

    fn with_source(
        data_dir: PathBuf,
        paths: PathsSource,
        running: RunningCheck,
        installed: InstalledCheck,
    ) -> Self {
        let path = data_dir.join(STORE_FILENAME);
        let store = crate::config::load_json_or_set_aside(&path, "RaccoonAccount");
        Self {
            data_dir,
            paths,
            running,
            installed,
            store: Mutex::new(store),
            reauth: Mutex::new(None),
            reauth_outcome: Mutex::new(None),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StoreFile> {
        self.store.lock_recover()
    }

    /// 列出账号，只刷新已收录的号（客户端可能刷新过 token）；没收录过的登录由用户显式收录。
    /// 用户主动发起的新登录和重新登录照常在这里了结。只写 CC Switch 自己的账号表，
    /// 绝不碰客户端的凭据文件。
    pub fn status(&self) -> Result<RaccoonAccountStatus, AppError> {
        let mut store = self.lock();
        let mut current_account_id = None;
        let mut dirty = false;
        match self.read_live() {
            Ok(LiveLogin::Known { bundle, identity }) => {
                if let Some(pending) = self.take_settled_reauth(&bundle, &identity) {
                    let account = self.settle_reauth(&mut store, pending, bundle, identity);
                    dirty = true;
                    current_account_id = Some(account.id);
                } else {
                    let (id, changed) = absorb_known(&mut store, bundle, identity, false, false);
                    dirty |= changed;
                    current_account_id = id;
                }
            }
            Ok(_) => {}
            Err(error) => {
                log::warn!("[RaccoonAccount] 读取小浣熊客户端当前登录失败: {error}");
            }
        }
        if dirty {
            self.persist(&store)?;
        }
        Ok(RaccoonAccountStatus {
            accounts: sorted_accounts(&store),
            current_account_id,
        })
    }

    pub fn live_state(&self) -> RaccoonLiveState {
        let running = (self.running)();
        let installed = running || (self.installed)();
        if !installed {
            return RaccoonLiveState {
                installed: false,
                running: false,
                signed_in: false,
                recognized: false,
                imported: false,
                uncollected_login: None,
                reauth: None,
            };
        }

        let mut store = self.lock();
        let mut dirty = false;
        let (signed_in, recognized, imported, uncollected_login) = match self.read_live() {
            Ok(LiveLogin::Known { bundle, identity }) => {
                // 等着重新登录时顺手收下新登录，好把结果告诉界面
                if let Some(pending) = self.take_settled_reauth(&bundle, &identity) {
                    self.settle_reauth(&mut store, pending, bundle, identity.clone());
                    dirty = true;
                }
                let imported = store.accounts.contains_key(&identity.id);
                let label = store
                    .accounts
                    .get(&identity.id)
                    .map(|data| account_label(data.nickname.as_deref(), &data.id))
                    .unwrap_or_else(|| account_label(None, &identity.id));
                (
                    true,
                    true,
                    imported,
                    if imported { None } else { Some(label) },
                )
            }
            Ok(LiveLogin::Unrecognized(_)) => (true, false, false, None),
            Ok(LiveLogin::None) | Err(_) => (false, false, false, None),
        };
        if dirty {
            if let Err(error) = self.persist(&store) {
                log::warn!("[RaccoonAccount] 保存重新登录的账号失败: {error}");
            }
        }

        let reauth = {
            let mut outcome = self.reauth_outcome.lock_recover();
            if outcome
                .as_ref()
                .is_some_and(|(at, _)| at.elapsed() > REAUTH_NOTICE)
            {
                *outcome = None;
            }
            outcome.as_ref().map(|(_, outcome)| outcome.clone())
        };
        RaccoonLiveState {
            installed,
            running,
            signed_in,
            recognized,
            imported,
            uncollected_login,
            reauth,
        }
    }

    /// 收录客户端当前登录的账号（已收录的就更新副本）。
    pub fn import_current(&self) -> Result<ImportOutcome, AppError> {
        let mut store = self.lock();
        match self.read_live()? {
            LiveLogin::Known { bundle, identity } => {
                let created = !store.accounts.contains_key(&identity.id);
                let account = if let Some(pending) = self.take_settled_reauth(&bundle, &identity) {
                    self.settle_reauth(&mut store, pending, bundle, identity)
                } else {
                    // 手动收录是明确意愿，解除之前的「删除」标记
                    store.dismissed.remove(&identity.id);
                    upsert(&mut store, bundle, identity)
                };
                self.persist(&store)?;
                Ok(ImportOutcome { account, created })
            }
            LiveLogin::Unrecognized(bundle) => {
                self.stash_unrecognized(&bundle)?;
                Err(unrecognized_error())
            }
            LiveLogin::None => {
                let paths = self.paths.resolve();
                log::info!(
                    "[RaccoonAccount] 未检测到小浣熊客户端已登录账号（已检查 {}）",
                    paths.auth_json.display(),
                );
                Err(not_signed_in_error())
            }
        }
    }

    /// 把客户端登录换成这个账号：确认客户端未运行 → 收回当前那份 → 原子还原目标快照 → 读回校验。
    /// 已经是它时什么都不写。
    pub fn switch_to(&self, account_id: &str) -> Result<(), AppError> {
        let mut store = self.lock();
        let target = store
            .accounts
            .get(account_id)
            .cloned()
            .ok_or_else(|| account_not_found(account_id))?;
        if RaccoonAccount::from(&target).expired {
            return Err(expired_error());
        }
        self.ensure_quiet()?;

        let live = self.read_live()?;
        let previous = match &live {
            LiveLogin::Known { bundle, .. } | LiveLogin::Unrecognized(bundle) => {
                Some(bundle.clone())
            }
            LiveLogin::None => None,
        };
        let current = match live {
            LiveLogin::Known { bundle, identity } => {
                let id = identity.id.clone();
                if let Some(pending) = self.take_settled_reauth(&bundle, &identity) {
                    // 等着的重新登录先了结，再切走
                    self.settle_reauth(&mut store, pending, bundle, identity);
                    self.persist(&store)?;
                } else {
                    // 当前登着的号即便之前被删过也要收回来，免得切走后这份登录彻底丢了
                    let was_dismissed = store.dismissed.remove(&id);
                    if was_dismissed
                        || store.accounts.get(&id).map(|data| &data.bundle) != Some(&bundle)
                    {
                        upsert(&mut store, bundle, identity);
                        self.persist(&store)?;
                    }
                }
                Some(id)
            }
            LiveLogin::Unrecognized(bundle) => {
                self.stash_unrecognized(&bundle)?;
                None
            }
            LiveLogin::None => None,
        };
        if current.as_deref() == Some(account_id) {
            return Ok(());
        }
        // 切走以后客户端登的换成了别的号，还没等到的「重新登录」作废
        self.clear_reauth();
        // 收回后用最新的副本（目标就是刚收回的那个时上面已经返回了）
        let target_bundle = store
            .accounts
            .get(account_id)
            .map(|data| data.bundle.clone())
            .unwrap_or(target.bundle);

        if let Err(error) = self.restore(&target_bundle) {
            // 尽量把原来那份放回去，免得客户端落在半新半旧的状态
            if let Some(previous) = &previous {
                if let Err(rollback) = self.restore(previous) {
                    log::error!("[RaccoonAccount] 切换失败后回滚也失败: {rollback}");
                }
            }
            return Err(error);
        }
        if !self.verify(&target_bundle)? {
            return Err(AppError::localized(
                "raccoon.account.write_verify_failed",
                "写入后核对不一致，小浣熊客户端的登录可能没有切换成功。",
                "The written sign-in did not verify; the Raccoon client may not have switched accounts.",
            ));
        }
        log::info!("[RaccoonAccount] 已切换小浣熊客户端登录");
        Ok(())
    }

    /// 让客户端下次打开时停在登录页，好登录另一个账号：先收录当前账号，再删掉 `auth.json`
    /// （和客户端自己登出一样只动本机文件，不调用服务端登出）。
    pub fn prepare_new_login(&self) -> Result<Option<RaccoonAccount>, AppError> {
        self.prepare_login(None)
    }

    /// 「重新登录」这个账号：走登录另一个账号的流程（收录当前登录 → 删掉 `auth.json`），并记住
    /// 目标。之后收录到的新登录如果就是它，用新的 `auth.json` 替换它的旧快照（账号 id、收录
    /// 时间、显示名不变）；登进了别的号就按普通收录处理。两种结果都经 `live_state` 的 `reauth`
    /// 告诉界面。
    ///
    /// 客户端正在运行时照样返回「正在运行」的错误、不删 `auth.json`，但目标已经记下：
    /// 用户直接在客户端里退出再登录这个号，也会替换快照。
    pub fn prepare_reauth(&self, account_id: &str) -> Result<Option<RaccoonAccount>, AppError> {
        self.prepare_login(Some(account_id))
    }

    fn prepare_login(
        &self,
        reauth_target: Option<&str>,
    ) -> Result<Option<RaccoonAccount>, AppError> {
        let mut store = self.lock();
        if let Some(target) = reauth_target {
            if !store.accounts.contains_key(target) {
                return Err(account_not_found(target));
            }
        }

        let live = self.read_live();
        let (baseline_bundle, baseline_id) = match &live {
            Ok(LiveLogin::Known { bundle, identity }) => {
                (Some(bundle.clone()), Some(identity.id.clone()))
            }
            Ok(LiveLogin::Unrecognized(bundle)) => (Some(bundle.clone()), None),
            Ok(LiveLogin::None) | Err(_) => (None, None),
        };
        // 新的一轮：旧结果不再提示；普通的「登录另一个账号」也会取消之前没等到的重新登录，
        // 改为等一个新号（登进来后照常收录，不靠查看状态自动收录）
        *self.reauth_outcome.lock_recover() = None;
        *self.reauth.lock_recover() = Some(PendingReauth {
            target: reauth_target.map(str::to_string),
            baseline_bundle,
            baseline_id,
            started: Instant::now(),
        });
        self.ensure_quiet()?;
        let captured = match live? {
            LiveLogin::Known { bundle, identity } => {
                store.dismissed.remove(&identity.id);
                let account = upsert(&mut store, bundle, identity);
                self.persist(&store)?;
                Some(account)
            }
            LiveLogin::Unrecognized(bundle) => {
                self.stash_unrecognized(&bundle)?;
                None
            }
            LiveLogin::None => return Ok(None),
        };
        self.clear_auth_file()?;
        Ok(captured)
    }

    /// 只删 CC Switch 里的副本，不碰客户端的 `auth.json`。记进 `dismissed`，这样即便它正是
    /// 客户端当前登着的号，也不会被自动收录马上加回来（想找回点「收录」即可）。
    pub fn remove(&self, account_id: &str) -> Result<(), AppError> {
        let mut store = self.lock();
        if store.accounts.remove(account_id).is_none() {
            return Err(account_not_found(account_id));
        }
        store.dismissed.insert(account_id.to_string());
        let mut pending = self.reauth.lock_recover();
        if pending
            .as_ref()
            .is_some_and(|p| p.target.as_deref() == Some(account_id))
        {
            *pending = None;
        }
        drop(pending);
        self.persist(&store)
    }

    /// 取这个账号副本里的 `access_token`，给命令层查 `user_info` 补显示名用（不外传、不落日志）。
    pub fn access_token_for(&self, account_id: &str) -> Option<String> {
        let store = self.lock();
        let data = store.accounts.get(account_id)?;
        let bytes = decode(&data.bundle.auth_json).ok()?;
        let doc: Value = serde_json::from_slice(&bytes).ok()?;
        token_from_doc(&doc)
    }

    /// 把 `user_info` 查到的显示资料记进账号表。空白值不覆盖旧值；账号不在表里时返回 `None`。
    pub fn apply_profile(
        &self,
        account_id: &str,
        profile: &RaccoonProfileInfo,
    ) -> Result<Option<RaccoonAccount>, AppError> {
        let mut store = self.lock();
        let mut changed = false;
        let account = {
            let Some(entry) = store.accounts.get_mut(account_id) else {
                return Ok(None);
            };
            let clean = |value: &Option<String>| {
                value
                    .as_deref()
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .map(ToString::to_string)
            };
            if let Some(uid) = clean(&profile.uid) {
                if entry.uid.as_deref() != Some(uid.as_str()) {
                    entry.uid = Some(uid);
                    changed = true;
                }
            }
            if let Some(nickname) = clean(&profile.nickname) {
                if entry.nickname.as_deref() != Some(nickname.as_str()) {
                    entry.nickname = Some(nickname);
                    changed = true;
                }
            }
            if let Some(avatar) = clean(&profile.avatar_url)
                .filter(|url| url.starts_with("http://") || url.starts_with("https://"))
            {
                if entry.avatar_url.as_deref() != Some(avatar.as_str()) {
                    entry.avatar_url = Some(avatar);
                    changed = true;
                }
            }
            if let Some(office_identity) = clean(&profile.office_identity) {
                if entry.office_identity.as_deref() != Some(office_identity.as_str()) {
                    entry.office_identity = Some(office_identity);
                    changed = true;
                }
            }
            RaccoonAccount::from(&*entry)
        };
        if changed {
            self.persist(&store)?;
        }
        Ok(Some(account))
    }

    // ---------- 内部 ----------

    fn clear_reauth(&self) {
        *self.reauth.lock_recover() = None;
    }

    /// 有进行中的「重新登录」且出现了它要等的新登录时，取出它。
    /// 新登录指：登的就是目标、且和发起时那份不同；或者登进了发起时之外的另一个号。
    /// 发起时那个号自己刷新 token 不算（还在等）。超时的直接作废。
    fn take_settled_reauth(&self, bundle: &Bundle, identity: &Identity) -> Option<PendingReauth> {
        let mut pending = self.reauth.lock_recover();
        let settled = match pending.as_ref() {
            None => return None,
            Some(p) if p.started.elapsed() > REAUTH_WINDOW => {
                *pending = None;
                return None;
            }
            Some(p) if p.target.as_deref() == Some(identity.id.as_str()) => {
                p.baseline_bundle.as_ref() != Some(bundle)
            }
            Some(p) => p.baseline_id.as_deref() != Some(identity.id.as_str()),
        };
        if settled {
            pending.take()
        } else {
            None
        }
    }

    /// 收下重新登录（或登录另一个账号）得到的新登录；重新登录的记下结果等 `live_state` 报给界面。
    fn settle_reauth(
        &self,
        store: &mut StoreFile,
        pending: PendingReauth,
        bundle: Bundle,
        identity: Identity,
    ) -> RaccoonAccount {
        let Some(target) = pending.target else {
            // 登录另一个账号：新号收录即可，界面会在账号列表里看到它
            store.dismissed.remove(&identity.id);
            let account = upsert(store, bundle, identity);
            log::info!("[RaccoonAccount] 已收录新登录的账号");
            return account;
        };
        let target_login = store
            .accounts
            .get(&target)
            .map(|data| RaccoonAccount::from(data).label())
            .unwrap_or_else(|| target.clone());
        let same_account = identity.id == target && store.accounts.contains_key(&target);
        let created = !store.accounts.contains_key(&identity.id);
        store.dismissed.remove(&identity.id);
        // 同一个号时 `upsert` 就是替换快照：账号 id、收录时间、昵称、头像不变，到期时间换成新
        // 会话的，过期状态随之清掉。
        let account = upsert(store, bundle, identity);
        log::info!(
            "[RaccoonAccount] 重新登录完成（{}）",
            if same_account {
                "同一账号，已替换快照"
            } else {
                "登进了另一个账号"
            }
        );
        *self.reauth_outcome.lock_recover() = Some((
            Instant::now(),
            RaccoonReauthOutcome {
                id: chrono::Utc::now().timestamp_millis(),
                target_id: target,
                target_login,
                account_id: account.id.clone(),
                login: account.label(),
                same_account,
                created: !same_account && created,
            },
        ));
        account
    }

    /// 小浣熊客户端没在运行。
    fn ensure_quiet(&self) -> Result<(), AppError> {
        if (self.running)() {
            return Err(AppError::localized(
                "raccoon.account.running",
                "小浣熊客户端正在运行。请先完全退出小浣熊客户端（含系统托盘），再切换账号或登录另一个账号；切换完成后重新打开客户端即可。",
                "The Raccoon client is running. Quit it completely (including the system tray) before switching or adding another account; reopen it after switching.",
            ));
        }
        Ok(())
    }

    fn read_live(&self) -> Result<LiveLogin, AppError> {
        let paths = self.paths.resolve();
        let bytes = match std::fs::read(&paths.auth_json) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LiveLogin::None)
            }
            Err(error) => return Err(AppError::io(&paths.auth_json, error)),
        };
        let bundle = Bundle {
            auth_json: STANDARD.encode(&bytes),
        };
        let identity = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|doc| identity_from_doc(&doc));
        Ok(match identity {
            Some(identity) => LiveLogin::Known { bundle, identity },
            None => LiveLogin::Unrecognized(bundle),
        })
    }

    /// 把一份快照写回客户端的 `auth.json`（临时文件 + rename，0600）。客户端要求 `auth.json`
    /// 不是符号链接，所以现有的如果是软链就先删掉再写真实文件。
    fn restore(&self, bundle: &Bundle) -> Result<(), AppError> {
        let bytes = decode(&bundle.auth_json)?;
        let paths = self.paths.resolve();
        let is_symlink = std::fs::symlink_metadata(&paths.auth_json)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false);
        if is_symlink {
            let _ = std::fs::remove_file(&paths.auth_json);
        }
        crate::config::atomic_write_private(&paths.auth_json, &bytes)
    }

    fn verify(&self, bundle: &Bundle) -> Result<bool, AppError> {
        let expected = decode(&bundle.auth_json)?;
        let paths = self.paths.resolve();
        Ok(std::fs::read(&paths.auth_json).ok().as_deref() == Some(expected.as_slice()))
    }

    fn clear_auth_file(&self) -> Result<(), AppError> {
        let paths = self.paths.resolve();
        match std::fs::remove_file(&paths.auth_json) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(AppError::io(&paths.auth_json, error)),
        }
    }

    fn stash_unrecognized(&self, bundle: &Bundle) -> Result<(), AppError> {
        let content = serde_json::to_vec_pretty(&serde_json::json!({
            "bundle": bundle,
            "saved_at": chrono::Utc::now().timestamp_millis(),
        }))
        .map_err(|source| AppError::JsonSerialize { source })?;
        crate::config::atomic_write_private(&self.data_dir.join(STASH_FILENAME), &content)
    }

    fn persist(&self, store: &StoreFile) -> Result<(), AppError> {
        let snapshot = StoreFile {
            version: 1,
            accounts: store.accounts.clone(),
            dismissed: store.dismissed.clone(),
        };
        let content = serde_json::to_vec_pretty(&snapshot)
            .map_err(|source| AppError::JsonSerialize { source })?;
        crate::config::atomic_write_private(&self.data_dir.join(STORE_FILENAME), &content)
    }
}

/// 把识别出的当前登录并进账号表。返回它的 id 和账号表是否真的变了（变了才需要落盘）。
/// `import_unknown` 为 false 时，没收录的号不自动收录（查看状态只刷新已收录的号，没见过的
/// 等用户点「收录」，不会自己冒出来）。
/// `import_dismissed` 为 false 时，用户删过的号不会被自动加回来；切换 / 收录等明确意愿为 true。
fn absorb_known(
    store: &mut StoreFile,
    bundle: Bundle,
    identity: Identity,
    import_unknown: bool,
    import_dismissed: bool,
) -> (Option<String>, bool) {
    let id = identity.id.clone();
    if let Some(existing) = store.accounts.get(&id) {
        // 已收录：只有快照或明文字段真的变了才算「变化」，避免每次轮询都写盘
        let unchanged = existing.bundle == bundle
            && existing.expires_at == identity.expires_at
            && (identity.office_identity.is_none()
                || existing.office_identity == identity.office_identity);
        if unchanged {
            return (Some(id), false);
        }
        upsert(store, bundle, identity);
        return (Some(id), true);
    }
    if store.dismissed.contains(&id) && !import_dismissed {
        return (None, false);
    }
    if !import_unknown {
        // 没收录的号：查看状态不自动收录，等用户点「收录」
        return (None, false);
    }
    store.dismissed.remove(&id);
    upsert(store, bundle, identity);
    (Some(id), true)
}

fn upsert(store: &mut StoreFile, bundle: Bundle, identity: Identity) -> RaccoonAccount {
    let now = chrono::Utc::now().timestamp();
    let entry = store
        .accounts
        .entry(identity.id.clone())
        .or_insert_with(|| AccountData {
            id: identity.id.clone(),
            uid: None,
            nickname: None,
            avatar_url: None,
            office_identity: identity.office_identity.clone(),
            expires_at: identity.expires_at,
            bundle: bundle.clone(),
            added_at: now,
            captured_at: now,
        });
    entry.bundle = bundle;
    entry.captured_at = now;
    entry.expires_at = identity.expires_at;
    if identity.office_identity.is_some() {
        entry.office_identity = identity.office_identity;
    }
    RaccoonAccount::from(&*entry)
}

fn sorted_accounts(store: &StoreFile) -> Vec<RaccoonAccount> {
    let mut accounts: Vec<RaccoonAccount> =
        store.accounts.values().map(RaccoonAccount::from).collect();
    accounts.sort_by(|a, b| a.added_at.cmp(&b.added_at).then_with(|| a.id.cmp(&b.id)));
    accounts
}

fn account_label(nickname: Option<&str>, id: &str) -> String {
    if let Some(nickname) = nickname.map(str::trim).filter(|text| !text.is_empty()) {
        return nickname.to_string();
    }
    let tail = id.strip_prefix("pu-").unwrap_or(id);
    let short: String = tail.chars().take(8).collect();
    format!("小浣熊 ({short})")
}

fn token_from_doc(doc: &Value) -> Option<String> {
    ["access_token", "token", "auth_token"]
        .iter()
        .find_map(|key| {
            doc.get(*key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(ToString::to_string)
        })
}

fn jwt_claims(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    if parts.next().is_none() || parts.next().is_some() {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .ok()
        .or_else(|| URL_SAFE.decode(payload).ok())?;
    serde_json::from_slice(&bytes).ok()
}

fn identity_from_doc(doc: &Value) -> Option<Identity> {
    let token = token_from_doc(doc)?;
    let claims = jwt_claims(&token)?;
    let id = claims
        .get("sub")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())?
        .to_string();
    let expires_at = claims
        .get("exp")
        .and_then(Value::as_i64)
        .filter(|value| *value > 0);
    let office_identity = doc
        .get("office_identity")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(ToString::to_string);
    Some(Identity {
        id,
        expires_at,
        office_identity,
    })
}

fn decode(content: &str) -> Result<Vec<u8>, AppError> {
    STANDARD
        .decode(content)
        .map_err(|error| AppError::Message(format!("小浣熊账号副本已损坏: {error}")))
}

fn account_not_found(account_id: &str) -> AppError {
    AppError::Message(format!("找不到这个小浣熊客户端账号: {account_id}"))
}

fn not_signed_in_error() -> AppError {
    AppError::localized(
        "raccoon.account.not_signed_in",
        "小浣熊客户端当前没有登录。请先在客户端里登录，再回来收录。",
        "The Raccoon client is not signed in. Sign in in the client first, then add the account here.",
    )
}

fn unrecognized_error() -> AppError {
    AppError::localized(
        "raccoon.account.unrecognized",
        "认不出小浣熊客户端当前登录的账号（登录文件格式可能变了），暂时无法收录；这份凭据已原样暂存。",
        "Couldn't recognize the account the Raccoon client is signed in with (the auth file format may have changed). It was stashed as-is but can't be added yet.",
    )
}

fn expired_error() -> AppError {
    AppError::localized(
        "raccoon.account.expired",
        "这个账号的登录已过期（小浣熊客户端不会续期已保存的登录），请重新登录这个账号后再收录。",
        "This account's sign-in has expired (the Raccoon client does not renew saved sign-ins). Sign in again, then add it again.",
    )
}
