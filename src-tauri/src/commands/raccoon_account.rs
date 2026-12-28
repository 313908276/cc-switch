//! 小浣熊客户端（商汤小浣熊）官方账号的状态与专用命令。列表、切换、删除走授权中心的通用
//! `auth_*` 命令（provider id `raccoon_account`），这里只放小浣熊客户端特有的：收录当前登录、
//! 准备登录另一个账号、查运行状态、打开客户端。

use std::sync::Arc;

use crate::commands::auth::{map_raccoon_client_account, ManagedAuthAccount};
use crate::error::AppError;
use crate::services::raccoon_account::{
    RaccoonAccount, RaccoonAccountManager, RaccoonLiveState, RaccoonProfileInfo,
};

pub struct RaccoonAccountState(pub Arc<RaccoonAccountManager>);

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RaccoonImportResult {
    pub account: ManagedAuthAccount,
    pub created: bool,
}

/// 账号管理器都是同步文件操作（外加 tasklist 之类的子进程），放到阻塞线程池里跑。
pub(crate) async fn run_raccoon<T: Send + 'static>(
    manager: &Arc<RaccoonAccountManager>,
    job: impl FnOnce(&RaccoonAccountManager) -> Result<T, AppError> + Send + 'static,
) -> Result<T, String> {
    let manager = Arc::clone(manager);
    tokio::task::spawn_blocking(move || job(&manager))
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
}

/// 收录后用副本里的 token 查一次 `user_info`，把昵称 / 头像 / 身份补进账号表。查不到（离线、
/// token 失效）就保持本地兜底显示名，不影响已经收录的凭据快照。
async fn with_profile(
    manager: &Arc<RaccoonAccountManager>,
    account: RaccoonAccount,
) -> RaccoonAccount {
    let id = account.id.clone();
    let token = match run_raccoon(manager, move |manager| Ok(manager.access_token_for(&id))).await {
        Ok(Some(token)) => token,
        _ => return account,
    };
    let profile =
        match crate::proxy::providers::raccoon_oauth_auth::fetch_profile_with_token(&token).await {
            Ok(profile) => profile,
            Err(error) => {
                log::debug!("[RaccoonAccount] 查询账号资料失败，先显示本地名称: {error}");
                return account;
            }
        };
    let info = RaccoonProfileInfo {
        uid: Some(profile.uid).filter(|value| !value.trim().is_empty()),
        nickname: Some(profile.nickname).filter(|value| !value.trim().is_empty()),
        avatar_url: profile.avatar_url,
        office_identity: Some(profile.office_identity).filter(|value| !value.trim().is_empty()),
    };
    let id = account.id.clone();
    match run_raccoon(manager, move |manager| manager.apply_profile(&id, &info)).await {
        Ok(Some(updated)) => updated,
        _ => account,
    }
}

#[tauri::command]
pub async fn raccoon_account_live_state(
    state: tauri::State<'_, RaccoonAccountState>,
) -> Result<RaccoonLiveState, String> {
    run_raccoon(&state.0, |manager| Ok(manager.live_state())).await
}

/// 收录小浣熊客户端当前登录的账号（已收录的就更新副本）。
#[tauri::command]
pub async fn raccoon_account_import_current(
    state: tauri::State<'_, RaccoonAccountState>,
) -> Result<RaccoonImportResult, String> {
    let outcome = run_raccoon(&state.0, |manager| manager.import_current()).await?;
    let account_id = outcome.account.id.clone();
    let account = with_profile(&state.0, outcome.account).await;
    Ok(RaccoonImportResult {
        account: map_raccoon_client_account(account, Some(&account_id)),
        created: outcome.created,
    })
}

/// 收录当前账号后删掉客户端的 `auth.json`，客户端下次打开停在登录页（不调用服务端登出）。
/// 传了 `reauth_account_id` 就是「重新登录」这个账号：之后登回它时替换它的旧快照，
/// 结果经 `raccoon_account_live_state` 的 `reauth` 报一次。
#[tauri::command(rename_all = "camelCase")]
pub async fn raccoon_account_prepare_new_login(
    reauth_account_id: Option<String>,
    state: tauri::State<'_, RaccoonAccountState>,
) -> Result<Option<ManagedAuthAccount>, String> {
    let captured = run_raccoon(&state.0, move |manager| {
        match reauth_account_id.as_deref() {
            Some(account_id) => manager.prepare_reauth(account_id),
            None => manager.prepare_new_login(),
        }
    })
    .await?;
    let Some(account) = captured else {
        return Ok(None);
    };
    let account = with_profile(&state.0, account).await;
    Ok(Some(map_raccoon_client_account(account, None)))
}

/// 打开小浣熊客户端（登录新账号 / 切换后让用户直接看到结果）。
#[tauri::command]
pub async fn raccoon_account_open_app() -> Result<(), String> {
    tokio::task::spawn_blocking(|| {
        crate::services::raccoon_account::client::open_app().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}
