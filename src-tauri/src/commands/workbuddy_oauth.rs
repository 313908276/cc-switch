//! WorkBuddy 国内版 / 国际版 OAuth 托管账号命令状态与映射。

use std::sync::Arc;

use tauri::State;

use crate::commands::auth::ManagedAuthAccount;
use crate::proxy::providers::workbuddy_oauth_auth::{
    WorkbuddyAccountInfo, WorkbuddyDailyRewardResult, WorkbuddyOAuthManager, WorkbuddyQuotaSnapshot,
};

pub struct WorkbuddyCnOAuthState(pub Arc<WorkbuddyOAuthManager>);
pub struct WorkbuddyGlobalOAuthState(pub Arc<WorkbuddyOAuthManager>);

pub(crate) fn map_workbuddy_oauth_account(
    info: WorkbuddyAccountInfo,
    provider: &str,
) -> ManagedAuthAccount {
    ManagedAuthAccount {
        is_default: info.is_default,
        id: info.id,
        provider: provider.to_string(),
        login: info.login,
        avatar_url: None,
        authenticated_at: info.authenticated_at,
        github_domain: info.domain,
        reauth_required: false,
        requires_reauth: info.requires_reauth,
        account_kind: None,
        login_expires_at: None,
        plan: None,
        rate_limit_tier: None,
    }
}

#[tauri::command(rename_all = "camelCase")]
pub async fn get_workbuddy_oauth_quota(
    region: String,
    account_id: Option<String>,
    cn_state: State<'_, WorkbuddyCnOAuthState>,
    global_state: State<'_, WorkbuddyGlobalOAuthState>,
) -> Result<WorkbuddyQuotaSnapshot, String> {
    let manager = match region.as_str() {
        "cn" => &cn_state.0,
        "global" => &global_state.0,
        other => return Err(format!("未知的 WorkBuddy 区域: {other}")),
    };
    manager
        .fetch_balance_for_account(account_id.as_deref())
        .await
        .map_err(|error| format!("查询 WorkBuddy 积分失败: {error}"))
}

#[tauri::command(rename_all = "camelCase")]
pub async fn workbuddy_oauth_claim_daily_reward(
    region: String,
    account_id: String,
    cn_state: State<'_, WorkbuddyCnOAuthState>,
    global_state: State<'_, WorkbuddyGlobalOAuthState>,
) -> Result<WorkbuddyDailyRewardResult, String> {
    let manager = match region.as_str() {
        "cn" => &cn_state.0,
        "global" => &global_state.0,
        other => return Err(format!("未知的 WorkBuddy 区域: {other}")),
    };
    let account_id = account_id.trim();
    if account_id.is_empty() {
        return Err("WorkBuddy 账号 ID 不能为空".to_string());
    }
    manager
        .claim_daily_reward_for_account(account_id)
        .await
        .map_err(|error| format!("领取 WorkBuddy 积分失败: {error}"))
}

#[tauri::command(rename_all = "camelCase")]
pub async fn get_workbuddy_oauth_models(
    region: String,
    account_id: Option<String>,
    cn_state: State<'_, WorkbuddyCnOAuthState>,
    global_state: State<'_, WorkbuddyGlobalOAuthState>,
) -> Result<Vec<crate::services::model_fetch::FetchedModel>, String> {
    let manager = match region.as_str() {
        "cn" => &cn_state.0,
        "global" => &global_state.0,
        other => return Err(format!("未知的 WorkBuddy 区域: {other}")),
    };
    let models = manager
        .fetch_models_for_account(account_id.as_deref())
        .await
        .map_err(|error| format!("获取 WorkBuddy 模型列表失败: {error}"))?;
    Ok(models
        .into_iter()
        .map(|model| crate::services::model_fetch::FetchedModel {
            id: model.id,
            owned_by: Some("workbuddy".to_string()),
        })
        .collect())
}
