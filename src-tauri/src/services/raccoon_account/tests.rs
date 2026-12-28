use std::sync::atomic::{AtomicBool, Ordering};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};

use super::*;

/// 2100-01-01 UTC，足够远；过期测试用 `PAST`。
const FUTURE: i64 = 4_102_444_800;
const PAST: i64 = 1_000_000_000;

const SUB_A: &str = "pu-aaaa1111-0000-7000-8000-000000000001";
const SUB_B: &str = "pu-bbbb2222-0000-7000-8000-000000000002";

fn jwt(sub: &str, exp: i64) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": "xiaohuanxiong.com/iam",
            "sub": sub,
            "exp": exp,
            "sid": "ses-test",
        })
        .to_string(),
    );
    format!("{header}.{payload}.sig")
}

fn auth_doc(sub: &str, exp: i64, identity: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "access_token": jwt(sub, exp),
        "office_identity": identity,
    }))
    .unwrap()
}

struct Fixture {
    _dir: tempfile::TempDir,
    data_dir: PathBuf,
    paths: RaccoonPaths,
    running: Arc<AtomicBool>,
    installed: Arc<AtomicBool>,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("cc-switch");
        let auth_json = dir
            .path()
            .join("home/.office-raccoon/agent/config/auth.json");
        std::fs::create_dir_all(auth_json.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        Self {
            _dir: dir,
            data_dir,
            paths: RaccoonPaths { auth_json },
            running: Arc::new(AtomicBool::new(false)),
            installed: Arc::new(AtomicBool::new(true)),
        }
    }

    fn manager(&self) -> RaccoonAccountManager {
        let running = Arc::clone(&self.running);
        let installed = Arc::clone(&self.installed);
        RaccoonAccountManager::with_checks(
            self.data_dir.clone(),
            self.paths.clone(),
            Arc::new(move || running.load(Ordering::SeqCst)),
            Arc::new(move || installed.load(Ordering::SeqCst)),
        )
    }

    /// 新实例从磁盘读账号表（验证落盘）。
    fn reload(&self) -> RaccoonAccountManager {
        self.manager()
    }

    fn sign_in_bytes(&self, bytes: Vec<u8>) {
        std::fs::create_dir_all(self.paths.auth_json.parent().unwrap()).unwrap();
        std::fs::write(&self.paths.auth_json, bytes).unwrap();
    }

    fn sign_in(&self, sub: &str, exp: i64, identity: &str) {
        self.sign_in_bytes(auth_doc(sub, exp, identity));
    }

    fn sign_out(&self) {
        match std::fs::remove_file(&self.paths.auth_json) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("remove auth.json: {error}"),
        }
    }

    fn live(&self) -> Option<Vec<u8>> {
        match std::fs::read(&self.paths.auth_json) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("read auth.json: {error}"),
        }
    }
}

fn account<'a>(status: &'a RaccoonAccountStatus, id: &str) -> &'a RaccoonAccount {
    status
        .accounts
        .iter()
        .find(|account| account.id == id)
        .unwrap_or_else(|| panic!("account {id} not found"))
}

#[test]
fn imports_current_login_and_reads_identity_from_jwt() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");

    // 查看状态不会自动收录没见过的登录
    let status = manager.status().unwrap();
    assert!(status.accounts.is_empty());
    assert_eq!(status.current_account_id, None);
    let live = manager.live_state();
    assert!(live.installed && !live.running && live.signed_in && live.recognized && !live.imported);
    assert_eq!(live.uncollected_login.as_deref(), Some("小浣熊 (aaaa1111)"));

    let outcome = manager.import_current().unwrap();
    assert!(outcome.created);
    assert_eq!(outcome.account.id, SUB_A);
    assert_eq!(outcome.account.login, "小浣熊 (aaaa1111)");
    assert_eq!(outcome.account.expires_at, Some(FUTURE));
    assert_eq!(outcome.account.office_identity.as_deref(), Some("personal"));
    assert!(!outcome.account.expired);

    let live = manager.live_state();
    assert!(live.imported);
    assert_eq!(live.uncollected_login, None);

    // 再收录同一个号：不是新建，只更新副本
    let again = manager.import_current().unwrap();
    assert!(!again.created);
    assert_eq!(again.account.added_at, outcome.account.added_at);

    let reloaded = fx.reload();
    let status = reloaded.status().unwrap();
    assert_eq!(status.current_account_id.as_deref(), Some(SUB_A));
    assert_eq!(status.accounts.len(), 1);
    assert!(fx.data_dir.join(STORE_FILENAME).is_file());
}

#[test]
fn status_refreshes_known_accounts_without_auto_importing_unknown() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");
    manager.import_current().unwrap();

    // 客户端里换成另一个还没收录的号
    fx.sign_in(SUB_B, FUTURE + 60, "personal");
    let status = manager.status().unwrap();
    assert_eq!(status.accounts.len(), 1);
    assert_eq!(status.current_account_id, None);
    let live = manager.live_state();
    assert!(live.signed_in && live.recognized && !live.imported);
    assert_eq!(live.uncollected_login.as_deref(), Some("小浣熊 (bbbb2222)"));

    // 换回已收录的号、且刷新了 token：只看状态就把副本更新了
    fx.sign_in(SUB_A, FUTURE + 600, "enterprise");
    let status = manager.status().unwrap();
    assert_eq!(status.current_account_id.as_deref(), Some(SUB_A));
    let current = account(&status, SUB_A);
    assert_eq!(current.expires_at, Some(FUTURE + 600));
    assert_eq!(current.office_identity.as_deref(), Some("enterprise"));
    let reloaded = fx.reload();
    assert_eq!(
        account(&reloaded.status().unwrap(), SUB_A).expires_at,
        Some(FUTURE + 600)
    );
}

#[test]
fn switches_by_writing_target_snapshot_and_capturing_previous() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");
    manager.import_current().unwrap();
    let a_bytes = fx.live().unwrap();

    fx.sign_in(SUB_B, FUTURE, "personal");
    manager.import_current().unwrap();
    let b_bytes = fx.live().unwrap();

    manager.switch_to(SUB_A).unwrap();
    assert_eq!(fx.live().unwrap(), a_bytes);
    assert_eq!(
        manager.status().unwrap().current_account_id.as_deref(),
        Some(SUB_A)
    );

    // 切回 B
    manager.switch_to(SUB_B).unwrap();
    assert_eq!(fx.live().unwrap(), b_bytes);

    // 当前号刷新了 token 后切走：先收回到当前号的副本，再换目标
    fx.sign_in(SUB_B, FUTURE + 999, "personal");
    let refreshed_b = fx.live().unwrap();
    manager.switch_to(SUB_A).unwrap();
    assert_eq!(fx.live().unwrap(), a_bytes);
    manager.switch_to(SUB_B).unwrap();
    assert_eq!(fx.live().unwrap(), refreshed_b);
    assert_eq!(
        account(&manager.status().unwrap(), SUB_B).expires_at,
        Some(FUTURE + 999)
    );
    assert_eq!(fx.reload().status().unwrap().accounts.len(), 2);

    // 已经就是它：什么都不写
    let before = fx.live().unwrap();
    manager.switch_to(SUB_B).unwrap();
    assert_eq!(fx.live().unwrap(), before);

    assert!(manager.switch_to("pu-missing").is_err());
}

#[test]
fn switch_refuses_while_client_runs_or_account_expired() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");
    manager.import_current().unwrap();
    fx.sign_in(SUB_B, PAST, "personal");
    let expired_outcome = manager.import_current().unwrap();
    assert!(expired_outcome.account.expired);

    // 客户端里换回 A（未过期）
    fx.sign_in(SUB_A, FUTURE, "personal");
    manager.status().unwrap();
    let a_bytes = fx.live().unwrap();

    fx.running.store(true, Ordering::SeqCst);
    assert!(manager.switch_to(SUB_B).is_err());
    assert!(manager.switch_to(SUB_A).is_err());
    assert!(manager.prepare_new_login().is_err());
    assert!(manager.prepare_reauth(SUB_A).is_err());
    assert_eq!(fx.live().unwrap(), a_bytes, "运行中不能写任何文件");
    fx.running.store(false, Ordering::SeqCst);

    // 过期账号切不过去
    assert!(manager.switch_to(SUB_B).is_err());
    assert_eq!(fx.live().unwrap(), a_bytes);
    let status = manager.status().unwrap();
    assert!(account(&status, SUB_B).expired);
    assert!(!account(&status, SUB_A).expired);
}

#[test]
fn prepare_new_login_captures_current_then_signs_out_and_absorbs_next_login() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");
    let captured = manager.prepare_new_login().unwrap().unwrap();
    assert_eq!(captured.id, SUB_A);
    assert!(
        fx.live().is_none(),
        "删掉 auth.json，客户端下次打开停在登录页"
    );
    let live = manager.live_state();
    assert!(!live.signed_in && !live.imported);
    let status = manager.status().unwrap();
    assert_eq!(status.current_account_id, None);
    assert_eq!(status.accounts.len(), 1, "当前账号已经收录");

    // 没登录时点「收录」报错
    assert!(manager.import_current().is_err());

    // 用户在客户端里登录了另一个号：查看状态会把它收进来（登录另一个账号的等待了结）
    fx.sign_in(SUB_B, FUTURE, "personal");
    let live = manager.live_state();
    assert!(live.signed_in && live.recognized && live.imported);
    let status = manager.status().unwrap();
    assert_eq!(status.current_account_id.as_deref(), Some(SUB_B));
    assert_eq!(status.accounts.len(), 2);
    assert_eq!(fx.reload().status().unwrap().accounts.len(), 2);
}

#[test]
fn reauth_same_account_replaces_snapshot_and_clears_expiry() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");
    let imported = manager.import_current().unwrap();
    manager
        .apply_profile(
            SUB_A,
            &RaccoonProfileInfo {
                uid: Some("8174914".into()),
                nickname: Some("用户8288d589".into()),
                avatar_url: Some("https://example.test/avatar.png".into()),
                office_identity: None,
            },
        )
        .unwrap();

    let captured = manager.prepare_reauth(SUB_A).unwrap().unwrap();
    assert_eq!(captured.label(), "用户8288d589");
    assert!(fx.live().is_none());

    // 重新登录同一个号（新的 token，到期时间更长）
    fx.sign_in(SUB_A, FUTURE + 3600, "personal");
    let live = manager.live_state();
    assert!(live.imported);
    let outcome = live.reauth.clone().expect("live_state 应给出重新登录结果");
    assert!(outcome.same_account);
    assert!(!outcome.created);
    assert_eq!(outcome.target_id, SUB_A);
    assert_eq!(outcome.target_login, "用户8288d589");
    assert_eq!(outcome.account_id, SUB_A);
    assert_eq!(outcome.login, "用户8288d589");

    let status = manager.status().unwrap();
    assert_eq!(status.accounts.len(), 1, "替换快照，不新增账号");
    let updated = account(&status, SUB_A);
    assert_eq!(updated.login, "用户8288d589", "昵称保留");
    assert_eq!(updated.added_at, imported.account.added_at, "收录时间不变");
    assert_eq!(updated.expires_at, Some(FUTURE + 3600), "到期时间刷新");
    assert_eq!(
        updated.avatar_url.as_deref(),
        Some("https://example.test/avatar.png")
    );
    assert!(!updated.expired);

    // 结果只提示一次（再次发起登录时清掉上一次的重新登录结果）
    manager.prepare_new_login().unwrap();
    assert!(fx.live().is_none());
    assert!(manager.live_state().reauth.is_none());
}

#[test]
fn reauth_into_another_account_adds_it_and_reports() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");
    manager.import_current().unwrap();
    manager.prepare_reauth(SUB_A).unwrap().unwrap();
    assert!(fx.live().is_none());

    fx.sign_in(SUB_B, FUTURE, "personal");
    let outcome = manager.live_state().reauth.expect("重新登录结果");
    assert!(!outcome.same_account);
    assert!(outcome.created);
    assert_eq!(outcome.target_id, SUB_A);
    assert_eq!(outcome.account_id, SUB_B);

    let status = manager.status().unwrap();
    assert_eq!(status.accounts.len(), 2);
    assert_eq!(status.current_account_id.as_deref(), Some(SUB_B));
}

#[test]
fn reauth_target_is_remembered_when_client_runs() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");
    manager.import_current().unwrap();

    fx.running.store(true, Ordering::SeqCst);
    assert!(manager.prepare_reauth(SUB_A).is_err());
    assert!(fx.live().is_some(), "运行中不能删 auth.json");
    fx.running.store(false, Ordering::SeqCst);

    // 用户直接在客户端里退出再重新登录这个号（auth.json 换了新 token）
    fx.sign_in(SUB_A, FUTURE + 7200, "personal");
    let outcome = manager.live_state().reauth.expect("目标已记下，应替换快照");
    assert!(outcome.same_account);
    let status = manager.status().unwrap();
    assert_eq!(status.accounts.len(), 1);
    assert_eq!(account(&status, SUB_A).expires_at, Some(FUTURE + 7200));
}

#[test]
fn switching_away_cancels_pending_reauth() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");
    manager.import_current().unwrap();
    fx.sign_in(SUB_B, FUTURE, "personal");
    manager.import_current().unwrap();

    // 对 A 发起重新登录（删掉了 auth.json），随后改主意切去 B
    manager.prepare_reauth(SUB_A).unwrap().unwrap();
    assert!(fx.live().is_none());
    manager.switch_to(SUB_B).unwrap();
    assert_eq!(fx.live().unwrap(), auth_doc(SUB_B, FUTURE, "personal"));

    // 之后再登 A 不算重新登录：不报结果，账号本来就在列表里
    fx.sign_in(SUB_A, FUTURE + 1, "personal");
    let live = manager.live_state();
    assert!(live.reauth.is_none());
    assert!(live.imported);
    assert_eq!(
        manager.status().unwrap().current_account_id.as_deref(),
        Some(SUB_A)
    );
}

#[test]
fn removed_current_account_is_not_reimported_until_asked() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");
    manager.import_current().unwrap();

    manager.remove(SUB_A).unwrap();
    assert!(manager.remove(SUB_A).is_err());

    let status = manager.status().unwrap();
    assert!(status.accounts.is_empty());
    assert_eq!(status.current_account_id, None);
    let live = manager.live_state();
    assert!(live.signed_in && live.recognized && !live.imported);

    // 显式收录把删掉的号加回来
    let outcome = manager.import_current().unwrap();
    assert!(outcome.created);
    assert_eq!(
        manager.status().unwrap().current_account_id.as_deref(),
        Some(SUB_A)
    );
}

#[test]
fn switching_away_from_unknown_login_stashes_it() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");
    manager.import_current().unwrap();

    // 客户端里换成了一份认不出的凭据（没有 JWT）
    let opaque = br#"{"access_token":"opaque-token","office_identity":"personal"}"#.to_vec();
    fx.sign_in_bytes(opaque.clone());
    let live = manager.live_state();
    assert!(live.signed_in && !live.recognized && !live.imported);
    assert!(manager.import_current().is_err());

    let stash = fx.data_dir.join(STASH_FILENAME);
    assert!(stash.is_file());

    manager.switch_to(SUB_A).unwrap();
    assert_eq!(fx.live().unwrap(), auth_doc(SUB_A, FUTURE, "personal"));
    let saved: Value = serde_json::from_slice(&std::fs::read(&stash).unwrap()).unwrap();
    let bundle: Bundle = serde_json::from_value(saved["bundle"].clone()).unwrap();
    assert_eq!(decode(&bundle.auth_json).unwrap(), opaque);
}

#[test]
fn apply_profile_updates_display_metadata_without_touching_snapshot() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");
    manager.import_current().unwrap();
    let bundle_before = fx.live().unwrap();

    let updated = manager
        .apply_profile(
            SUB_A,
            &RaccoonProfileInfo {
                uid: Some(" 8174914 ".into()),
                nickname: Some(" 用户8288d589 ".into()),
                avatar_url: Some("javascript:alert(1)".into()),
                office_identity: Some("personal".into()),
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(updated.login, "用户8288d589");
    assert_eq!(updated.avatar_url, None, "非 http(s) 头像地址不收");
    assert_eq!(updated.office_identity.as_deref(), Some("personal"));
    assert_eq!(fx.live().unwrap(), bundle_before, "补资料不动客户端凭据");

    // 空值不覆盖旧值
    let kept = manager
        .apply_profile(
            SUB_A,
            &RaccoonProfileInfo {
                uid: None,
                nickname: Some("  ".into()),
                avatar_url: Some("https://example.test/a.png".into()),
                office_identity: None,
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(kept.login, "用户8288d589");
    assert_eq!(
        kept.avatar_url.as_deref(),
        Some("https://example.test/a.png")
    );
    assert_eq!(kept.office_identity.as_deref(), Some("personal"));

    // 账号不在表里
    assert!(manager
        .apply_profile("pu-missing", &RaccoonProfileInfo::default())
        .unwrap()
        .is_none());

    let reloaded = fx.reload();
    let status = reloaded.status().unwrap();
    let stored = account(&status, SUB_A);
    assert_eq!(stored.login, "用户8288d589");
    assert_eq!(stored.office_identity.as_deref(), Some("personal"));
    assert_eq!(
        reloaded.access_token_for(SUB_A).as_deref(),
        Some(jwt(SUB_A, FUTURE).as_str())
    );
}

#[test]
fn installed_check_gates_live_state() {
    let fx = Fixture::new();
    let manager = fx.manager();
    fx.sign_in(SUB_A, FUTURE, "personal");

    fx.installed.store(false, Ordering::SeqCst);
    let live = manager.live_state();
    assert!(!live.installed && !live.running && !live.signed_in && !live.recognized);
    // 正在运行时即使没探测到安装位置也算已安装
    fx.running.store(true, Ordering::SeqCst);
    let live = manager.live_state();
    assert!(live.installed && live.running && live.signed_in);
    fx.running.store(false, Ordering::SeqCst);
    fx.installed.store(true, Ordering::SeqCst);

    // auth.json 不存在时是「未登录」而不是「认不出」
    fx.sign_out();
    let live = manager.live_state();
    assert!(live.installed && !live.signed_in && !live.recognized);
}
