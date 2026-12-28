//! 小浣熊桌面客户端（商汤小浣熊，`@raccoon/office-desktop`）的本机路径、安装 / 运行探测与启动。
//!
//! 客户端由 Electron 打包，登录态只落在一个文件里：`<profile 根>/agent/config/auth.json`
//! （见客户端 `createAccountCredentials` → `resolveCredentialAgentHome(profile)/config/auth.json`）。
//! Windows 上安装版的 profile 根是 `<realpath(homedir)>/.office-raccoon`，所以凭据文件是
//! `~/.office-raccoon/agent/config/auth.json`；macOS / Linux 走 Electron 的 `appData` 目录。

use std::path::{Path, PathBuf};

/// 安装版 profile 根目录名（Windows：`~/.office-raccoon`）。
const WINDOWS_PROFILE_DIR: &str = ".office-raccoon";
/// macOS / Linux 的 profile 根目录名（`<appData>/office-raccoon`）。
#[cfg_attr(windows, allow(dead_code))]
const PROFILE_DIR: &str = "office-raccoon";

/// Windows 上客户端可执行文件的常见名字（安装目录里的是 `商汤小浣熊.exe`）。
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_EXE_NAMES: &[&str] = &[
    "商汤小浣熊.exe",
    "Raccoon.exe",
    "@raccoonoffice-desktop.exe",
];
/// Windows 上安装目录的常见名字。
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_INSTALL_DIR_NAMES: &[&str] = &["@raccoonoffice-desktop", "office-raccoon", "Raccoon"];

/// 小浣熊客户端当前的登录凭据文件（`auth.json`）。
pub fn auth_json_path() -> PathBuf {
    auth_json_path_in(&crate::config::get_home_dir())
}

pub(crate) fn auth_json_path_in(home: &Path) -> PathBuf {
    profile_root_in(home)
        .join("agent")
        .join("config")
        .join("auth.json")
}

#[cfg(windows)]
fn profile_root_in(home: &Path) -> PathBuf {
    home.join(WINDOWS_PROFILE_DIR)
}

#[cfg(target_os = "macos")]
fn profile_root_in(home: &Path) -> PathBuf {
    home.join("Library")
        .join("Application Support")
        .join(PROFILE_DIR)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn profile_root_in(home: &Path) -> PathBuf {
    home.join(".config").join(PROFILE_DIR)
}

/// 小浣熊客户端是否已安装（只看安装位置 / 注册表，不启动子进程）。
pub fn is_installed() -> bool {
    find_exe().is_some()
}

#[cfg(windows)]
fn find_exe() -> Option<PathBuf> {
    for entry in read_windows_uninstall_entries() {
        for candidate in exe_candidates_from_entry(&entry) {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let mut roots = Vec::new();
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|value| !value.is_empty()) {
        roots.push(PathBuf::from(local).join("Programs"));
    }
    if let Some(pf) = std::env::var_os("ProgramFiles").filter(|value| !value.is_empty()) {
        roots.push(PathBuf::from(pf));
    }
    if let Some(pf86) = std::env::var_os("ProgramFiles(x86)").filter(|value| !value.is_empty()) {
        roots.push(PathBuf::from(pf86));
    }
    for root in roots {
        for dir in WINDOWS_INSTALL_DIR_NAMES {
            for exe in WINDOWS_EXE_NAMES {
                let candidate = root.join(dir).join(exe);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn find_exe() -> Option<PathBuf> {
    let home = crate::config::get_home_dir();
    let bundles = ["商汤小浣熊.app", "Raccoon.app", "office-raccoon.app"];
    for dir in [PathBuf::from("/Applications"), home.join("Applications")] {
        for bundle in bundles {
            let candidate = dir.join(bundle);
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(not(any(windows, target_os = "macos")))]
fn find_exe() -> Option<PathBuf> {
    let home = crate::config::get_home_dir();
    let names = ["raccoon", "office-raccoon", "raccoon-work"];
    for dir in [
        PathBuf::from("/usr/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/opt/raccoon"),
        home.join(".local/bin"),
    ] {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Debug, Clone)]
struct WindowsUninstallEntry {
    display_icon: Option<String>,
    install_location: Option<String>,
    uninstall_string: Option<String>,
}

#[cfg(windows)]
fn read_windows_uninstall_entries() -> Vec<WindowsUninstallEntry> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let roots = [
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ];
    let mut entries = Vec::new();
    for (hive, subkey) in roots {
        let Ok(parent) = RegKey::predef(hive).open_subkey(subkey) else {
            continue;
        };
        for name in parent.enum_keys().flatten() {
            let Ok(item) = parent.open_subkey(&name) else {
                continue;
            };
            let Ok(display_name) = item.get_value::<String, _>("DisplayName") else {
                continue;
            };
            if !is_raccoon_display_name(&display_name) {
                continue;
            }
            entries.push(WindowsUninstallEntry {
                display_icon: item.get_value::<String, _>("DisplayIcon").ok(),
                install_location: item.get_value::<String, _>("InstallLocation").ok(),
                uninstall_string: item.get_value::<String, _>("UninstallString").ok(),
            });
        }
    }
    entries
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_raccoon_display_name(name: &str) -> bool {
    name.contains('浣') || name.to_ascii_lowercase().contains("raccoon")
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn exe_candidates_from_entry(entry: &WindowsUninstallEntry) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |path: PathBuf| {
        if !out.contains(&path) {
            out.push(path);
        }
    };
    if let Some(display_icon) = entry.display_icon.as_deref() {
        let icon_path = parse_display_icon_path(display_icon);
        if icon_path.is_file()
            && icon_path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            push(icon_path.clone());
        }
        if let Some(dir) = icon_path.parent() {
            for exe in WINDOWS_EXE_NAMES {
                push(dir.join(exe));
            }
        }
    }
    if let Some(install_location) = entry.install_location.as_deref() {
        let dir = PathBuf::from(strip_wrapping_quotes(install_location));
        for exe in WINDOWS_EXE_NAMES {
            push(dir.join(exe));
        }
    }
    if let Some(uninstall) = entry.uninstall_string.as_deref() {
        if let Some(exe) = exe_path_from_command(uninstall) {
            if let Some(dir) = exe.parent() {
                for name in WINDOWS_EXE_NAMES {
                    push(dir.join(name));
                }
            }
        }
    }
    out
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn strip_wrapping_quotes(value: &str) -> String {
    let trimmed = value.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(trimmed);
    unquoted.trim().to_string()
}

/// `DisplayIcon` 可能是 `D:\...\app.exe`、`"D:\...\app.exe",0` 或 `D:\...\icon.ico,0`。
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn parse_display_icon_path(value: &str) -> PathBuf {
    let trimmed = value.trim();
    let raw = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else if let Some((path, tail)) = trimmed.rsplit_once(',') {
        if !tail.trim().is_empty() && tail.trim().chars().all(|c| c.is_ascii_digit()) {
            path
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    PathBuf::from(raw.trim())
}

/// 从卸载命令里取出可执行文件路径：`"D:\...\Uninstall 商汤小浣熊.exe" /allusers`。
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn exe_path_from_command(value: &str) -> Option<PathBuf> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let exe = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").to_string()
    } else if let Some(index) = trimmed.to_ascii_lowercase().find(".exe") {
        trimmed[..index + 4].to_string()
    } else {
        trimmed.split_whitespace().next().unwrap_or("").to_string()
    };
    let exe = exe.trim();
    (!exe.is_empty()).then(|| PathBuf::from(exe))
}

/// 进程名是不是小浣熊客户端：Windows 上是 `商汤小浣熊.exe`（含 Electron 辅助进程），
/// macOS / Linux 上是路径里带 `.app` 包名或可执行文件名。
pub(crate) fn is_raccoon_process(name: &str) -> bool {
    let trimmed = name.trim().trim_matches('"');
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains('浣') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let file_name = lower.rsplit(['/', '\\']).next().unwrap_or(lower.as_str());
    let stem = file_name.strip_suffix(".exe").unwrap_or(file_name);
    matches!(
        stem,
        "raccoon"
            | "raccoon-work"
            | "office-raccoon"
            | "@raccoonoffice-desktop"
            | "raccoonoffice-desktop"
    ) || stem.starts_with("raccoon-")
        || stem.starts_with("raccoon_")
        || stem.starts_with("raccoonoffice")
}

/// 小浣熊客户端有没有在运行。
pub fn is_running() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let Ok(output) = std::process::Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(std::process::Stdio::null())
            .output()
        else {
            return false;
        };
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(is_running_tasklist_row)
    }
    #[cfg(not(windows))]
    {
        ps_lines().iter().any(|line| is_raccoon_process(line))
    }
}

/// `tasklist /FO CSV` 的一行是不是小浣熊客户端进程：第一列是映像名。
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_running_tasklist_row(row: &str) -> bool {
    row.trim_start_matches('"')
        .split('"')
        .next()
        .is_some_and(is_raccoon_process)
}

#[cfg(not(windows))]
fn ps_lines() -> Vec<String> {
    let Ok(output) = std::process::Command::new("ps")
        .args(["-axo", "comm="])
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| line.trim().to_string())
        .collect()
}

/// 打开小浣熊客户端（登录新账号 / 切换后让用户直接看到结果）。
pub fn open_app() -> Result<(), crate::error::AppError> {
    #[cfg(windows)]
    {
        let Some(exe) = find_exe() else {
            return Err(open_failed());
        };
        if std::process::Command::new(&exe)
            .stdin(std::process::Stdio::null())
            .spawn()
            .is_ok()
        {
            return Ok(());
        }
        Err(open_failed())
    }
    #[cfg(target_os = "macos")]
    {
        let home = crate::config::get_home_dir();
        let candidates = [
            PathBuf::from("/Applications/商汤小浣熊.app"),
            PathBuf::from("/Applications/Raccoon.app"),
            home.join("Applications/商汤小浣熊.app"),
            home.join("Applications/Raccoon.app"),
        ];
        for bundle in candidates {
            if bundle.is_dir()
                && std::process::Command::new("open")
                    .arg(&bundle)
                    .stdin(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|status| status.success())
            {
                return Ok(());
            }
        }
        Err(open_failed())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let Some(exe) = find_exe() else {
            return Err(open_failed());
        };
        if std::process::Command::new(&exe)
            .stdin(std::process::Stdio::null())
            .spawn()
            .is_ok()
        {
            return Ok(());
        }
        Err(open_failed())
    }
}

fn open_failed() -> crate::error::AppError {
    crate::error::AppError::localized(
        "raccoon.account.open_failed",
        "没能打开小浣熊客户端，请手动打开。",
        "Couldn't open the Raccoon client. Open it manually.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_json_path_lives_in_the_client_profile() {
        let path = auth_json_path_in(Path::new("/home/tester"));
        let text = path.to_string_lossy().replace('\\', "/");
        assert!(text.ends_with("/agent/config/auth.json"));
        #[cfg(windows)]
        assert!(text.contains("/.office-raccoon/"));
        #[cfg(target_os = "macos")]
        assert!(text.contains("/Library/Application Support/office-raccoon/"));
        #[cfg(not(any(windows, target_os = "macos")))]
        assert!(text.contains("/.config/office-raccoon/"));
    }

    #[test]
    fn recognizes_raccoon_process_names() {
        assert!(is_raccoon_process("商汤小浣熊.exe"));
        assert!(is_raccoon_process("\"商汤小浣熊.exe\""));
        assert!(is_raccoon_process(
            "/Applications/商汤小浣熊.app/Contents/MacOS/商汤小浣熊"
        ));
        assert!(is_raccoon_process("Raccoon.exe"));
        assert!(is_raccoon_process("raccoon-work"));
        assert!(!is_raccoon_process("chrome.exe"));
        assert!(!is_raccoon_process("cc-switch.exe"));
        assert!(!is_raccoon_process(""));
    }

    #[test]
    fn tasklist_row_matches_image_name_only() {
        assert!(is_running_tasklist_row(
            "\"商汤小浣熊.exe\",\"1234\",\"Console\",\"1\",\"120,000 K\""
        ));
        assert!(!is_running_tasklist_row(
            "\"node.exe\",\"1234\",\"Console\",\"1\",\"120,000 K\""
        ));
        assert!(!is_running_tasklist_row(
            "\"cmd.exe\",\"1234\",\"Console\",\"1\",\"商汤小浣熊\""
        ));
    }

    #[test]
    fn parses_registry_display_icon_and_uninstall_command() {
        assert_eq!(
            parse_display_icon_path(r#""D:\Program Files\@raccoonoffice-desktop\app.exe",0"#),
            PathBuf::from(r"D:\Program Files\@raccoonoffice-desktop\app.exe")
        );
        assert_eq!(
            parse_display_icon_path(r"D:\Program Files\@raccoonoffice-desktop\uninstallerIcon.ico"),
            PathBuf::from(r"D:\Program Files\@raccoonoffice-desktop\uninstallerIcon.ico")
        );
        assert_eq!(
            exe_path_from_command(
                r#""D:\Program Files\@raccoonoffice-desktop\Uninstall 商汤小浣熊.exe" /allusers"#
            ),
            Some(PathBuf::from(
                r"D:\Program Files\@raccoonoffice-desktop\Uninstall 商汤小浣熊.exe"
            ))
        );
        assert!(is_raccoon_display_name("商汤小浣熊"));
        assert!(is_raccoon_display_name("Raccoon Desktop"));
        assert!(!is_raccoon_display_name("WorkBuddy"));
    }

    #[test]
    fn derives_exe_candidates_from_uninstall_entry() {
        let entry = WindowsUninstallEntry {
            display_icon: Some(
                r"D:\Program Files\@raccoonoffice-desktop\uninstallerIcon.ico".into(),
            ),
            install_location: Some(String::new()),
            uninstall_string: Some(
                r#""D:\Program Files\@raccoonoffice-desktop\Uninstall 商汤小浣熊.exe" /allusers"#
                    .into(),
            ),
        };
        let candidates = exe_candidates_from_entry(&entry);
        assert!(candidates.contains(&PathBuf::from(
            r"D:\Program Files\@raccoonoffice-desktop\商汤小浣熊.exe"
        )));
    }
}
