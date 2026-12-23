use serde_json::Value;
use std::path::PathBuf;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::Manager;
use tauri_plugin_shell::ShellExt;

const FORBIDDEN_CHARS: &[char] = &[';', '|', '&', '$', '`', '\n', '\r', '>', '<'];

/// Strictly validates a target PID against the mandatory kill-safety boundary before passing to the sidecar.
pub fn validate_pid(pid: i32) -> Result<i32, String> {
    let self_pid = std::process::id() as i32;
    if pid <= 1 || pid == 4 || pid == self_pid {
        return Err(format!("Refusing protected or invalid PID {pid}"));
    }
    Ok(pid)
}

/// Parses and validates a string PID input (rejecting argument-injection payloads like "1234; rm -rf /").
pub fn validate_pid_str(raw: &str) -> Result<i32, String> {
    let trimmed = raw.trim();
    let parsed = trimmed
        .parse::<i32>()
        .map_err(|_| format!("Invalid PID '{raw}'"))?;
    validate_pid(parsed)
}

/// Builds a typed argument array for quarantining a validated PID.
pub fn build_quarantine_args(pid: i32, exe_path: &str, offline: bool) -> Result<Vec<String>, String> {
    let safe_pid = validate_pid(pid)?;
    let _safe_path = validate_safe_path(exe_path)?;
    let mut args = vec![
        "--scan".to_string(),
        "--quarantine".to_string(),
        "--yes".to_string(),
        "--json".to_string(),
        "--min-score".to_string(),
        "30".to_string(),
        "--target-pid".to_string(),
        safe_pid.to_string(),
        "--parent-pid".to_string(),
        std::process::id().to_string(),
    ];
    if offline {
        args.push("--offline".to_string());
    }
    Ok(args)
}

/// Strictly validates user-supplied filesystem paths (rejecting shell metacharacters, null bytes, and traversal).
pub fn validate_safe_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Path cannot be empty".to_string());
    }
    if trimmed.contains('\0') || trimmed.chars().any(|c| FORBIDDEN_CHARS.contains(&c)) {
        return Err("Path contains forbidden control or shell characters".to_string());
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err("Path traversal ('..') is not allowed".to_string());
    }
    Ok(trimmed.to_string())
}

/// Strictly validates a Gumroad key or HTTPS URL without shell metacharacters.
pub fn validate_token_input(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err("Invalid input length".to_string());
    }
    if trimmed.contains('\0') || trimmed.chars().any(|c| FORBIDDEN_CHARS.contains(&c)) {
        return Err("Input contains forbidden characters".to_string());
    }
    Ok(trimmed.to_string())
}

/// Invokes the bundled Go sidecar through Tauri's capability-gated shell plugin (explicit arg array, zero shell interpolation).
async fn invoke_sidecar_json(app: &tauri::AppHandle, args: Vec<String>) -> Result<Value, String> {
    let sidecar = app
        .shell()
        .sidecar("minerguard")
        .map_err(|e| format!("Failed locating MinerGuard sidecar: {e}"))?;
    let output = sidecar
        .args(args)
        .output()
        .await
        .map_err(|e| format!("Failed launching sidecar: {e}"))?;

    let code = output.status.code().unwrap_or(3);
    if code == 3 {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("Sidecar execution failed: {}", stderr.trim()));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str::<Value>(stdout.trim())
        .map_err(|e| format!("Invalid JSON from sidecar: {e}"))
}

#[tauri::command]
async fn run_scan(app: tauri::AppHandle, offline: bool, allowlist_path: Option<String>) -> Result<Value, String> {
    let mut args = vec![
        "--scan".to_string(),
        "--json".to_string(),
        "--parent-pid".to_string(),
        std::process::id().to_string(),
    ];
    if offline {
        args.push("--offline".to_string());
    }
    if let Some(p) = allowlist_path {
        args.push("--allowlist".to_string());
        args.push(validate_safe_path(&p)?);
    }
    invoke_sidecar_json(&app, args).await
}

#[tauri::command]
async fn quarantine_process(app: tauri::AppHandle, pid: i32, exe_path: String, offline: bool) -> Result<Value, String> {
    let args = build_quarantine_args(pid, &exe_path, offline)?;
    invoke_sidecar_json(&app, args).await
}

#[tauri::command]
fn get_quarantine_vault() -> Result<Value, String> {
    let vault_index = if cfg!(windows) {
        let base = std::env::var("LOCALAPPDATA").unwrap_or_default();
        PathBuf::from(base).join("MinerGuard").join("quarantine").join("quarantine_index.json")
    } else {
        let home = std::env::var("HOME").unwrap_or_default();
        PathBuf::from(home).join(".minerguard").join("quarantine").join("quarantine_index.json")
    };

    if !vault_index.exists() {
        return Ok(Value::Array(vec![]));
    }
    let raw = std::fs::read_to_string(&vault_index)
        .map_err(|e| format!("Failed reading quarantine index: {e}"))?;
    serde_json::from_str::<Value>(&raw).map_err(|e| format!("Invalid quarantine index JSON: {e}"))
}

#[tauri::command]
async fn verify_license(app: tauri::AppHandle, license_key: String, product_id: Option<String>, offline: bool) -> Result<Value, String> {
    let key = validate_token_input(&license_key)?;
    let mut args = vec![
        "--verify-license".to_string(),
        key,
        "--json".to_string(),
    ];
    if let Some(pid) = product_id {
        args.push("--product-id".to_string());
        args.push(validate_token_input(&pid)?);
    }
    if offline {
        args.push("--offline".to_string());
    }
    invoke_sidecar_json(&app, args).await
}

#[tauri::command]
async fn update_blocklist(app: tauri::AppHandle, base_url: String) -> Result<Value, String> {
    let url = validate_token_input(&base_url)?;
    if !url.starts_with("https://") {
        return Err("Blocklist update URL must use HTTPS".to_string());
    }
    let args = vec![
        "--update-blocklist".to_string(),
        url,
        "--json".to_string(),
    ];
    invoke_sidecar_json(&app, args).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            let show_item = MenuItem::with_id(app, "show", "Open MinerGuard Pro", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("MinerGuard Pro")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                });
            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _tray = tray_builder.build(app)?;

            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.set_focus();
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            run_scan,
            quarantine_process,
            get_quarantine_vault,
            verify_license,
            update_blocklist
        ])
        .run(tauri::generate_context!())
        .expect("error while running MinerGuard Pro");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_pid_denylist() {
        assert!(validate_pid(0).is_err());
        assert!(validate_pid(1).is_err());
        assert!(validate_pid(4).is_err());
        assert!(validate_pid(std::process::id() as i32).is_err());
        assert_eq!(validate_pid(12345).unwrap(), 12345);
    }

    #[test]
    fn test_validate_safe_path_rejects_injection_and_traversal() {
        assert!(validate_safe_path("").is_err());
        assert!(validate_safe_path("/tmp/miner; rm -rf /").is_err());
        assert!(validate_safe_path("C:\\temp\\a|calc.exe").is_err());
        assert!(validate_safe_path("../../etc/passwd").is_err());
        assert!(validate_safe_path("../../etc/shadow").is_err());
        assert!(validate_pid_str("1234; rm -rf /").is_err());
        assert_eq!(validate_pid_str("1234").unwrap(), 1234);
        assert!(validate_safe_path("C:\\Users\\Alice\\allowlist.json").is_ok());

        let args = build_quarantine_args(1234, "/tmp/xmrig", true).unwrap();
        assert_eq!(args[0], "--scan");
        assert!(args.contains(&"--target-pid".to_string()));
        assert!(args.contains(&"1234".to_string()));
        assert!(args.contains(&"--offline".to_string()));
    }
}
