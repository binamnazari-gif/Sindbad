#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{Manager, State};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;
use tokio::net::TcpStream;
use url::Url;

const SUB_URL: &str = "https://raw.githubusercontent.com/binamnazari-gif/Alibaba-Subs/main/sub.txt";
const GITHUB_RELEASES_API: &str = "https://api.github.com/repos/binamnazari-gif/Sindbad/releases/latest";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerConfig {
    id: String,
    name: String,
    protocol: String,
    host: String,
    port: u16,
    country: String,
    flag: String,
    uri: String,
    source: String,
}

#[derive(Debug, Deserialize)]
struct ConnectOptions {
    uri: String,
    double_vpn_uri: Option<String>,
    tun_mode: bool,
    bypass_iran: bool,
}

#[derive(Debug, Serialize)]
struct DiagnosticsResult {
    base_ms: i64,
    tunnel_ms: i64,
    youtube_ok: bool,
    telegram_ok: bool,
}

#[derive(Debug, Serialize)]
struct UpdateInfo {
    current_version: String,
    latest_version: String,
    has_update: bool,
    release_notes: String,
    download_url: String,
    asset_name: String,
    release_url: String,
}

struct AppState {
    child: Mutex<Option<CommandChild>>,
    logs: Arc<Mutex<Vec<String>>>,
}

#[cfg(target_os = "windows")]
fn set_windows_proxy(enable: bool) {
    let val = if enable { "1" } else { "0" };
    let _ = Command::new("reg")
        .args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            val,
            "/f",
        ])
        .output();

    if enable {
        let _ = Command::new("reg")
            .args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "/v",
                "ProxyServer",
                "/t",
                "REG_SZ",
                "/d",
                "127.0.0.1:10808",
                "/f",
            ])
            .output();
        let _ = Command::new("reg")
            .args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "/v",
                "ProxyOverride",
                "/t",
                "REG_SZ",
                "/d",
                "localhost;127.*;10.*;192.168.*;*.ir;<local>",
                "/f",
            ])
            .output();
    }
}

#[cfg(not(target_os = "windows"))]
fn set_windows_proxy(_enable: bool) {}

fn append_log(logs_arc: &Arc<Mutex<Vec<String>>>, msg: String) {
    let trimmed = msg.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut logs) = logs_arc.lock() {
        logs.push(trimmed.to_string());
        if logs.len() > 300 {
            let drain_count = logs.len() - 300;
            logs.drain(0..drain_count);
        }
    }
}

fn parse_ver(v: &str) -> Vec<u32> {
    v.trim()
        .trim_start_matches(['v', 'V'])
        .split('-')
        .next()
        .unwrap_or("")
        .split('.')
        .map(|p| p.parse::<u32>().unwrap_or(0))
        .collect()
}

fn is_newer_version(latest: &str, current: &str) -> bool {
    let l = parse_ver(latest);
    let c = parse_ver(current);
    let max_len = l.len().max(c.len());
    for i in 0..max_len {
        let lv = *l.get(i).unwrap_or(&0);
        let cv = *c.get(i).unwrap_or(&0);
        if lv > cv {
            return true;
        }
        if lv < cv {
            return false;
        }
    }
    false
}

fn build_http_client(use_proxy: bool, timeout_secs: u64) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent("Sandbad-Desktop-Updater")
        .timeout(Duration::from_secs(timeout_secs));
    if use_proxy {
        let proxy = reqwest::Proxy::all("http://127.0.0.1:10808")
            .map_err(|e| format!("Proxy config error: {}", e))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|e| format!("HTTP client error: {}", e))
}

fn detect_country(name: &str) -> (String, String) {
    let upper = name.to_uppercase();
    for (flag, code) in [
        ("🇩🇪", "DE"), ("🇺🇸", "US"), ("🇳🇱", "NL"), ("🇫🇷", "FR"),
        ("🇬🇧", "GB"), ("🇯🇵", "JP"), ("🇸🇬", "SG"), ("🇰🇷", "KR"),
        ("🇭🇰", "HK"), ("🇨🇦", "CA"), ("🇦🇺", "AU"), ("🇮🇹", "IT"),
        ("🇸🇪", "SE"), ("🇵🇱", "PL"), ("🇨🇭", "CH"), ("🇱🇹", "LT"),
        ("🇹🇷", "TR"), ("🇫🇮", "FI"), ("🇦🇪", "AE"), ("🇷🇺", "RU"),
    ] {
        if name.contains(flag) || upper.contains(&format!("{}-", code)) || upper.starts_with(code) {
            return (flag.to_string(), code.to_string());
        }
    }
    ("🌐".to_string(), "GL".to_string())
}

fn parse_uri_to_server(uri: &str, idx: usize, source: &str) -> Option<ServerConfig> {
    let trimmed = uri.trim();
    if trimmed.is_empty() || !trimmed.contains("://") {
        return None;
    }

    if trimmed.to_lowercase().starts_with("vmess://") {
        let b64 = trimmed[8..].split('#').next().unwrap_or("").trim();
        let decoded = general_purpose::STANDARD
            .decode(b64)
            .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(b64))
            .ok()?;
        let v: Value = serde_json::from_slice(&decoded).ok()?;
        let host = v["add"].as_str()?.to_string();
        let port = v["port"]
            .as_u64()
            .or_else(|| v["port"].as_str().and_then(|s| s.parse().ok()))? as u16;
        let name = v["ps"].as_str().unwrap_or("VMess Node").to_string();
        let (flag, country) = detect_country(&name);
        return Some(ServerConfig {
            id: format!("{}-{}", source, idx),
            name,
            protocol: "VMESS".to_string(),
            host,
            port,
            country,
            flag,
            uri: trimmed.to_string(),
            source: source.to_string(),
        });
    }

    let parsed = Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme().to_uppercase();
    let host = parsed.host_str()?.to_string();
    let port = parsed.port().unwrap_or(443);
    let raw_frag = parsed.fragment().unwrap_or("Node");
    let name = url::form_urlencoded::parse(format!("x={}", raw_frag).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw_frag.to_string());
    let (flag, country) = detect_country(&name);

    Some(ServerConfig {
        id: format!("{}-{}", source, idx),
        name,
        protocol: scheme,
        host,
        port,
        country,
        flag,
        uri: trimmed.to_string(),
        source: source.to_string(),
    })
}

fn build_outbound(uri: &str, tag: &str, detour: Option<&str>) -> Result<Value, String> {
    let trimmed = uri.trim();
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid URI: {}", e))?;
    let scheme = parsed.scheme().to_lowercase();
    let host = parsed.host_str().ok_or("Missing host")?.to_string();
    let port = parsed.port().unwrap_or(443);
    let qs: HashMap<String, String> = parsed.query_pairs().into_owned().collect();

    let mut out = match scheme.as_str() {
        "vless" => {
            let uuid = parsed.username().to_string();
            let mut o = json!({
                "type": "vless",
                "tag": tag,
                "server": host,
                "server_port": port,
                "uuid": uuid
            });
            if let Some(flow) = qs.get("flow").filter(|s| !s.is_empty()) {
                o["flow"] = json!(flow);
            }
            o
        }
        "trojan" => {
            let password = parsed.username().to_string();
            json!({
                "type": "trojan",
                "tag": tag,
                "server": host,
                "server_port": port,
                "password": password
            })
        }
        "hy2" | "hysteria2" => {
            let password = parsed.username().to_string();
            json!({
                "type": "hysteria2",
                "tag": tag,
                "server": host,
                "server_port": port,
                "password": password
            })
        }
        _ => return Err(format!("Unsupported protocol: {}", scheme)),
    };

    let sec = qs.get("security").map(|s| s.as_str()).unwrap_or("");
    if sec == "tls" || sec == "reality" || scheme == "trojan" || scheme == "hy2" || scheme == "hysteria2" {
        let sni = qs
            .get("sni")
            .or_else(|| qs.get("host"))
            .cloned()
            .unwrap_or_else(|| host.clone());
        let mut tls = json!({
            "enabled": true,
            "server_name": sni,
            "insecure": true
        });
        if let Some(fp) = qs.get("fp").filter(|s| !s.is_empty()) {
            tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
        }
        if sec == "reality" {
            tls["reality"] = json!({
                "enabled": true,
                "public_key": qs.get("pbk").cloned().unwrap_or_default(),
                "short_id": qs.get("sid").cloned().unwrap_or_default()
            });
        }
        out["tls"] = tls;
    }

    let net_type = qs.get("type").map(|s| s.as_str()).unwrap_or("tcp");
    if net_type == "ws" {
        let path = qs.get("path").cloned().unwrap_or_else(|| "/".to_string());
        let ws_host = qs.get("host").or_else(|| qs.get("Host")).cloned().unwrap_or_default();
        let mut transport = json!({ "type": "ws", "path": path });
        if !ws_host.is_empty() {
            transport["headers"] = json!({ "Host": ws_host });
        }
        out["transport"] = transport;
    } else if net_type == "grpc" {
        let svc = qs.get("serviceName").cloned().unwrap_or_default();
        out["transport"] = json!({ "type": "grpc", "service_name": svc });
    }

    if let Some(d) = detour {
        out["detour"] = json!(d);
    }

    Ok(out)
}

#[tauri::command]
fn get_app_version(app: tauri::AppHandle) -> String {
    app.package_info().version.to_string()
}

#[tauri::command]
async fn check_for_updates(app: tauri::AppHandle) -> Result<UpdateInfo, String> {
    let current_version = app.package_info().version.to_string();

    let direct_client = build_http_client(false, 8)?;
    let resp = match direct_client.get(GITHUB_RELEASES_API).send().await {
        Ok(r) => r,
        Err(_) => {
            let proxy_client = build_http_client(true, 10)?;
            proxy_client
                .get(GITHUB_RELEASES_API)
                .send()
                .await
                .map_err(|e| format!("Update check failed: {}", e))?
        }
    };

    if resp.status().as_u16() == 404 {
        return Ok(UpdateInfo {
            current_version: current_version.clone(),
            latest_version: current_version,
            has_update: false,
            release_notes: String::new(),
            download_url: String::new(),
            asset_name: String::new(),
            release_url: "https://github.com/binamnazari-gif/Sindbad/releases".to_string(),
        });
    }

    if !resp.status().is_success() {
        return Err(format!("GitHub API HTTP {}", resp.status()));
    }

    let json: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid release JSON: {}", e))?;

    let raw_tag = json["tag_name"].as_str().unwrap_or(&current_version);
    let latest_version = raw_tag.trim_start_matches(['v', 'V']).to_string();
    let release_notes = json["body"].as_str().unwrap_or("").trim().to_string();
    let release_url = json["html_url"]
        .as_str()
        .unwrap_or("https://github.com/binamnazari-gif/Sindbad/releases")
        .to_string();

    let mut download_url = String::new();
    let mut asset_name = String::new();

    if let Some(assets) = json["assets"].as_array() {
        // Prefer NSIS setup .exe first, then any .exe asset
        let chosen = assets
            .iter()
            .find(|a| {
                let n = a["name"].as_str().unwrap_or("").to_lowercase();
                n.ends_with(".exe") && (n.contains("setup") || n.contains("sandbad"))
            })
            .or_else(|| {
                assets.iter().find(|a| {
                    a["name"]
                        .as_str()
                        .unwrap_or("")
                        .to_lowercase()
                        .ends_with(".exe")
                })
            });

        if let Some(asset) = chosen {
            download_url = asset["browser_download_url"]
                .as_str()
                .unwrap_or("")
                .to_string();
            asset_name = asset["name"]
                .as_str()
                .unwrap_or("Sandbad-Setup.exe")
                .to_string();
        }
    }

    let has_update = is_newer_version(&latest_version, &current_version) && !download_url.is_empty();

    Ok(UpdateInfo {
        current_version,
        latest_version,
        has_update,
        release_notes,
        download_url,
        asset_name,
        release_url,
    })
}

#[tauri::command]
async fn download_and_install_update(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    download_url: String,
    asset_name: String,
) -> Result<String, String> {
    let allowed = download_url.starts_with("https://github.com/binamnazari-gif/Sindbad/")
        || download_url.starts_with("https://objects.githubusercontent.com/")
        || download_url.starts_with("https://release-assets.githubusercontent.com/");
    if !allowed {
        return Err("Blocked untrusted update URL".to_string());
    }

    let safe_name = asset_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect::<String>();
    let filename = if safe_name.to_lowercase().ends_with(".exe") {
        safe_name
    } else {
        "Sandbad-Update-Setup.exe".to_string()
    };

    append_log(&state.logs, format!("⬇ Downloading update: {}", filename));

    let direct_client = build_http_client(false, 120)?;
    let resp = match direct_client.get(&download_url).send().await {
        Ok(r) if r.status().is_success() => r,
        _ => {
            let proxy_client = build_http_client(true, 120)?;
            let r = proxy_client
                .get(&download_url)
                .send()
                .await
                .map_err(|e| format!("Download failed: {}", e))?;
            if !r.status().is_success() {
                return Err(format!("Download HTTP {}", r.status()));
            }
            r
        }
    };

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Download read error: {}", e))?;

    if bytes.len() < 100_000 {
        return Err("Downloaded installer is unexpectedly small or corrupted".to_string());
    }

    let installer_path = std::env::temp_dir().join(&filename);
    std::fs::write(&installer_path, &bytes)
        .map_err(|e| format!("Failed to save installer: {}", e))?;

    // Cleanly disconnect VPN & clear Windows System Proxy before launching NSIS installer
    set_windows_proxy(false);
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.take() {
            let _ = child.kill();
        }
    }

    append_log(
        &state.logs,
        format!("🚀 Launching installer: {}", installer_path.display()),
    );

    Command::new(&installer_path)
        .spawn()
        .map_err(|e| format!("Failed to start installer: {}", e))?;

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(450)).await;
        app_handle.exit(0);
    });

    Ok("Installer launched".to_string())
}

#[tauri::command]
async fn fetch_sub() -> Result<Vec<ServerConfig>, String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| e.to_string())?;

    let text = client
        .get(SUB_URL)
        .send()
        .await
        .map_err(|e| format!("Fetch error: {}", e))?
        .text()
        .await
        .map_err(|e| format!("Read error: {}", e))?;

    let list: Vec<ServerConfig> = text
        .lines()
        .enumerate()
        .filter_map(|(i, line)| parse_uri_to_server(line, i, "sub"))
        .collect();
    Ok(list)
}

#[tauri::command]
fn parse_custom_configs(text: String) -> Vec<ServerConfig> {
    let decoded = if !text.contains("://") {
        general_purpose::STANDARD
            .decode(text.trim())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or(text)
    } else {
        text
    };

    decoded
        .lines()
        .enumerate()
        .filter_map(|(i, line)| parse_uri_to_server(line, i, "custom"))
        .collect()
}

#[tauri::command]
async fn ping_server(host: String, port: u16) -> i64 {
    let start = Instant::now();
    let addr = format!("{}:{}", host, port);
    match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr)).await {
        Ok(Ok(_)) => start.elapsed().as_millis() as i64,
        _ => -1,
    }
}

#[tauri::command]
async fn run_diagnostics() -> DiagnosticsResult {
    let base_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
        .unwrap();
    let t0 = Instant::now();
    let base_ms = match base_client.get("https://www.google.com/generate_204").send().await {
        Ok(_) => t0.elapsed().as_millis() as i64,
        Err(_) => -1,
    };

    let proxy_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all("http://127.0.0.1:10808").unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let t1 = Instant::now();
    let tunnel_ms = match proxy_client.get("https://www.google.com/generate_204").send().await {
        Ok(_) => t1.elapsed().as_millis() as i64,
        Err(_) => -1,
    };

    let youtube_ok = proxy_client.get("https://www.youtube.com/generate_204").send().await.is_ok();
    let telegram_ok = proxy_client.get("https://core.telegram.org").send().await.is_ok();

    DiagnosticsResult {
        base_ms,
        tunnel_ms,
        youtube_ok,
        telegram_ok,
    }
}

#[tauri::command]
async fn connect_vpn(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    options: ConnectOptions,
) -> Result<String, String> {
    set_windows_proxy(false);
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.take() {
            let _ = child.kill();
        }
    }

    let mut outbounds = Vec::new();
    let final_tag = if let Some(hop2_uri) = options.double_vpn_uri.filter(|s| !s.trim().is_empty()) {
        let hop1 = build_outbound(&options.uri, "hop1", None)?;
        let hop2 = build_outbound(&hop2_uri, "proxy", Some("hop1"))?;
        outbounds.push(hop2);
        outbounds.push(hop1);
        "proxy"
    } else {
        let main_out = build_outbound(&options.uri, "proxy", None)?;
        outbounds.push(main_out);
        "proxy"
    };

    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": 10808,
        "sniff": true,
        "sniff_override_destination": true
    })];

    if options.tun_mode {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "Sandbad-TUN",
            "address": ["172.19.0.1/30"],
            "auto_route": true,
            "strict_route": false,
            "sniff": true
        }));
    }

    let mut rules = vec![json!({ "ip_is_private": true, "outbound": "direct" })];
    if options.bypass_iran {
        rules.push(json!({ "domain_suffix": [".ir"], "outbound": "direct" }));
    }

    let config = json!({
        "log": { "level": "info", "timestamp": true },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": final_tag,
            "auto_detect_interface": true
        }
    });

    let cfg_path = std::env::temp_dir().join("sandbad_config.json");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&config).unwrap())
        .map_err(|e| format!("Config write error: {}", e))?;

    let sidecar = app
        .shell()
        .sidecar("sing-box")
        .map_err(|e| format!("sing-box not found: {}", e))?
        .args(["run", "-c", cfg_path.to_str().unwrap()]);

    let (mut rx, child) = sidecar
        .spawn()
        .map_err(|e| format!("Core spawn error: {}", e))?;

    if let Ok(mut guard) = state.child.lock() {
        *guard = Some(child);
    }

    let logs_clone = Arc::clone(&state.logs);
    append_log(&logs_clone, "✅ Core started on 127.0.0.1:10808".to_string());

    tauri::async_runtime::spawn(async move {
        while let Some(event) = rx.recv().await {
            match event {
                CommandEvent::Stdout(line) => {
                    append_log(&logs_clone, String::from_utf8_lossy(&line).to_string());
                }
                CommandEvent::Stderr(line) => {
                    append_log(&logs_clone, String::from_utf8_lossy(&line).to_string());
                }
                CommandEvent::Terminated(payload) => {
                    set_windows_proxy(false);
                    append_log(&logs_clone, format!("⚠ Core exited (code: {:?})", payload.code));
                    break;
                }
                _ => {}
            }
        }
    });

    // Wait briefly to ensure core didn't crash immediately, then enable Windows System Proxy
    tokio::time::sleep(Duration::from_millis(600)).await;
    if !options.tun_mode {
        set_windows_proxy(true);
        append_log(&state.logs, "🌐 Windows System Proxy enabled (127.0.0.1:10808)".to_string());
    }

    Ok("Connected".to_string())
}

#[tauri::command]
fn disconnect_vpn(state: State<'_, AppState>) -> Result<String, String> {
    set_windows_proxy(false);
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.take() {
            let _ = child.kill();
        }
    }
    append_log(&state.logs, "⛔ Disconnected & System Proxy cleared.".to_string());
    Ok("Disconnected".to_string())
}

#[tauri::command]
fn get_logs(state: State<'_, AppState>) -> Vec<String> {
    state.logs.lock().map(|l| l.clone()).unwrap_or_default()
}

#[tauri::command]
fn clear_logs(state: State<'_, AppState>) {
    if let Ok(mut l) = state.logs.lock() {
        l.clear();
        l.push("Logs cleared.".to_string());
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(AppState {
            child: Mutex::new(None),
            logs: Arc::new(Mutex::new(vec!["Sandbad ready.".to_string()])),
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                set_windows_proxy(false);
                let state = window.state::<AppState>();
                if let Ok(mut guard) = state.child.lock() {
                    if let Some(child) = guard.take() {
                        let _ = child.kill();
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_app_version,
            check_for_updates,
            download_and_install_update,
            fetch_sub,
            parse_custom_configs,
            ping_server,
            run_diagnostics,
            connect_vpn,
            disconnect_vpn,
            get_logs,
            clear_logs
        ])
        .run(tauri::generate_context!())
        .expect("error while running Sandbad");
}
