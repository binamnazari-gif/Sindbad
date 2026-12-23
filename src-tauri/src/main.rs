#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::State;
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;
use tokio::net::TcpStream;
use url::Url;

const SUB_URL: &str = "https://raw.githubusercontent.com/binamnazari-gif/Alibaba-Subs/main/sub.txt";
const META_URL: &str = "https://raw.githubusercontent.com/binamnazari-gif/Alibaba-Subs/main/meta.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerConfig {
    id: String,
    name: String,
    protocol: String,
    host: String,
    port: u16,
    country: String,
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

struct AppState {
    child: Mutex<Option<CommandChild>>,
    logs: Mutex<Vec<String>>,
}

fn push_log(state: &State<'_, AppState>, msg: String) {
    if let Ok(mut logs) = state.logs.lock() {
        logs.push(msg);
        if logs.len() > 200 {
            let drain_count = logs.len() - 200;
            logs.drain(0..drain_count);
        }
    }
}

fn detect_country(name: &str) -> String {
    let upper = name.to_uppercase();
    for (flag, code) in [
        ("🇩🇪", "DE"), ("🇺🇸", "US"), ("🇳🇱", "NL"), ("🇫🇷", "FR"),
        ("🇬🇧", "GB"), ("🇯🇵", "JP"), ("🇸🇬", "SG"), ("🇰🇷", "KR"),
        ("🇭🇰", "HK"), ("🇨🇦", "CA"), ("🇦🇺", "AU"), ("🇮🇹", "IT"),
        ("🇸🇪", "SE"), ("🇵🇱", "PL"), ("🇨🇭", "CH"), ("🇱🇹", "LT"),
        ("🇹🇷", "TR"), ("🇫🇮", "FI"), ("🇦🇪", "AE"),
    ] {
        if name.contains(flag) || upper.contains(&format!("{}-", code)) || upper.starts_with(code) {
            return format!("{} {}", flag, code);
        }
    }
    "🌐 Global".to_string()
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
        let name = v["ps"].as_str().unwrap_or("VMess Server").to_string();
        return Some(ServerConfig {
            id: format!("{}-{}", source, idx),
            country: detect_country(&name),
            name,
            protocol: "VMESS".to_string(),
            host,
            port,
            uri: trimmed.to_string(),
            source: source.to_string(),
        });
    }

    let parsed = Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme().to_uppercase();
    let host = parsed.host_str()?.to_string();
    let port = parsed.port().unwrap_or(443);
    let raw_frag = parsed.fragment().unwrap_or("Server");
    let name = url::form_urlencoded::parse(format!("x={}", raw_frag).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw_frag.to_string());

    Some(ServerConfig {
        id: format!("{}-{}", source, idx),
        country: detect_country(&name),
        name,
        protocol: scheme,
        host,
        port,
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
        _ => return Err(format!("Unsupported protocol in quick builder: {}", scheme)),
    };

    // TLS / Reality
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

    // Transport (WS / gRPC)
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
async fn fetch_alibaba_sub() -> Result<Vec<ServerConfig>, String> {
    let text = reqwest::get(SUB_URL)
        .await
        .map_err(|e| format!("خطا در دریافت ساب: {}", e))?
        .text()
        .await
        .map_err(|e| format!("خطا در خواندن ساب: {}", e))?;

    let list: Vec<ServerConfig> = text
        .lines()
        .enumerate()
        .filter_map(|(i, line)| parse_uri_to_server(line, i, "alibaba"))
        .collect();
    Ok(list)
}

#[tauri::command]
async fn fetch_sub_meta() -> Result<Value, String> {
    let val = reqwest::get(META_URL)
        .await
        .map_err(|e| e.to_string())?
        .json::<Value>()
        .await
        .map_err(|e| e.to_string())?;
    Ok(val)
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
async fn connect_vpn(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    options: ConnectOptions,
) -> Result<String, String> {
    // Stop existing connection if any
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
    outbounds.push(json!({ "type": "block", "tag": "block" }));

    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": 10808,
        "set_system_proxy": !options.tun_mode
    })];

    if options.tun_mode {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "Sandbad-TUN",
            "inet4_address": "172.19.0.1/30",
            "auto_route": true,
            "strict_route": true,
            "stack": "system"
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
        .map_err(|e| format!("خطا در ذخیره تنظیمات: {}", e))?;

    let sidecar = app
        .shell()
        .sidecar("sing-box")
        .map_err(|e| format!("هسته sing-box پیدا نشد: {}", e))?
        .args(["run", "-c", cfg_path.to_str().unwrap()]);

    let (mut rx, child) = sidecar
        .spawn()
        .map_err(|e| format!("خطا در اجرای هسته: {}", e))?;

    if let Ok(mut guard) = state.child.lock() {
        *guard = Some(child);
    }
    push_log(&state, "✅ سندباد با موفقیت متصل شد.".to_string());

    // Background log reader
    tauri::async_runtime::spawn(async move {
        while let Some(event) = rx.recv().await {
            if let CommandEvent::Stderr(line) | CommandEvent::Stdout(line) = event {
                let _ = String::from_utf8_lossy(&line);
            }
        }
    });

    Ok("متصل شد".to_string())
}

#[tauri::command]
fn disconnect_vpn(state: State<'_, AppState>) -> Result<String, String> {
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.take() {
            let _ = child.kill();
        }
    }
    push_log(&state, "⛔ اتصال سندباد قطع شد.".to_string());
    Ok("قطع شد".to_string())
}

#[tauri::command]
fn get_logs(state: State<'_, AppState>) -> Vec<String> {
    state.logs.lock().map(|l| l.clone()).unwrap_or_default()
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(AppState {
            child: Mutex::new(None),
            logs: Mutex::new(vec!["🚀 سندباد آماده اتصال است.".to_string()]),
        })
        .invoke_handler(tauri::generate_handler![
            fetch_alibaba_sub,
            fetch_sub_meta,
            parse_custom_configs,
            ping_server,
            connect_vpn,
            disconnect_vpn,
            get_logs
        ])
        .run(tauri::generate_context!())
        .expect("error while running Sandbad");
}
