#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{Manager, State};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;
use tokio::net::TcpStream;
use url::Url;

const SUB_URL: &str = "https://raw.githubusercontent.com/binamnazari-gif/Alibaba-Subs/main/sub.txt";
const GITHUB_RELEASES_API: &str = "https://api.github.com/repos/binamnazari-gif/Sindbad/releases/latest";
const DEFAULT_PROXY_PORT: u16 = 17808;
const DEFAULT_CLASH_PORT: u16 = 19190;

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
    #[serde(default)]
    double_vpn_uri: Option<String>,
    #[serde(default)]
    wireguard_conf: Option<String>,
    tun_mode: bool,
    bypass_iran: bool,
    #[serde(default)]
    kill_switch: bool,
    #[serde(default)]
    block_ads: bool,
}

#[derive(Debug, Serialize)]
struct DiagnosticsResult {
    base_ms: i64,
    tunnel_ms: i64,
    youtube_ok: bool,
    telegram_ok: bool,
    exit_ip: String,
    exit_country: String,
}

#[derive(Debug, Serialize)]
struct TrafficStats {
    down_bps: u64,
    up_bps: u64,
    total_down: u64,
    total_up: u64,
    connected: bool,
    kill_switch_triggered: bool,
    proxy_port: u16,
    effective_tun: bool,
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

#[derive(Debug, Serialize)]
struct WireGuardSummary {
    valid: bool,
    endpoint: String,
    address: String,
    error: String,
}

struct AppState {
    child: Mutex<Option<CommandChild>>,
    logs: Arc<Mutex<Vec<String>>>,
    core_alive: Arc<AtomicBool>,
    user_disconnected: Arc<AtomicBool>,
    kill_switch_enabled: Arc<AtomicBool>,
    kill_switch_triggered: Arc<AtomicBool>,
    effective_tun: Arc<AtomicBool>,
    proxy_port: AtomicU16,
    clash_port: AtomicU16,
    traffic_prev: Mutex<(u64, u64, Instant)>,
}

fn pick_free_port(preferred: u16) -> u16 {
    for offset in 0..30u16 {
        let p = preferred.saturating_add(offset);
        if TcpListener::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
    TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
        .unwrap_or(preferred)
}

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[cfg(target_os = "windows")]
#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut std::ffi::c_void,
        dw_option: u32,
        lp_buffer: *mut std::ffi::c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[cfg(target_os = "windows")]
fn is_windows_admin() -> bool {
    Command::new("net")
        .arg("session")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(target_os = "windows"))]
fn is_windows_admin() -> bool {
    false
}

#[cfg(target_os = "windows")]
fn set_windows_proxy(enable: bool, port: u16) {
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
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    if enable {
        let proxy_addr = format!("127.0.0.1:{}", port);
        let _ = Command::new("reg")
            .args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "/v",
                "ProxyServer",
                "/t",
                "REG_SZ",
                "/d",
                &proxy_addr,
                "/f",
            ])
            .creation_flags(CREATE_NO_WINDOW)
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
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    // Immediately notify Chrome, Edge, and Windows WinINet so browsers route traffic without restart
    unsafe {
        InternetSetOptionW(std::ptr::null_mut(), 39, std::ptr::null_mut(), 0); // INTERNET_OPTION_SETTINGS_CHANGED
        InternetSetOptionW(std::ptr::null_mut(), 37, std::ptr::null_mut(), 0); // INTERNET_OPTION_REFRESH
    }
}

#[cfg(not(target_os = "windows"))]
fn set_windows_proxy(_enable: bool, _port: u16) {}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(ch) = chars.next() {
                    if ch.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn append_log(logs_arc: &Arc<Mutex<Vec<String>>>, msg: String) {
    let cleaned = strip_ansi(&msg);
    let trimmed = cleaned.trim();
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

fn last_fatal_log(logs_arc: &Arc<Mutex<Vec<String>>>) -> Option<String> {
    if let Ok(logs) = logs_arc.lock() {
        for line in logs.iter().rev().take(20) {
            let up = line.to_uppercase();
            if up.contains("FATAL") || up.contains("ERROR") || up.contains("FAILED") {
                return Some(line.clone());
            }
        }
    }
    None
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

fn build_http_client(
    use_proxy: bool,
    proxy_port: u16,
    timeout_secs: u64,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent("Sandbad-Desktop")
        .timeout(Duration::from_secs(timeout_secs));
    if use_proxy {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", proxy_port))
            .map_err(|e| format!("Proxy config error: {}", e))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|e| format!("HTTP client error: {}", e))
}

fn decode_b64_loose(input: &str) -> Result<Vec<u8>, String> {
    let clean: String = input.trim().chars().filter(|c| !c.is_whitespace()).collect();
    let padded = match clean.len() % 4 {
        2 => format!("{}==", clean),
        3 => format!("{}=", clean),
        _ => clean.clone(),
    };
    general_purpose::STANDARD
        .decode(&padded)
        .or_else(|_| general_purpose::URL_SAFE.decode(&padded))
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&clean))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&clean))
        .map_err(|e| format!("Base64 decode error: {}", e))
}

fn percent_decode_str(raw: &str) -> String {
    url::form_urlencoded::parse(format!("x={}", raw).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw.to_string())
}

fn sanitize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

fn sanitize_utls_fp(raw: &str) -> Option<&'static str> {
    match raw.trim().to_lowercase().as_str() {
        "chrome" | "chrome_auto" => Some("chrome"),
        "firefox" => Some("firefox"),
        "edge" => Some("edge"),
        "safari" => Some("safari"),
        "360" => Some("360"),
        "qq" => Some("qq"),
        "ios" => Some("ios"),
        "android" => Some("android"),
        "random" => Some("random"),
        "randomized" => Some("randomized"),
        _ => None,
    }
}

fn build_ws_transport(raw_path: &str, ws_host: &str) -> Value {
    let mut path = if raw_path.trim().is_empty() {
        "/".to_string()
    } else {
        raw_path.trim().to_string()
    };

    let mut max_early_data: Option<u32> = None;
    if let Some(idx) = path.find("?ed=") {
        let ed_part = &path[idx + 4..];
        let digits: String = ed_part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(n) = digits.parse::<u32>() {
            if n > 0 {
                max_early_data = Some(n);
            }
        }
        path = path[..idx].to_string();
        if path.is_empty() {
            path = "/".to_string();
        }
    }

    let mut transport = json!({
        "type": "ws",
        "path": path
    });
    if !ws_host.trim().is_empty() {
        transport["headers"] = json!({ "Host": ws_host.trim() });
    }
    if let Some(ed) = max_early_data {
        transport["max_early_data"] = json!(ed);
        transport["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
    }
    transport
}

fn detect_country(name: &str) -> (String, String) {
    let upper = name.to_uppercase();
    let tokens: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();

    let table: &[(&str, &str, &[&str], &[&str])] = &[
        ("🇺🇸", "US", &["US", "USA"], &["UNITED STATES", "AMERICA", "NEW YORK", "LOS ANGELES", "DALLAS", "MIAMI", "CHICAGO", "SEATTLE", "SAN JOSE", "ASHBURN", "ATLANTA", "PHOENIX", "SILICON", "VIRGINIA", "CALIFORNIA", "TEXAS", "آمریکا", "امریکا"]),
        ("🇩🇪", "DE", &["DE", "GER"], &["GERMANY", "FRANKFURT", "BERLIN", "MUNICH", "NUREMBERG", "FALKENSTEIN", "آلمان"]),
        ("🇳🇱", "NL", &["NL", "NLD"], &["NETHERLANDS", "AMSTERDAM", "HOLLAND", "هلند"]),
        ("🇬🇧", "GB", &["GB", "UK"], &["UNITED KINGDOM", "BRITAIN", "LONDON", "MANCHESTER", "انگلیس", "لندن"]),
        ("🇫🇷", "FR", &["FR", "FRA"], &["FRANCE", "PARIS", "MARSEILLE", "فرانسه"]),
        ("🇨🇦", "CA", &["CA", "CAN"], &["CANADA", "TORONTO", "MONTREAL", "VANCOUVER", "کانادا"]),
        ("🇯🇵", "JP", &["JP", "JPN"], &["JAPAN", "TOKYO", "OSAKA", "ژاپن"]),
        ("🇸🇬", "SG", &["SG", "SGP"], &["SINGAPORE", "سنگاپور"]),
        ("🇰🇷", "KR", &["KR", "KOR"], &["KOREA", "SEOUL", "کره"]),
        ("🇭🇰", "HK", &["HK", "HKG"], &["HONG KONG", "HONGKONG", "هنگ کنگ"]),
        ("🇦🇺", "AU", &["AU", "AUS"], &["AUSTRALIA", "SYDNEY", "MELBOURNE", "استرالیا"]),
        ("🇹🇷", "TR", &["TR", "TUR"], &["TURKEY", "TURKIYE", "ISTANBUL", "ANKARA", "ترکیه"]),
        ("🇫🇮", "FI", &["FI", "FIN"], &["FINLAND", "HELSINKI", "فنلاند"]),
        ("🇸🇪", "SE", &["SE", "SWE"], &["SWEDEN", "STOCKHOLM", "سوئد"]),
        ("🇨🇭", "CH", &["CH", "CHE"], &["SWITZERLAND", "ZURICH", "GENEVA", "سوئیس"]),
        ("🇵🇱", "PL", &["PL", "POL"], &["POLAND", "WARSAW", "لهستان"]),
        ("🇮🇹", "IT", &["IT", "ITA"], &["ITALY", "MILAN", "ROME", "ایتالیا"]),
        ("🇱🇹", "LT", &["LT", "LTU"], &["LITHUANIA", "VILNIUS", "لیتوانی"]),
        ("🇦🇪", "AE", &["AE", "UAE"], &["EMIRATES", "DUBAI", "امارات", "دبی"]),
        ("🇷🇺", "RU", &["RU", "RUS"], &["RUSSIA", "MOSCOW", "روسیه"]),
    ];

    for (flag, code, code_tokens, keywords) in table {
        if name.contains(flag)
            || code_tokens.iter().any(|ct| tokens.iter().any(|t| t == ct))
            || keywords.iter().any(|kw| upper.contains(kw) || name.contains(kw))
        {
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
        let decoded = decode_b64_loose(b64).ok()?;
        let v: Value = serde_json::from_slice(&decoded).ok()?;
        let host = sanitize_host(v["add"].as_str()?);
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
    if !matches!(scheme.as_str(), "VLESS" | "TROJAN" | "HY2" | "HYSTERIA2" | "SS") {
        return None;
    }
    let host = sanitize_host(parsed.host_str()?);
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

    if trimmed.to_lowercase().starts_with("vmess://") {
        let b64 = trimmed[8..].split('#').next().unwrap_or("").trim();
        let decoded = decode_b64_loose(b64)?;
        let v: Value = serde_json::from_slice(&decoded)
            .map_err(|e| format!("Invalid VMess JSON: {}", e))?;
        let host = sanitize_host(v["add"].as_str().ok_or("Missing VMess host")?);
        let port = v["port"]
            .as_u64()
            .or_else(|| v["port"].as_str().and_then(|s| s.parse().ok()))
            .ok_or("Missing VMess port")? as u16;
        let uuid = v["id"].as_str().ok_or("Missing VMess id")?.trim().to_string();
        if uuid.is_empty() {
            return Err("Empty VMess UUID".to_string());
        }
        let aid = v["aid"]
            .as_u64()
            .or_else(|| v["aid"].as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(0);
        let raw_scy = v["scy"].as_str().unwrap_or("auto").trim().to_lowercase();
        let security = match raw_scy.as_str() {
            "auto" | "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305" => raw_scy.as_str(),
            _ => "auto",
        };

        let mut out = json!({
            "type": "vmess",
            "tag": tag,
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "security": security,
            "alter_id": aid
        });

        let tls_flag = v["tls"].as_str().unwrap_or("").trim().to_lowercase();
        if tls_flag == "tls" {
            let sni = v["sni"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| v["host"].as_str().filter(|s| !s.trim().is_empty()))
                .unwrap_or(&host);
            let mut tls = json!({
                "enabled": true,
                "server_name": sni.trim(),
                "insecure": true
            });
            if let Some(fp_raw) = v["fp"].as_str() {
                if let Some(fp) = sanitize_utls_fp(fp_raw) {
                    tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
                }
            }
            let v_net = v["net"].as_str().unwrap_or("tcp").trim().to_lowercase();
            if v_net == "ws" || v_net == "httpupgrade" {
                tls["alpn"] = json!(["http/1.1"]);
            } else if v_net == "grpc" {
                tls["alpn"] = json!(["h2"]);
            }
            out["tls"] = tls;
        }

        let net = v["net"].as_str().unwrap_or("tcp").trim().to_lowercase();
        match net.as_str() {
            "ws" => {
                let path = v["path"].as_str().unwrap_or("/");
                let ws_host = v["host"].as_str().unwrap_or("");
                out["transport"] = build_ws_transport(path, ws_host);
            }
            "grpc" => {
                let svc = v["path"].as_str().unwrap_or("").trim();
                out["transport"] = json!({ "type": "grpc", "service_name": svc });
            }
            "httpupgrade" => {
                let path = v["path"].as_str().filter(|s| !s.trim().is_empty()).unwrap_or("/");
                let h = v["host"].as_str().unwrap_or("").trim();
                let mut tr = json!({ "type": "httpupgrade", "path": path });
                if !h.is_empty() {
                    tr["host"] = json!(h);
                }
                out["transport"] = tr;
            }
            "" | "tcp" | "raw" | "none" => {}
            other => return Err(format!("Unsupported VMess transport: {}", other)),
        }

        if let Some(d) = detour {
            out["detour"] = json!(d);
        }
        return Ok(out);
    }

    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid URI: {}", e))?;
    let scheme = parsed.scheme().to_lowercase();
    let host = sanitize_host(parsed.host_str().ok_or("Missing host")?);
    let port = parsed.port().unwrap_or(443);
    let qs: HashMap<String, String> = parsed.query_pairs().into_owned().collect();

    let net_type = qs
        .get("type")
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_else(|| "tcp".to_string());

    if matches!(net_type.as_str(), "xhttp" | "splithttp" | "kcp" | "mkcp") {
        return Err(format!("Unsupported transport in sing-box: {}", net_type));
    }

    let sec = qs
        .get("security")
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();

    let mut out = match scheme.as_str() {
        "vless" => {
            let uuid = parsed.username().trim().to_string();
            if uuid.is_empty() {
                return Err("Missing VLESS UUID".to_string());
            }
            let mut o = json!({
                "type": "vless",
                "tag": tag,
                "server": host,
                "server_port": port,
                "uuid": uuid
            });
            if let Some(raw_flow) = qs.get("flow") {
                let fl = raw_flow.trim().to_lowercase();
                if (fl == "xtls-rprx-vision" || fl == "xtls-rprx-vision-udp443")
                    && (sec == "tls" || sec == "reality")
                    && matches!(net_type.as_str(), "tcp" | "raw" | "")
                {
                    o["flow"] = json!("xtls-rprx-vision");
                }
            }
            o
        }
        "trojan" => {
            let password = percent_decode_str(parsed.username());
            json!({
                "type": "trojan",
                "tag": tag,
                "server": host,
                "server_port": port,
                "password": password
            })
        }
        "hy2" | "hysteria2" => {
            let password = percent_decode_str(parsed.username());
            json!({
                "type": "hysteria2",
                "tag": tag,
                "server": host,
                "server_port": port,
                "password": password
            })
        }
        "ss" => {
            let user_raw = parsed.username();
            let (method, password) = if let Some(pass) = parsed.password() {
                (user_raw.to_string(), pass.to_string())
            } else {
                let dec_bytes = decode_b64_loose(user_raw)?;
                let dec = String::from_utf8(dec_bytes)
                    .map_err(|_| "Invalid Shadowsocks UTF-8 credentials")?;
                let mut parts = dec.splitn(2, ':');
                (
                    parts.next().unwrap_or("aes-256-gcm").to_string(),
                    parts.next().unwrap_or("").to_string(),
                )
            };
            json!({
                "type": "shadowsocks",
                "tag": tag,
                "server": host,
                "server_port": port,
                "method": method,
                "password": password
            })
        }
        _ => return Err(format!("Unsupported protocol: {}", scheme)),
    };

    if sec == "tls" || sec == "reality" || scheme == "trojan" || scheme == "hy2" || scheme == "hysteria2" {
        let sni = qs
            .get("sni")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| qs.get("host").filter(|s| !s.trim().is_empty()))
            .cloned()
            .unwrap_or_else(|| host.clone());
        let mut tls = json!({
            "enabled": true,
            "server_name": sni.trim(),
            "insecure": true
        });

        let fp = qs.get("fp").and_then(|f| sanitize_utls_fp(f));

        if sec == "reality" {
            let pbk = qs.get("pbk").map(|s| s.trim().to_string()).unwrap_or_default();
            if pbk.is_empty() {
                return Err("Reality config missing public key (pbk)".to_string());
            }
            let sid = qs.get("sid").map(|s| s.trim().to_string()).unwrap_or_default();
            tls["utls"] = json!({
                "enabled": true,
                "fingerprint": fp.unwrap_or("chrome")
            });
            tls["reality"] = json!({
                "enabled": true,
                "public_key": pbk,
                "short_id": sid
            });
        } else if let Some(valid_fp) = fp {
            tls["utls"] = json!({ "enabled": true, "fingerprint": valid_fp });
        }

        if net_type == "ws" || net_type == "httpupgrade" {
            tls["alpn"] = json!(["http/1.1"]);
        } else if net_type == "grpc" {
            tls["alpn"] = json!(["h2"]);
        } else if let Some(alpn_raw) = qs.get("alpn").filter(|s| !s.trim().is_empty()) {
            let alpns: Vec<String> = alpn_raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !alpns.is_empty() {
                tls["alpn"] = json!(alpns);
            }
        }

        out["tls"] = tls;
    }

    if net_type == "ws" {
        let path = qs.get("path").map(|s| s.as_str()).unwrap_or("/");
        let ws_host = qs
            .get("host")
            .or_else(|| qs.get("Host"))
            .map(|s| s.as_str())
            .unwrap_or("");
        out["transport"] = build_ws_transport(path, ws_host);
    } else if net_type == "grpc" {
        let svc = qs.get("serviceName").map(|s| s.trim()).unwrap_or("");
        out["transport"] = json!({ "type": "grpc", "service_name": svc });
    } else if net_type == "httpupgrade" {
        let path = qs
            .get("path")
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| "/".to_string());
        let h = qs.get("host").or_else(|| qs.get("Host")).cloned().unwrap_or_default();
        let mut transport = json!({ "type": "httpupgrade", "path": path });
        if !h.trim().is_empty() {
            transport["host"] = json!(h.trim());
        }
        out["transport"] = transport;
    }

    if let Some(d) = detour {
        out["detour"] = json!(d);
    }

    Ok(out)
}

fn parse_wireguard_conf(conf: &str, tag: &str, detour: Option<&str>) -> Result<(Value, String, String), String> {
    let mut section = String::new();
    let mut private_key = String::new();
    let mut addresses: Vec<String> = Vec::new();
    let mut public_key = String::new();
    let mut preshared_key = String::new();
    let mut endpoint_raw = String::new();
    let mut allowed_ips: Vec<String> = Vec::new();
    let mut reserved_bytes: Vec<u8> = Vec::new();
    let mut mtu: u32 = 1280;

    let trimmed_conf = conf.trim();
    if let Some(first_wg_line) = trimmed_conf
        .lines()
        .map(|l| l.trim())
        .find(|l| l.to_lowercase().starts_with("wireguard://") || l.to_lowercase().starts_with("wg://"))
    {
        let normalized = if first_wg_line.to_lowercase().starts_with("wg://") {
            format!("wireguard://{}", &first_wg_line[5..])
        } else {
            first_wg_line.to_string()
        };
        let u = url::Url::parse(&normalized).map_err(|_| "Invalid wireguard:// URI".to_string())?;
        private_key = percent_decode_str(u.username()).trim().to_string();
        if let Some(h) = u.host_str() {
            let p = u.port().unwrap_or(51820);
            endpoint_raw = if h.contains(':') && !h.starts_with('[') {
                format!("[{}]:{}", h, p)
            } else {
                format!("{}:{}", h, p)
            };
        }
        for (k_raw, v_raw) in u.query_pairs() {
            let k = k_raw.to_lowercase();
            let v = v_raw.trim();
            match k.as_str() {
                "publickey" | "pbk" | "peerpublickey" => public_key = v.to_string(),
                "presharedkey" | "psk" => preshared_key = v.to_string(),
                "privatekey" | "secretkey" if private_key.is_empty() => private_key = v.to_string(),
                "address" | "ip" => {
                    for part in v.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            if p.contains('/') {
                                addresses.push(p.to_string());
                            } else if p.contains(':') {
                                addresses.push(format!("{}/128", p));
                            } else {
                                addresses.push(format!("{}/32", p));
                            }
                        }
                    }
                }
                "mtu" => {
                    if let Ok(m) = v.parse::<u32>() {
                        mtu = m.clamp(1200, 1280);
                    }
                }
                "reserved" => {
                    let nums: Vec<u8> = v
                        .split(',')
                        .filter_map(|s| s.trim().parse::<u8>().ok())
                        .collect();
                    if nums.len() == 3 {
                        reserved_bytes = nums;
                    } else if let Ok(dec) = decode_b64_loose(v) {
                        if dec.len() == 3 {
                            reserved_bytes = dec;
                        }
                    }
                }
                _ => {}
            }
        }
        if addresses.is_empty() {
            addresses.push("172.16.0.2/32".to_string());
        }
    } else {
    for raw_line in trimmed_conf.lines() {
        let line = raw_line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_lowercase();
            continue;
        }
        if let Some((k_raw, v_raw)) = line.split_once('=') {
            let key = k_raw.trim().to_lowercase();
            let val = v_raw.trim();
            match (section.as_str(), key.as_str()) {
                ("interface", "privatekey") => private_key = val.to_string(),
                ("interface", "address") => {
                    for part in val.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            if p.contains('/') {
                                addresses.push(p.to_string());
                            } else if p.contains(':') {
                                addresses.push(format!("{}/128", p));
                            } else {
                                addresses.push(format!("{}/32", p));
                            }
                        }
                    }
                }
                ("interface", "mtu") => {
                    if let Ok(m) = val.parse::<u32>() {
                        mtu = m.clamp(1200, 1280);
                    }
                }
                ("peer", "publickey") => public_key = val.to_string(),
                ("peer", "presharedkey") => preshared_key = val.to_string(),
                ("peer", "endpoint") => endpoint_raw = val.to_string(),
                ("peer", "allowedips") => {
                    for part in val.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            allowed_ips.push(p.to_string());
                        }
                    }
                }
                ("peer", "reserved") | ("interface", "reserved") => {
                    let nums: Vec<u8> = val
                        .split(',')
                        .filter_map(|s| s.trim().parse::<u8>().ok())
                        .collect();
                    if nums.len() == 3 {
                        reserved_bytes = nums;
                    }
                }
                _ => {}
            }
        }
    }

    }

    if private_key.is_empty() {
        return Err("WireGuard config missing PrivateKey".to_string());
    }
    if public_key.is_empty() {
        return Err("WireGuard config missing Peer PublicKey".to_string());
    }
    if endpoint_raw.is_empty() {
        return Err("WireGuard config missing Peer Endpoint".to_string());
    }
    if addresses.is_empty() {
        return Err("WireGuard config missing Interface Address".to_string());
    }

    let (ep_host, ep_port) = if endpoint_raw.starts_with('[') {
        let close = endpoint_raw.find(']').ok_or("Invalid IPv6 Endpoint")?;
        let h = endpoint_raw[1..close].to_string();
        let p = endpoint_raw[close + 1..]
            .trim_start_matches(':')
            .parse::<u16>()
            .map_err(|_| "Invalid Endpoint port")?;
        (h, p)
    } else if let Some((h, p_str)) = endpoint_raw.rsplit_once(':') {
        let p = p_str.trim().parse::<u16>().map_err(|_| "Invalid Endpoint port")?;
        (h.trim().to_string(), p)
    } else {
        return Err("WireGuard Endpoint must be host:port".to_string());
    };

    if allowed_ips.is_empty() {
        allowed_ips = vec!["0.0.0.0/0".to_string(), "::/0".to_string()];
    }

    let mut peer = json!({
        "address": ep_host,
        "port": ep_port,
        "public_key": public_key,
        "allowed_ips": allowed_ips,
        "persistent_keepalive_interval": 25
    });
    if !preshared_key.is_empty() {
        peer["pre_shared_key"] = json!(preshared_key);
    }
    if reserved_bytes.len() == 3 {
        peer["reserved"] = json!(reserved_bytes);
    }

    let mut endpoint_obj = json!({
        "type": "wireguard",
        "tag": tag,
        "system": false,
        "mtu": mtu,
        "address": addresses,
        "private_key": private_key,
        "peers": [peer]
    });
    if let Some(d) = detour {
        endpoint_obj["detour"] = json!(d);
    }

    let ep_display = format!("{}:{}", ep_host, ep_port);
    let addr_display = addresses.first().cloned().unwrap_or_default();
    Ok((endpoint_obj, ep_display, addr_display))
}

fn build_singbox_config(
    outbounds: Vec<Value>,
    endpoints: Vec<Value>,
    final_tag: &str,
    listen_port: u16,
    clash_port: Option<u16>,
    enable_tun: bool,
    bypass_iran: bool,
    block_ads: bool,
) -> Value {
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": listen_port
    })];

    if enable_tun {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "Sandbad-TUN",
            "address": ["172.19.0.1/30"],
            "mtu": 1400,
            "auto_route": true,
            "strict_route": false,
            "stack": "gvisor"
        }));
    }

    let mut dns_rules = Vec::new();
    if bypass_iran {
        dns_rules.push(json!({
            "domain_suffix": [".ir"],
            "server": "dns-local"
        }));
    }

    let mut route_rules = vec![json!({ "action": "sniff" })];
    if enable_tun {
        route_rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
        route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    }
    if block_ads {
        route_rules.push(json!({
            "domain_suffix": [
                "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com",
                "pagead2.googlesyndication.com", "google-analytics.com", "adnxs.com", "adsrvr.org",
                "criteo.com", "criteo.net", "outbrain.com", "taboola.com", "mgid.com", "revcontent.com",
                "pubmatic.com", "rubiconproject.com", "openx.net", "casalemedia.com", "amazon-adsystem.com",
                "moatads.com", "scorecardresearch.com", "quantserve.com", "unityads.unity3d.com",
                "applovin.com", "vungle.com", "ironsrc.com", "adjust.com", "appsflyer.com", "branch.io",
                "exoclick.com", "exosrv.com", "realsrv.com", "juicyads.com", "trafficjunky.net",
                "trafficjunky.com", "trafficfactory.biz", "trafficstars.com", "tsyndicate.com",
                "tsyndicate.net", "popads.net", "popcash.net", "propellerads.com", "propellerclick.com",
                "adsterra.com", "highperformancegate.com", "effectivegatecpm.com", "hilltopads.net",
                "hilltopads.com", "clickadu.com", "adspyglass.com", "a-ads.com", "plugrush.com",
                "ero-advertising.com", "mndsrv.com", "adtng.com", "pemsrv.com", "betteradsystem.com",
                "onclkds.com", "onclickalgo.com", "pushame.com", "monetag.com", "galaksion.com",
                "richads.com", "zeropark.com", "exdynsrv.com", "stripchat.com", "bongacams.com",
                "livejasmin.com", "chaturbate.com", "cam4.com", "janitorprecisiontrio.com", "track.linkly.is",
                "yektanet.com", "tapsell.ir", "sabavision.com", "kaprila.com", "mediaad.org",
                "dezh.ir", "adtrace.io"
            ],
            "action": "reject"
        }));
    }
    if bypass_iran {
        route_rules.push(json!({ "domain_suffix": [".ir"], "outbound": "direct" }));
    }

    let mut cfg = json!({
        "log": { "level": if clash_port.is_some() { "info" } else { "error" }, "timestamp": true },
        "dns": {
            "servers": [
                {
                    "tag": "dns-remote",
                    "type": "tcp",
                    "server": "1.1.1.1",
                    "server_port": 53,
                    "detour": final_tag
                },
                {
                    "tag": "dns-local",
                    "type": "local"
                }
            ],
            "rules": dns_rules,
            "final": "dns-remote",
            "strategy": "ipv4_only"
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": route_rules,
            "final": final_tag,
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local"
        }
    });

    if !endpoints.is_empty() {
        cfg["endpoints"] = json!(endpoints);
    }

    if let Some(cp) = clash_port {
        cfg["experimental"] = json!({
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", cp)
            }
        });
    }

    cfg
}

#[tauri::command]
fn validate_wireguard_conf(conf: String) -> WireGuardSummary {
    match parse_wireguard_conf(&conf, "wg-exit", Some("hop1")) {
        Ok((_, ep, addr)) => WireGuardSummary {
            valid: true,
            endpoint: ep,
            address: addr,
            error: String::new(),
        },
        Err(e) => WireGuardSummary {
            valid: false,
            endpoint: String::new(),
            address: String::new(),
            error: e,
        },
    }
}

#[tauri::command]
fn get_app_version(app: tauri::AppHandle) -> String {
    app.package_info().version.to_string()
}

#[tauri::command]
async fn check_for_updates(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<UpdateInfo, String> {
    let current_version = app.package_info().version.to_string();
    let proxy_port = state.proxy_port.load(Ordering::SeqCst);

    let direct_client = build_http_client(false, proxy_port, 8)?;
    let resp = match direct_client.get(GITHUB_RELEASES_API).send().await {
        Ok(r) => r,
        Err(_) => {
            let proxy_client = build_http_client(true, proxy_port, 10)?;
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

    append_log(&state.logs, format!("Downloading update: {}", filename));

    let proxy_port = state.proxy_port.load(Ordering::SeqCst);
    let direct_client = build_http_client(false, proxy_port, 120)?;
    let resp = match direct_client.get(&download_url).send().await {
        Ok(r) if r.status().is_success() => r,
        _ => {
            let proxy_client = build_http_client(true, proxy_port, 120)?;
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

    state.user_disconnected.store(true, Ordering::SeqCst);
    state.kill_switch_triggered.store(false, Ordering::SeqCst);
    state.core_alive.store(false, Ordering::SeqCst);
    set_windows_proxy(false, proxy_port);
    let old_child = state.child.lock().ok().and_then(|mut g| g.take());
    if let Some(child) = old_child {
        let _ = child.kill();
    }

    #[cfg(target_os = "windows")]
    {
        let escaped = installer_path
            .to_string_lossy()
            .replace('\'', "''");
        let ps_cmd = format!("Start-Process -FilePath '{}' -Verb RunAs", escaped);
        Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_cmd])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to start elevated installer: {}", e))?;
    }
    #[cfg(not(target_os = "windows"))]
    {
        Command::new(&installer_path)
            .spawn()
            .map_err(|e| format!("Failed to start installer: {}", e))?;
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(450)).await;
        app_handle.exit(0);
    });

    Ok("Installer launched".to_string())
}

#[tauri::command]
async fn fetch_sub(state: State<'_, AppState>) -> Result<Vec<ServerConfig>, String> {
    let proxy_port = state.proxy_port.load(Ordering::SeqCst);
    let direct_client = build_http_client(false, proxy_port, 10)?;
    let resp = match direct_client.get(SUB_URL).send().await {
        Ok(r) if r.status().is_success() => r,
        _ => {
            let proxy_client = build_http_client(true, proxy_port, 12)?;
            proxy_client
                .get(SUB_URL)
                .send()
                .await
                .map_err(|e| format!("Fetch error: {}", e))?
        }
    };

    let text = resp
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
        decode_b64_loose(&text)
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

async fn run_ephemeral_probe(
    app: &tauri::AppHandle,
    outbounds: Vec<Value>,
    endpoints: Vec<Value>,
    final_tag: &str,
    timeout_secs: u64,
) -> i64 {
    let free_port = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => match l.local_addr() {
            Ok(a) => a.port(),
            Err(_) => return -1,
        },
        Err(_) => return -1,
    };

    let cfg = build_singbox_config(
        outbounds,
        endpoints,
        final_tag,
        free_port,
        None,
        false,
        false,
        false,
    );

    let cfg_path = std::env::temp_dir().join(format!("sandbad_probe_{}.json", free_port));
    if std::fs::write(&cfg_path, serde_json::to_string(&cfg).unwrap_or_default()).is_err() {
        return -1;
    }

    let sidecar = match app.shell().sidecar("sing-box") {
        Ok(cmd) => cmd.args(["run", "-c", cfg_path.to_str().unwrap_or("")]),
        Err(_) => {
            let _ = std::fs::remove_file(&cfg_path);
            return -1;
        }
    };

    let (_rx, child) = match sidecar.spawn() {
        Ok(pair) => pair,
        Err(_) => {
            let _ = std::fs::remove_file(&cfg_path);
            return -1;
        }
    };

    let addr = format!("127.0.0.1:{}", free_port);
    let mut ready = false;
    for _ in 0..35 {
        if TcpStream::connect(&addr).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    let mut result_ms: i64 = -1;
    if ready {
        if let Ok(proxy) = reqwest::Proxy::all(format!("http://{}", addr)) {
            if let Ok(client) = reqwest::Client::builder()
                .proxy(proxy)
                .timeout(Duration::from_secs(timeout_secs))
                .build()
            {
                let start = Instant::now();
                if let Ok(resp) = client.get("https://www.gstatic.com/generate_204").send().await {
                    if resp.status().is_success() || resp.status().as_u16() == 204 {
                        result_ms = start.elapsed().as_millis().max(1) as i64;
                    }
                }
            }
        }
    }

    let _ = child.kill();
    let _ = std::fs::remove_file(&cfg_path);
    result_ms
}

#[tauri::command]
async fn test_real_delay(app: tauri::AppHandle, uri: String) -> i64 {
    let outbound = match build_outbound(&uri, "proxy", None) {
        Ok(o) => o,
        Err(_) => return -1,
    };
    run_ephemeral_probe(
        &app,
        vec![outbound, json!({ "type": "direct", "tag": "direct" })],
        Vec::new(),
        "proxy",
        7,
    )
    .await
}

#[tauri::command]
async fn test_real_delay_batch(app: tauri::AppHandle, uris: Vec<String>) -> Vec<i64> {
    let total = uris.len();
    let mut results = vec![-1_i64; total];
    if total == 0 {
        return results;
    }

    let initial_chunk: Vec<(usize, String)> = uris.into_iter().enumerate().collect();
    let mut queue: Vec<Vec<(usize, String)>> = vec![initial_chunk];

    let api_client = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
    {
        Ok(c) => c,
        Err(_) => return results,
    };

    while let Some(chunk) = queue.pop() {
        let mut valid_entries: Vec<(usize, String)> = Vec::new();
        let mut outbounds: Vec<Value> = Vec::new();

        for (orig_idx, uri) in &chunk {
            let tag = format!("p{}", orig_idx);
            if let Ok(ob) = build_outbound(uri, &tag, None) {
                valid_entries.push((*orig_idx, tag));
                outbounds.push(ob);
            }
        }

        if valid_entries.is_empty() {
            continue;
        }
        outbounds.push(json!({ "type": "direct", "tag": "direct" }));

        let clash_port = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => match l.local_addr() {
                Ok(a) => a.port(),
                Err(_) => continue,
            },
            Err(_) => continue,
        };

        let probe_cfg = json!({
            "log": { "level": "error" },
            "dns": {
                "servers": [{ "tag": "dns-local", "type": "local" }],
                "final": "dns-local",
                "strategy": "ipv4_only"
            },
            "inbounds": [],
            "outbounds": outbounds,
            "route": {
                "final": "direct",
                "auto_detect_interface": true,
                "default_domain_resolver": "dns-local"
            },
            "experimental": {
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{}", clash_port)
                }
            }
        });

        let cfg_path = std::env::temp_dir().join(format!("sandbad_batch_{}.json", clash_port));
        if std::fs::write(&cfg_path, serde_json::to_string(&probe_cfg).unwrap_or_default()).is_err() {
            continue;
        }

        let sidecar = match app.shell().sidecar("sing-box") {
            Ok(cmd) => cmd.args(["run", "-c", cfg_path.to_str().unwrap_or("")]),
            Err(_) => {
                let _ = std::fs::remove_file(&cfg_path);
                continue;
            }
        };

        let (_rx, child) = match sidecar.spawn() {
            Ok(pair) => pair,
            Err(_) => {
                let _ = std::fs::remove_file(&cfg_path);
                continue;
            }
        };

        let api_addr = format!("127.0.0.1:{}", clash_port);
        let mut ready = false;
        for _ in 0..45 {
            if TcpStream::connect(&api_addr).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        if ready {
            let mut handles = Vec::with_capacity(valid_entries.len());
            for (orig_idx, tag) in valid_entries {
                let client = api_client.clone();
                let url = format!(
                    "http://127.0.0.1:{}/proxies/{}/delay?timeout=7000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204",
                    clash_port, tag
                );
                handles.push(tokio::spawn(async move {
                    let mut delay = -1_i64;
                    if let Ok(resp) = client.get(&url).send().await {
                        if resp.status().is_success() {
                            if let Ok(v) = resp.json::<Value>().await {
                                if let Some(d) = v.get("delay").and_then(|x| x.as_i64()) {
                                    if d > 0 {
                                        delay = d;
                                    }
                                }
                            }
                        }
                    }
                    (orig_idx, delay)
                }));
            }

            for h in handles {
                if let Ok((orig_idx, delay)) = h.await {
                    results[orig_idx] = delay;
                }
            }

            let _ = child.kill();
            let _ = std::fs::remove_file(&cfg_path);
        } else {
            let _ = child.kill();
            let _ = std::fs::remove_file(&cfg_path);
            if chunk.len() > 1 {
                let mid = chunk.len() / 2;
                let (left, right) = chunk.split_at(mid);
                queue.push(right.to_vec());
                queue.push(left.to_vec());
            }
        }
    }

    results
}


fn is_cloudflare_anycast_ip(ip: &str) -> bool {
    let parts: Vec<u8> = ip.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if parts.len() != 4 {
        return false;
    }
    (parts[0] == 104 && (16..=31).contains(&parts[1]))
        || (parts[0] == 172 && (64..=71).contains(&parts[1]))
        || (parts[0] == 162 && parts[1] == 159)
        || (parts[0] == 188 && parts[1] == 114 && (96..=99).contains(&parts[2]))
}

#[tauri::command]
async fn resolve_countries_by_ip(hosts: Vec<String>) -> HashMap<String, String> {
    let mut result: HashMap<String, String> = HashMap::new();
    let mut unique_hosts: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for h in hosts {
        let clean = h.trim().to_lowercase();
        if !clean.is_empty() && seen.insert(clean.clone()) {
            unique_hosts.push(clean);
        }
    }
    if unique_hosts.is_empty() {
        return result;
    }

    // 1. Resolve domains -> IPv4 in parallel (1.5s cap per domain)
    let mut dns_handles = Vec::with_capacity(unique_hosts.len());
    for host in unique_hosts {
        dns_handles.push(tokio::spawn(async move {
            if host.parse::<std::net::IpAddr>().is_ok() {
                return (host.clone(), Some(host));
            }
            let resolved = match tokio::time::timeout(
                Duration::from_millis(1500),
                tokio::net::lookup_host((host.as_str(), 443)),
            )
            .await
            {
                Ok(Ok(mut addrs)) => addrs
                    .find(|a| a.is_ipv4())
                    .map(|a| a.ip().to_string()),
                _ => None,
            };
            (host, resolved)
        }));
    }

    let mut host_to_ip: Vec<(String, String)> = Vec::new();
    let mut unique_ips: Vec<String> = Vec::new();
    let mut ip_seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for h in dns_handles {
        if let Ok((host, Some(ip))) = h.await {
            if is_cloudflare_anycast_ip(&ip) {
                result.insert(host, "CF".to_string());
                continue;
            }
            if ip_seen.insert(ip.clone()) {
                unique_ips.push(ip.clone());
            }
            host_to_ip.push((host, ip));
        }
    }

    if unique_ips.is_empty() {
        return result;
    }

    let client = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(7))
        .build()
    {
        Ok(c) => c,
        Err(_) => return result,
    };

    let mut ip_to_cc: HashMap<String, String> = HashMap::new();

    // 2. Primary: ip-api.com batch endpoint (up to 100 IPs per POST, free, no key)
    for chunk in unique_ips.chunks(95) {
        let payload: Vec<&str> = chunk.iter().map(|s| s.as_str()).collect();
        let mut batch_ok = false;
        if let Ok(resp) = client
            .post("http://ip-api.com/batch?fields=status,query,countryCode")
            .json(&payload)
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(arr) = resp.json::<Vec<Value>>().await {
                    for item in arr {
                        let status = item.get("status").and_then(|v| v.as_str()).unwrap_or("");
                        let q = item.get("query").and_then(|v| v.as_str()).unwrap_or("");
                        let cc = item.get("countryCode").and_then(|v| v.as_str()).unwrap_or("");
                        if status == "success" && !q.is_empty() && cc.len() == 2 {
                            ip_to_cc.insert(q.to_string(), cc.to_uppercase());
                            batch_ok = true;
                        }
                    }
                }
            }
        }

        // 3. Fallback: api.country.is if ip-api.com batch failed for this chunk
        if !batch_ok {
            let mut fb_handles = Vec::new();
            for ip in chunk.iter().take(40) {
                let c = client.clone();
                let ip_s = ip.clone();
                fb_handles.push(tokio::spawn(async move {
                    let url = format!("https://api.country.is/{}", ip_s);
                    if let Ok(resp) = c.get(&url).send().await {
                        if resp.status().is_success() {
                            if let Ok(v) = resp.json::<Value>().await {
                                if let Some(cc) = v.get("country").and_then(|x| x.as_str()) {
                                    if cc.len() == 2 {
                                        return Some((ip_s, cc.to_uppercase()));
                                    }
                                }
                            }
                        }
                    }
                    None
                }));
            }
            for h in fb_handles {
                if let Ok(Some((ip_s, cc))) = h.await {
                    ip_to_cc.insert(ip_s, cc);
                }
            }
        }
    }

    for (host, ip) in host_to_ip {
        if let Some(cc) = ip_to_cc.get(&ip) {
            result.insert(host, cc.clone());
        }
    }

    result
}

#[tauri::command]
fn get_admin_status() -> bool {
    is_windows_admin()
}

#[tauri::command]
fn restart_as_admin(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<String, String> {
    let proxy_port = state.proxy_port.load(Ordering::SeqCst);
    state.user_disconnected.store(true, Ordering::SeqCst);
    state.kill_switch_triggered.store(false, Ordering::SeqCst);
    state.core_alive.store(false, Ordering::SeqCst);
    set_windows_proxy(false, proxy_port);
    let old_child = state.child.lock().ok().and_then(|mut g| g.take());
    if let Some(child) = old_child {
        let _ = child.kill();
    }

    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Cannot locate executable: {}", e))?;

    #[cfg(target_os = "windows")]
    {
        let escaped = exe_path.to_string_lossy().replace('\'', "''");
        let ps_cmd = format!("Start-Process -FilePath '{}' -Verb RunAs", escaped);
        Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_cmd])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to restart as Admin: {}", e))?;
    }
    #[cfg(not(target_os = "windows"))]
    {
        Command::new(&exe_path)
            .spawn()
            .map_err(|e| format!("Failed to restart: {}", e))?;
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(350)).await;
        app_handle.exit(0);
    });

    Ok("Restarting as Administrator...".to_string())
}

#[tauri::command]
async fn test_double_vpn_pair(app: tauri::AppHandle, uri: String, wireguard_conf: String) -> i64 {
    let hop1 = match build_outbound(&uri, "hop1", None) {
        Ok(o) => o,
        Err(_) => return -1,
    };
    let (wg_ep, _, _) = match parse_wireguard_conf(&wireguard_conf, "wg-exit", Some("hop1")) {
        Ok(res) => res,
        Err(_) => return -1,
    };
    run_ephemeral_probe(
        &app,
        vec![hop1, json!({ "type": "direct", "tag": "direct" })],
        vec![wg_ep],
        "wg-exit",
        10,
    )
    .await
}

#[tauri::command]
async fn get_traffic_stats(state: State<'_, AppState>) -> Result<TrafficStats, String> {
    let alive = state.core_alive.load(Ordering::SeqCst);
    let ks_triggered = state.kill_switch_triggered.load(Ordering::SeqCst);
    let proxy_port = state.proxy_port.load(Ordering::SeqCst);
    let clash_port = state.clash_port.load(Ordering::SeqCst);
    let eff_tun = state.effective_tun.load(Ordering::SeqCst);

    if !alive {
        return Ok(TrafficStats {
            down_bps: 0,
            up_bps: 0,
            total_down: 0,
            total_up: 0,
            connected: false,
            kill_switch_triggered: ks_triggered,
            proxy_port,
            effective_tun: eff_tun,
        });
    }

    let client = match build_http_client(false, proxy_port, 2) {
        Ok(c) => c,
        Err(_) => {
            return Ok(TrafficStats {
                down_bps: 0,
                up_bps: 0,
                total_down: 0,
                total_up: 0,
                connected: true,
                kill_switch_triggered: ks_triggered,
                proxy_port,
                effective_tun: eff_tun,
            });
        }
    };

    let url = format!("http://127.0.0.1:{}/connections", clash_port);
    if let Ok(resp) = client.get(&url).send().await {
        if let Ok(v) = resp.json::<Value>().await {
            let total_down = v["downloadTotal"].as_u64().unwrap_or(0);
            let total_up = v["uploadTotal"].as_u64().unwrap_or(0);
            let now = Instant::now();
            let (down_bps, up_bps) = if let Ok(mut prev) = state.traffic_prev.lock() {
                let dt = now.duration_since(prev.2).as_secs_f64().max(0.25);
                let dd = total_down.saturating_sub(prev.0);
                let du = total_up.saturating_sub(prev.1);
                *prev = (total_down, total_up, now);
                ((dd as f64 / dt) as u64, (du as f64 / dt) as u64)
            } else {
                (0, 0)
            };

            return Ok(TrafficStats {
                down_bps,
                up_bps,
                total_down,
                total_up,
                connected: true,
                kill_switch_triggered: ks_triggered,
                proxy_port,
                effective_tun: eff_tun,
            });
        }
    }

    Ok(TrafficStats {
        down_bps: 0,
        up_bps: 0,
        total_down: 0,
        total_up: 0,
        connected: alive,
        kill_switch_triggered: ks_triggered,
        proxy_port,
        effective_tun: eff_tun,
    })
}

#[tauri::command]
async fn run_diagnostics(state: State<'_, AppState>) -> Result<DiagnosticsResult, String> {
    let proxy_port = state.proxy_port.load(Ordering::SeqCst);

    let base_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
        .map_err(|e| format!("Client error: {}", e))?;
    let t0 = Instant::now();
    let base_ms = match base_client.get("https://www.google.com/generate_204").send().await {
        Ok(_) => t0.elapsed().as_millis() as i64,
        Err(_) => -1,
    };

    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", proxy_port))
        .map_err(|e| format!("Proxy error: {}", e))?;
    let proxy_client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| format!("Client error: {}", e))?;

    let t1 = Instant::now();
    let tunnel_ms = match proxy_client.get("https://www.gstatic.com/generate_204").send().await {
        Ok(_) => t1.elapsed().as_millis() as i64,
        Err(_) => -1,
    };

    let youtube_ok = proxy_client
        .get("https://www.youtube.com/generate_204")
        .send()
        .await
        .is_ok();
    let telegram_ok = proxy_client
        .get("https://core.telegram.org")
        .send()
        .await
        .is_ok();

    // Strict multi-source exit IP & country verification strictly through the active VPN proxy
    let mut exit_ip = String::new();
    let mut exit_country = String::new();

    if tunnel_ms > 0 {
        let mut ip_api_res: Option<(String, String)> = None;
        let mut country_is_res: Option<(String, String)> = None;
        let mut cf_trace_res: Option<(String, String)> = None;

        let c1 = proxy_client.clone();
        let c2 = proxy_client.clone();
        let c3 = proxy_client.clone();

        let (r1, r2, r3) = tokio::join!(
            async move {
                if let Ok(resp) = c1.get("http://ip-api.com/json/?fields=status,query,countryCode").send().await {
                    if resp.status().is_success() {
                        if let Ok(v) = resp.json::<Value>().await {
                            let ok = v.get("status").and_then(|x| x.as_str()) == Some("success");
                            let q = v.get("query").and_then(|x| x.as_str()).unwrap_or("").trim();
                            let cc = v.get("countryCode").and_then(|x| x.as_str()).unwrap_or("").trim();
                            if ok && !q.is_empty() && cc.len() == 2 {
                                return Some((q.to_string(), cc.to_uppercase()));
                            }
                        }
                    }
                }
                None
            },
            async move {
                if let Ok(resp) = c2.get("https://api.country.is/").send().await {
                    if resp.status().is_success() {
                        if let Ok(v) = resp.json::<Value>().await {
                            let ip = v.get("ip").and_then(|x| x.as_str()).unwrap_or("").trim();
                            let cc = v.get("country").and_then(|x| x.as_str()).unwrap_or("").trim();
                            if !ip.is_empty() && cc.len() == 2 {
                                return Some((ip.to_string(), cc.to_uppercase()));
                            }
                        }
                    }
                }
                None
            },
            async move {
                if let Ok(resp) = c3.get("https://www.cloudflare.com/cdn-cgi/trace").send().await {
                    if resp.status().is_success() {
                        if let Ok(text) = resp.text().await {
                            let mut ip = String::new();
                            let mut loc = String::new();
                            for line in text.lines() {
                                if let Some(v) = line.strip_prefix("ip=") {
                                    ip = v.trim().to_string();
                                } else if let Some(v) = line.strip_prefix("loc=") {
                                    loc = v.trim().to_uppercase();
                                }
                            }
                            if !ip.is_empty() && loc.len() == 2 {
                                return Some((ip, loc));
                            }
                        }
                    }
                }
                None
            }
        );

        ip_api_res = r1;
        country_is_res = r2;
        cf_trace_res = r3;

        // Cross-verify exit IP & country across independent GeoIP sources (majority / authoritative BGP GeoIP)
        let mut sources: Vec<(String, String)> = Vec::new();
        if let Some(x) = ip_api_res.clone() { sources.push(x); }
        if let Some(x) = country_is_res.clone() { sources.push(x); }
        if let Some(x) = cf_trace_res.clone() { sources.push(x); }

        if let Some((ip, _)) = sources.first() {
            exit_ip = ip.clone();
        }
        // Majority vote on country code, preferring ip-api / country.is on tie
        let mut counts: HashMap<String, usize> = HashMap::new();
        for (_, cc) in &sources {
            *counts.entry(cc.clone()).or_insert(0) += 1;
        }
        if let Some((best_cc, _)) = counts
            .into_iter()
            .max_by(|(cc_a, cnt_a), (cc_b, cnt_b)| {
                cnt_a.cmp(cnt_b).then_with(|| {
                    let pa = if ip_api_res.as_ref().map(|x| x.1.as_str()) == Some(cc_a.as_str()) { 1 } else { 0 };
                    let pb = if ip_api_res.as_ref().map(|x| x.1.as_str()) == Some(cc_b.as_str()) { 1 } else { 0 };
                    pa.cmp(&pb)
                })
            })
        {
            exit_country = best_cc;
        }
    }

    Ok(DiagnosticsResult {
        base_ms,
        tunnel_ms,
        youtube_ok,
        telegram_ok,
        exit_ip,
        exit_country,
    })
}

async fn try_start_core(
    app: &tauri::AppHandle,
    state: &State<'_, AppState>,
    config: &Value,
    proxy_port: u16,
    kill_switch: bool,
) -> Result<(), String> {
    let cfg_path = std::env::temp_dir().join("sandbad_config.json");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(config).unwrap())
        .map_err(|e| format!("Config write error: {}", e))?;

    let sidecar = app
        .shell()
        .sidecar("sing-box")
        .map_err(|e| format!("sing-box not found: {}", e))?
        .args(["run", "-c", cfg_path.to_str().unwrap()]);

    state.user_disconnected.store(false, Ordering::SeqCst);
    state.kill_switch_enabled.store(kill_switch, Ordering::SeqCst);

    let (mut rx, child) = sidecar
        .spawn()
        .map_err(|e| format!("Core spawn error: {}", e))?;

    state.core_alive.store(true, Ordering::SeqCst);
    if let Ok(mut prev) = state.traffic_prev.lock() {
        *prev = (0, 0, Instant::now());
    }
    if let Ok(mut guard) = state.child.lock() {
        *guard = Some(child);
    }

    let logs_clone = Arc::clone(&state.logs);
    let alive_clone = Arc::clone(&state.core_alive);
    let user_disc_clone = Arc::clone(&state.user_disconnected);
    let ks_enabled_clone = Arc::clone(&state.kill_switch_enabled);
    let ks_trig_clone = Arc::clone(&state.kill_switch_triggered);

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
                    alive_clone.store(false, Ordering::SeqCst);
                    if !user_disc_clone.load(Ordering::SeqCst)
                        && ks_enabled_clone.load(Ordering::SeqCst)
                    {
                        ks_trig_clone.store(true, Ordering::SeqCst);
                        append_log(
                            &logs_clone,
                            format!(
                                "Kill Switch triggered (core exited: {:?}) — traffic blocked until reconnect or disconnect",
                                payload.code
                            ),
                        );
                    } else {
                        set_windows_proxy(false, proxy_port);
                        append_log(&logs_clone, format!("Core exited (code: {:?})", payload.code));
                    }
                    break;
                }
                _ => {}
            }
        }
    });

    // Wait up to 2.5s for our dedicated free port to open and verify core stays alive
    let listen_addr = format!("127.0.0.1:{}", proxy_port);
    let mut port_ready = false;
    for _ in 0..20 {
        if !state.core_alive.load(Ordering::SeqCst) {
            break;
        }
        if TcpStream::connect(&listen_addr).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(320)).await;
            if state.core_alive.load(Ordering::SeqCst) {
                port_ready = true;
            }
            break;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    if !port_ready || !state.core_alive.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(150)).await;
        state.user_disconnected.store(true, Ordering::SeqCst);
        state.core_alive.store(false, Ordering::SeqCst);
        state.kill_switch_triggered.store(false, Ordering::SeqCst);
        set_windows_proxy(false, proxy_port);
        let dead_child = state.child.lock().ok().and_then(|mut g| g.take());
        if let Some(c) = dead_child {
            let _ = c.kill();
        }
        let reason = last_fatal_log(&state.logs)
            .unwrap_or_else(|| "Core failed to start — check Diagnostics logcat".to_string());
        return Err(reason);
    }

    Ok(())
}

#[tauri::command]
async fn connect_vpn(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    options: ConnectOptions,
) -> Result<String, String> {
    let prev_port = state.proxy_port.load(Ordering::SeqCst);
    state.user_disconnected.store(true, Ordering::SeqCst);
    state.core_alive.store(false, Ordering::SeqCst);
    state.effective_tun.store(false, Ordering::SeqCst);
    state.kill_switch_triggered.store(false, Ordering::SeqCst);
    set_windows_proxy(false, prev_port);

    let old_child = state.child.lock().ok().and_then(|mut g| g.take());
    if let Some(child) = old_child {
        let _ = child.kill();
        tokio::time::sleep(Duration::from_millis(180)).await;
    }

    // Dynamically pick guaranteed-free ports so Sandbad never collides with v2rayN (10808) or other apps
    let proxy_port = pick_free_port(DEFAULT_PROXY_PORT);
    let clash_port = pick_free_port(DEFAULT_CLASH_PORT);
    state.proxy_port.store(proxy_port, Ordering::SeqCst);
    state.clash_port.store(clash_port, Ordering::SeqCst);

    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();

    let final_tag = if let Some(wg_conf) = options
        .wireguard_conf
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let hop1 = build_outbound(&options.uri, "hop1", None)?;
        let (wg_ep, ep_label, _) = parse_wireguard_conf(wg_conf, "wg-exit", Some("hop1"))?;
        outbounds.push(hop1);
        endpoints.push(wg_ep);
        append_log(
            &state.logs,
            format!("Double VPN chain ready: V2Ray -> WireGuard ({})", ep_label),
        );
        "wg-exit"
    } else if let Some(hop2_uri) = options
        .double_vpn_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let hop1 = build_outbound(&options.uri, "hop1", None)?;
        let hop2 = build_outbound(hop2_uri, "proxy", Some("hop1"))?;
        outbounds.push(hop2);
        outbounds.push(hop1);
        "proxy"
    } else {
        let main_out = build_outbound(&options.uri, "proxy", None)?;
        outbounds.push(main_out);
        "proxy"
    };

    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let mut effective_tun = if options.tun_mode {
        if is_windows_admin() {
            true
        } else {
            append_log(
                &state.logs,
                format!(
                    "TUN mode requires Administrator — falling back to Windows System Proxy (127.0.0.1:{})",
                    proxy_port
                ),
            );
            false
        }
    } else {
        false
    };

    let cfg = build_singbox_config(
        outbounds.clone(),
        endpoints.clone(),
        final_tag,
        proxy_port,
        Some(clash_port),
        effective_tun,
        options.bypass_iran,
        options.block_ads,
    );

    append_log(
        &state.logs,
        format!("Starting sing-box core on 127.0.0.1:{}", proxy_port),
    );

    if let Err(first_err) = try_start_core(&app, &state, &cfg, proxy_port, options.kill_switch).await {
        if effective_tun {
            append_log(
                &state.logs,
                format!(
                    "TUN startup failed ({}) — retrying automatically in System Proxy mode",
                    first_err
                ),
            );
            effective_tun = false;
            let retry_proxy = pick_free_port(DEFAULT_PROXY_PORT);
            let retry_clash = pick_free_port(DEFAULT_CLASH_PORT);
            state.proxy_port.store(retry_proxy, Ordering::SeqCst);
            state.clash_port.store(retry_clash, Ordering::SeqCst);
            let fallback_cfg = build_singbox_config(
                outbounds,
                endpoints,
                final_tag,
                retry_proxy,
                Some(retry_clash),
                false,
                options.bypass_iran,
                options.block_ads,
            );
            try_start_core(&app, &state, &fallback_cfg, retry_proxy, options.kill_switch).await?;
        } else {
            return Err(first_err);
        }
    }

    state.effective_tun.store(effective_tun, Ordering::SeqCst);
    let final_port = state.proxy_port.load(Ordering::SeqCst);
    if !effective_tun {
        set_windows_proxy(true, final_port);
        append_log(
            &state.logs,
            format!("Windows System Proxy enabled (127.0.0.1:{})", final_port),
        );
    } else {
        append_log(&state.logs, "TUN interface active (Sandbad-TUN)".to_string());
    }

    let logs_check = Arc::clone(&state.logs);
    tauri::async_runtime::spawn(async move {
        if let Ok(client) = build_http_client(true, final_port, 5) {
            let t0 = Instant::now();
            match client.get("https://www.gstatic.com/generate_204").send().await {
                Ok(r) if r.status().is_success() || r.status().as_u16() == 204 => {
                    append_log(
                        &logs_check,
                        format!("Tunnel verified OK ({} ms)", t0.elapsed().as_millis()),
                    );
                }
                Ok(r) => {
                    append_log(
                        &logs_check,
                        format!("Tunnel check returned HTTP {} — try another server", r.status()),
                    );
                }
                Err(e) => {
                    append_log(
                        &logs_check,
                        format!("Tunnel check failed ({}) — server may be blocked, try Smart Connect", e),
                    );
                }
            }
        }
    });

    Ok(if effective_tun {
        "Connected (TUN)".to_string()
    } else {
        format!("Connected (127.0.0.1:{})", final_port)
    })
}

#[tauri::command]
fn disconnect_vpn(state: State<'_, AppState>) -> Result<String, String> {
    let port = state.proxy_port.load(Ordering::SeqCst);
    state.user_disconnected.store(true, Ordering::SeqCst);
    state.core_alive.store(false, Ordering::SeqCst);
    state.effective_tun.store(false, Ordering::SeqCst);
    state.kill_switch_triggered.store(false, Ordering::SeqCst);
    set_windows_proxy(false, port);
    let old_child = state.child.lock().ok().and_then(|mut g| g.take());
    if let Some(child) = old_child {
        let _ = child.kill();
    }
    append_log(&state.logs, "Disconnected & System Proxy cleared.".to_string());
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
            core_alive: Arc::new(AtomicBool::new(false)),
            user_disconnected: Arc::new(AtomicBool::new(true)),
            kill_switch_enabled: Arc::new(AtomicBool::new(false)),
            kill_switch_triggered: Arc::new(AtomicBool::new(false)),
            effective_tun: Arc::new(AtomicBool::new(false)),
            proxy_port: AtomicU16::new(DEFAULT_PROXY_PORT),
            clash_port: AtomicU16::new(DEFAULT_CLASH_PORT),
            traffic_prev: Mutex::new((0, 0, Instant::now())),
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                let state = window.state::<AppState>();
                let port = state.proxy_port.load(Ordering::SeqCst);
                state.user_disconnected.store(true, Ordering::SeqCst);
                state.core_alive.store(false, Ordering::SeqCst);
                state.kill_switch_triggered.store(false, Ordering::SeqCst);
                set_windows_proxy(false, port);
                let child = state.child.lock().ok().and_then(|mut guard| guard.take());
                if let Some(child) = child {
                    let _ = child.kill();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_app_version,
            check_for_updates,
            download_and_install_update,
            validate_wireguard_conf,
            fetch_sub,
            parse_custom_configs,
            ping_server,
            test_real_delay,
            test_real_delay_batch,
            resolve_countries_by_ip,
            get_admin_status,
            restart_as_admin,
            test_double_vpn_pair,
            get_traffic_stats,
            run_diagnostics,
            connect_vpn,
            disconnect_vpn,
            get_logs,
            clear_logs
        ])
        .run(tauri::generate_context!())
        .expect("error while running Sandbad");
}