mod db;
mod engine;
mod ops;
mod security;
mod dbtools;
mod pro;
mod mcp;
mod traffic;

use axum::{
    extract::Request,
    http::Uri,
    middleware::Next,
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use time::{Duration, OffsetDateTime};
use db::{hash_password, verify_password, Database};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::{distributions::Alphanumeric, Rng};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path as FsPath, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::SystemTime,
};
use sysinfo::{Disks, System};
use walkdir::WalkDir;

pub(crate) struct AppState {
    pub(crate) db: Database,
    pub(crate) jwt_secret: String,
    pub(crate) jwt_version: std::sync::atomic::AtomicU64,
    pub(crate) data_dir: PathBuf,
    pub(crate) install_running: AtomicBool,
    pub(crate) traffic_rt: std::sync::Mutex<traffic::TrafficRuntime>,
}

const LOGIN_MAX_FAILS: u32 = 3;
const LOGIN_WINDOW_SECS: i64 = 1800;

fn lockout_duration_for_fails(fails: u32) -> i64 {
    if fails >= 8 {
        3600
    } else if fails >= 5 {
        900
    } else if fails >= LOGIN_MAX_FAILS {
        180
    } else {
        0
    }
}

fn login_locked_response(wait: i64) -> Response {
    let wait = wait.max(1);
    let mut resp = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "success": false,
            "code": "login_locked",
            "retry_after": wait,
            "error": format!("Too many failed attempts. Try again in {} min.", (wait + 59) / 60)
        })),
    )
        .into_response();
    if let Ok(hv) = axum::http::HeaderValue::from_str(&wait.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, hv);
    }
    resp
}

fn spawn_security_alert(db: &Database, msg: String) {
    let tg_token = db.get_setting("mcp_tg_token", "");
    let tg_chat_id = db.get_setting("mcp_tg_chat_id", "");
    let webhook_url = db.get_setting("mcp_webhook_url", "");
    if (tg_token.trim().is_empty() || tg_chat_id.trim().is_empty()) && webhook_url.trim().is_empty() {
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let _ = mcp::send_notify_channels(&tg_token, &tg_chat_id, &webhook_url, &msg).await;
        });
    }
}

pub(crate) fn client_ip(addr: &std::net::SocketAddr, headers: &HeaderMap) -> String {
    let peer = addr.ip();
    if peer.is_loopback() {
        if let Some(v) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            let f = v.trim();
            if !f.is_empty() && f.len() < 64 && f.parse::<std::net::IpAddr>().is_ok() {
                return f.to_string();
            }
        }
        if let Some(v) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(last) = v.rsplit(',').next() {
                let f = last.trim();
                if !f.is_empty() && f.len() < 64 && f.parse::<std::net::IpAddr>().is_ok() {
                    return f.to_string();
                }
            }
        }
    }
    peer.to_string()
}

pub fn local_now() -> OffsetDateTime {
    if let Ok(dt) = OffsetDateTime::now_local() {
        return dt;
    }
    static CACHED_OFFSET: std::sync::OnceLock<time::UtcOffset> = std::sync::OnceLock::new();
    let offset = *CACHED_OFFSET.get_or_init(|| {
        if cfg!(unix) {
            if let Ok(out) = Command::new("date").args(["+%:z"]).output() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if let Some((sign, rest)) = s.chars().next().map(|c| (c, &s[1..])) {
                    if let Some((hh, mm)) = rest.split_once(':') {
                        if let (Ok(h), Ok(m)) = (hh.parse::<i8>(), mm.parse::<i8>()) {
                            let mult = if sign == '-' { -1 } else { 1 };
                            if let Ok(off) = time::UtcOffset::from_hms(mult * h, mult * m, 0) {
                                return off;
                            }
                        }
                    }
                }
            }
        }
        time::UtcOffset::from_hms(9, 0, 0).unwrap_or(time::UtcOffset::UTC)
    });
    OffsetDateTime::now_utc().to_offset(offset)
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    exp: usize,
    #[serde(default)]
    ver: u64,
}

#[derive(Debug, Deserialize)]
struct LoginReq {
    password: String,
    #[serde(default)]
    otp: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ChangePasswordReq {
    current_password: String,
    new_password: String,
}

#[derive(Debug, Deserialize)]
struct InstallRuntimesReq {
    items: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct UninstallRuntimeReq {
    id: String,
    force: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct CreateSiteReq {
    domain: String,
    site_type: String,
    proxy_port: Option<i64>,
    php_version: Option<String>,
    framework: Option<String>,
    issue_ssl: Option<bool>,
    create_ssh: Option<bool>,
    create_db: Option<bool>,
    ftp_user: Option<String>,
    ftp_pass: Option<String>,
    db_name: Option<String>,
    db_user: Option<String>,
    db_pass: Option<String>,
    git_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateSubdomainReq {
    parent_domain: String,
    prefix: String,
    language: String,
    framework: String,
    proxy_port: Option<i64>,
    php_version: Option<String>,
    issue_ssl: Option<bool>,
    create_ssh: Option<bool>,
    create_db: Option<bool>,
    ftp_user: Option<String>,
    ftp_pass: Option<String>,
    db_name: Option<String>,
    db_user: Option<String>,
    db_pass: Option<String>,
    git_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SwitchPhpReq {
    php_version: String,
}

#[derive(Debug, Deserialize)]
struct CreateAppReq {
    name: String,
    language: String,
    work_dir: String,
    exec_cmd: String,
    port: Option<i64>,
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AppActionReq {
    action: String,
}

#[derive(Debug, Deserialize)]
struct SqliteQueryReq {
    db_path: String,
    sql: String,
}

#[derive(Debug, Deserialize)]
struct StorageCleanReq {
    days: u64,
    preview: bool,
    compress: bool,
}

#[derive(Debug, Deserialize)]
struct FileSaveReq {
    path: String,
    content: String,
}

#[derive(Debug, Deserialize)]
struct TerminalReq {
    cmd: String,
}

#[derive(Debug, Deserialize)]
struct CronSaveReq {
    id: Option<String>,
    title: Option<String>,
    file_path: Option<String>,
    schedule: String,
    command: String,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct CronToggleReq {
    id: String,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct CronRunReq {
    id: String,
}

#[derive(Debug, Clone, Serialize)]
struct CronEntry {
    id: String,
    title: String,
    file_path: String,
    schedule: String,
    command: String,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct QueryPath {
    path: Option<String>,
    days: Option<u64>,
}

pub(crate) fn is_authed(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let mut token_opt = None;
    for part in cookie_hdr.split(';') {
        let p = part.trim();
        if let Some(val) = p
            .strip_prefix("__Host-chost_token=")
            .or_else(|| p.strip_prefix("chost_token="))
        {
            token_opt = Some(val.to_string());
            break;
        }
    }
    let Some(token) = token_opt else {
        return false;
    };
    let Ok(data) = decode::<Claims>(
        &token,
        &DecodingKey::from_secret(state.jwt_secret.as_bytes()),
        &Validation::default(),
    ) else {
        return false;
    };
    let cur_ver = state.jwt_version.load(Ordering::SeqCst);
    data.claims.ver == cur_ver
}

fn bump_jwt_version(state: &AppState) {
    let next = state.jwt_version.fetch_add(1, Ordering::SeqCst) + 1;
    if let Err(e) = state.db.set_setting("jwt_token_version", &next.to_string()) {
        eprintln!("Warning: failed to persist jwt_token_version: {}", e);
    }
}

pub(crate) fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "success": false, "error": "Authentication required." })),
    )
        .into_response()
}

async fn serve_panel() -> Response {
    match fs::read_to_string("panel/index.html") {
        Ok(html) => Html(html).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "panel/index.html not found").into_response(),
    }
}

async fn handle_auth_me(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let default_lang = state.db.get_setting("default_lang", "en");
    Json(json!({
        "success": true,
        "authenticated": is_authed(&state, &headers),
        "default_lang": default_lang
    }))
    .into_response()
}

async fn handle_login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    let ip = client_ip(&addr, &headers);
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let entry = state.db.get_setting("secure_path", "");
    if !entry.is_empty() && cookie_val(&headers, "chost_entry").as_deref() != Some(security::entry_token(&state.jwt_secret, &entry).as_str()) {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false, "error": "Not found" }))).into_response();
    }
    if let Some(rem) = state.db.is_ip_temp_banned(&ip, now) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "success": false,
                "code": "ip_temp_banned",
                "retry_after": rem,
                "error": format!("IP temporarily blocked ({} min remaining).", (rem + 59) / 60)
            })),
        )
            .into_response();
    }
    let (_, _, locked_until) = state.db.get_login_guard(&ip);
    if locked_until > now {
        return login_locked_response(locked_until - now);
    }
    let stored = state.db.get_setting("admin_pw_hash", "");
    if !verify_password(&stored, &req.password) {
        return login_fail_response(&state, &ip, now, "Invalid password.");
    }
    if state.db.get_setting("totp_enabled", "0") == "1" {
        let otp = req.otp.clone().unwrap_or_default();
        if otp.trim().is_empty() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "success": false, "code": "otp_required", "error": "OTP code required." })),
            )
                .into_response();
        }
        if !security::totp_check(&state.db.get_setting("totp_secret", ""), &otp) {
            return login_fail_response(&state, &ip, now, "Invalid OTP code.");
        }
    }
    let _ = state.db.clear_login_guard(&ip);
    if !stored.starts_with("$argon2") {
        // 구버전 SHA-256 해시 → Argon2id 로 자동 업그레이드
        let _ = state.db.set_setting("admin_pw_hash", &hash_password(&req.password));
    }
    let exp = (OffsetDateTime::now_utc() + Duration::hours(24)).unix_timestamp() as usize;
    let token = encode(
        &Header::default(),
        &Claims {
            sub: "admin".to_string(),
            exp,
            ver: state.jwt_version.load(Ordering::SeqCst),
        },
        &EncodingKey::from_secret(state.jwt_secret.as_bytes()),
    )
    .unwrap_or_default();

    let pw_file = state.data_dir.join("init_password.txt");
    if pw_file.exists() {
        let _ = fs::remove_file(&pw_file);
    }
    state.db.log_audit("admin", "LOGIN_SUCCESS", "panel", "Signed in to CHost");
    let cookie = build_auth_cookie(&headers, &token, 86400);
    ([(header::SET_COOKIE, cookie)], Json(json!({ "success": true }))).into_response()
}

fn build_auth_cookie(headers: &HeaderMap, token: &str, max_age: u64) -> String {
    let is_https = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
        || headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.starts_with("https://"))
            .unwrap_or(false);
    if is_https {
        format!(
            "__Host-chost_token={}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
            token, max_age
        )
    } else {
        format!(
            "chost_token={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
            token, max_age
        )
    }
}

async fn handle_change_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let stored = state.db.get_setting("admin_pw_hash", "");
    if !verify_password(&stored, &req.current_password) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "Current password is incorrect." })),
        )
            .into_response();
    }
    let new_pw = req.new_password.as_str();
    if new_pw.len() < 12 || new_pw.len() > 128 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "New password must be 12–128 characters." })),
        )
            .into_response();
    }
    if new_pw.chars().collect::<std::collections::HashSet<_>>().len() < 4 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "Password is too simple (use at least 4 distinct characters)." })),
        )
            .into_response();
    }
    if let Err(e) = state.db.set_setting("admin_pw_hash", &hash_password(new_pw)) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": e.to_string() })),
        )
            .into_response();
    }
    bump_jwt_version(&state);
    state.db.log_audit("admin", "PASSWORD_CHANGED", "panel", "Admin password updated (all sessions revoked)");
    Json(json!({ "success": true })).into_response()
}

async fn handle_logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if is_authed(&state, &headers) {
        bump_jwt_version(&state);
    }
    let cookie = build_auth_cookie(&headers, "", 0);
    ([(header::SET_COOKIE, cookie)], Json(json!({ "success": true }))).into_response()
}

async fn handle_locale(Path(lang): Path<String>) -> Response {
    let safe = match lang.as_str() {
        "ko" | "en" | "ja" | "zh-CN" | "es" => lang,
        _ => "ko".to_string(),
    };
    let path = format!("locales/{}.json", safe);
    match fs::read_to_string(&path) {
        Ok(raw) => match serde_json::from_str::<Value>(&raw) {
            Ok(v) => Json(json!({ "success": true, "lang": safe, "dict": v })).into_response(),
            Err(_) => Json(json!({ "success": false })).into_response(),
        },
        Err(_) => Json(json!({ "success": false })).into_response(),
    }
}

async fn handle_system_stats(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let mut sys = System::new_all();
    sys.refresh_all();
    std::thread::sleep(std::time::Duration::from_millis(120));
    sys.refresh_cpu_all();

    let cpu_usage = sys.global_cpu_usage();
    let total_mem = sys.total_memory();
    let used_mem = sys.used_memory();

    let disks = Disks::new_with_refreshed_list();
    let mut disk_total: u64 = 0;
    let mut disk_avail: u64 = 0;
    for d in disks.list() {
        disk_total += d.total_space();
        disk_avail += d.available_space();
    }
    let disk_used = disk_total.saturating_sub(disk_avail);
    let disk_pct = if disk_total > 0 {
        (disk_used as f64 / disk_total as f64) * 100.0
    } else {
        0.0
    };

    Json(json!({
        "success": true,
        "hostname": System::host_name().unwrap_or_else(|| "localhost".into()),
        "os": System::long_os_version().unwrap_or_else(|| std::env::consts::OS.into()),
        "uptime_secs": System::uptime(),
        "cpu_percent": ((cpu_usage as f64) * 10.0).round() / 10.0,
        "mem_total_mb": total_mem / (1024 * 1024),
        "mem_used_mb": used_mem / (1024 * 1024),
        "disk_total_gb": (disk_total as f64 / 1073741824.0 * 10.0).round() / 10.0,
        "disk_used_gb": (disk_used as f64 / 1073741824.0 * 10.0).round() / 10.0,
        "disk_percent": (disk_pct * 10.0).round() / 10.0,
        "disk_warning": disk_pct >= 80.0
    }))
    .into_response()
}

async fn handle_list_sites(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let sites = state.db.list_sites().unwrap_or_default();
    Json(json!({ "success": true, "sites": sites })).into_response()
}

fn service_is_active(svc: &str) -> bool {
    if !cfg!(unix) {
        return false;
    }
    Command::new("systemctl")
        .args(["is-active", "--quiet", svc])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Detect active webserver ("apache2" if apache2 is running and nginx is not, else "nginx").
pub(crate) fn issue_internal_token(state: &AppState) -> String {
    let exp = (OffsetDateTime::now_utc() + Duration::minutes(5)).unix_timestamp() as usize;
    encode(
        &Header::default(),
        &Claims {
            sub: "admin".to_string(),
            exp,
            ver: state.jwt_version.load(Ordering::SeqCst),
        },
        &EncodingKey::from_secret(state.jwt_secret.as_bytes()),
    )
    .unwrap_or_default()
}

pub(crate) fn detect_active_webserver() -> &'static str {
    if service_is_active("apache2") && !service_is_active("nginx") {
        "apache2"
    } else {
        "nginx"
    }
}

fn write_nginx_site_conf(
    domain: &str,
    site_type: &str,
    root_path: &str,
    proxy_port: i64,
    php_version: &str,
) -> String {
    let body = match site_type {
        "proxy" => format!(
            "    error_page 502 503 504 /__chost_starting.html;\n    location = /__chost_starting.html {{\n        internal;\n        alias /opt/chost/shared/starting.html;\n    }}\n    location / {{\n        proxy_pass http://127.0.0.1:{};\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }}\n",
            proxy_port
        ),
        "php" => {
            let ver = if php_version.is_empty() { "8.3" } else { php_version };
            format!(
                "    index index.php index.html;\n    location / {{\n        try_files $uri $uri/ /index.php?$query_string;\n    }}\n    location ~ \\.php$ {{\n        include snippets/fastcgi-php.conf;\n        fastcgi_pass unix:/run/php/php{}-fpm.sock;\n    }}\n",
                ver
            )
        }
        _ => "    index index.html index.htm;\n    location / {\n        try_files $uri $uri/ =404;\n    }\n"
            .to_string(),
    };
    format!(
        "server {{\n    listen 80;\n    server_name {};\n    root {};\n    access_log /www/wwwlogs/{}.access.log;\n    error_log /www/wwwlogs/{}.error.log;\n{}\n}}\n",
        domain, root_path, domain, domain, body
    )
}

fn write_apache_site_conf(
    domain: &str,
    site_type: &str,
    root_path: &str,
    proxy_port: i64,
    php_version: &str,
) -> String {
    let extra = match site_type {
        "proxy" => format!(
            "    Alias /__chost_starting.html /opt/chost/shared/starting.html\n    <Directory \"/opt/chost/shared\">\n        Require all granted\n    </Directory>\n    ErrorDocument 502 /__chost_starting.html\n    ErrorDocument 503 /__chost_starting.html\n    ProxyPass /__chost_starting.html !\n    ProxyPreserveHost On\n    ProxyPass / http://127.0.0.1:{}/\n    ProxyPassReverse / http://127.0.0.1:{}/\n",
            proxy_port, proxy_port
        ),
        "php" => {
            let ver = if php_version.is_empty() { "8.3" } else { php_version };
            format!(
                "    <FilesMatch \\.php$>\n        SetHandler \"proxy:unix:/run/php/php{}-fpm.sock|fcgi://localhost\"\n    </FilesMatch>\n",
                ver
            )
        }
        _ => String::new(),
    };
    format!(
        "<VirtualHost *:80>\n    ServerName {}\n    DocumentRoot \"{}\"\n    <Directory \"{}\">\n        Options FollowSymLinks\n        AllowOverride All\n        Require all granted\n    </Directory>\n    ErrorLog \"/www/wwwlogs/{}.error.log\"\n    CustomLog \"/www/wwwlogs/{}.access.log\" combined\n{}\n</VirtualHost>\n",
        domain, root_path, root_path, domain, domain, extra
    )
}

pub(crate) fn reload_active_webserver(ws: &str) -> Result<(), String> {
    if !cfg!(unix) {
        return Ok(());
    }
    if ws == "apache2" {
        let _ = Command::new("sh")
            .args(["-c", "systemctl disable --now nginx 2>/dev/null || true"])
            .output();
        let test = Command::new("apache2ctl").arg("configtest").output();
        match test {
            Ok(o) if o.status.success() => {}
            Ok(o) => return Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
            Err(e) => return Err(format!("apache2ctl failed: {}", e)),
        }
        let act = if service_is_active("apache2") {
            Command::new("systemctl").args(["reload", "apache2"]).output()
        } else {
            Command::new("systemctl").args(["enable", "--now", "apache2"]).output()
        };
        return match act {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
            Err(e) => Err(format!("systemctl apache2 failed: {}", e)),
        };
    }

    let _ = Command::new("sh")
        .args(["-c", "systemctl disable --now apache2 2>/dev/null || true"])
        .output();
    match Command::new("nginx").arg("-t").output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => return Err(String::from_utf8_lossy(&out.stderr).trim().to_string()),
        Err(e) => return Err(format!("nginx -t failed: {}", e)),
    }
    let act_out = if service_is_active("nginx") {
        Command::new("systemctl").args(["reload", "nginx"]).output()
    } else {
        Command::new("systemctl").args(["enable", "--now", "nginx"]).output()
    };
    match act_out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => Err(format!("systemctl nginx failed: {}", e)),
    }
}

/// 다른 웹서버 설정 파일에서 추가 도메인(alias) 목록을 읽어온다. (Apache ServerAlias / Nginx server_name)
fn read_aliases_from_other_ws(domain: &str, active_ws: &str) -> Vec<String> {
    let path = if active_ws == "nginx" {
        format!("/etc/apache2/sites-available/{}.conf", domain)
    } else {
        format!("/etc/nginx/sites-available/{}.conf", domain)
    };
    let txt = fs::read_to_string(&path).unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    for line in txt.lines() {
        let t = line.trim().trim_end_matches(';');
        let list: Vec<&str> = if let Some(r) = t.strip_prefix("ServerAlias ") {
            r.split_whitespace().collect()
        } else if let Some(r) = t.strip_prefix("server_name ") {
            r.split_whitespace().collect()
        } else {
            continue;
        };
        for a in list {
            let a = a.trim().to_lowercase();
            if !a.is_empty() && a != domain && !out.contains(&a) && a.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '*') {
                out.push(a);
            }
        }
    }
    out
}

/// Apache <-> Nginx 전환 후, DB 에 등록된 모든 사이트의 설정을 현재 활성 웹서버 형식으로 다시 만들고 SSL 을 재연결한다.
fn migrate_sites_to_active_webserver(db: &Database) -> Value {
    if !cfg!(unix) {
        return json!({ "webserver": "n/a", "sites": [] });
    }
    let ws = detect_active_webserver();
    let _ = fs::create_dir_all("/www/wwwlogs");
    engine::ensure_starting_page();
    let sites = db.list_sites().unwrap_or_default();
    let mut report: Vec<Value> = Vec::new();
    for s in &sites {
        let aliases = read_aliases_from_other_ws(&s.domain, ws);
        let web_root = if FsPath::new(&s.root_path).join("public").join("index.php").exists() {
            format!("{}/public", s.root_path)
        } else {
            s.root_path.clone()
        };
        let mut conf = if ws == "apache2" {
            write_apache_site_conf(&s.domain, &s.site_type, &web_root, s.proxy_port, &s.php_version)
        } else {
            write_nginx_site_conf(&s.domain, &s.site_type, &web_root, s.proxy_port, &s.php_version)
        };
        if !aliases.is_empty() {
            if ws == "nginx" {
                conf = conf.replace(
                    &format!("server_name {};", s.domain),
                    &format!("server_name {} {};", s.domain, aliases.join(" ")),
                );
            } else {
                conf = conf.replace(
                    &format!("ServerName {}\n", s.domain),
                    &format!("ServerName {}\n    ServerAlias {}\n", s.domain, aliases.join(" ")),
                );
            }
        }
        if ws == "apache2" {
            let _ = fs::write(format!("/etc/apache2/sites-available/{}.conf", s.domain), &conf);
            let _ = Command::new("a2ensite").arg(format!("{}.conf", s.domain)).output();
        } else {
            let avail = format!("/etc/nginx/sites-available/{}.conf", s.domain);
            let _ = fs::write(&avail, &conf);
            let _ = Command::new("ln")
                .args(["-sf", &avail, &format!("/etc/nginx/sites-enabled/{}.conf", s.domain)])
                .output();
        }
        report.push(json!({ "domain": s.domain, "type": s.site_type, "aliases": aliases, "ssl": s.ssl_enabled }));
    }
    let reload = reload_active_webserver(ws);
    let mut ssl_results: Vec<Value> = Vec::new();
    if reload.is_ok() {
        for s in sites.iter().filter(|s| s.ssl_enabled) {
            let r = run_certbot_auto(&s.domain);
            ssl_results.push(json!({ "domain": s.domain, "ok": r.is_ok(), "error": r.err() }));
        }
    }
    json!({
        "webserver": ws,
        "reload": reload.map(|_| "ok".to_string()).unwrap_or_else(|e| e),
        "sites": report,
        "ssl": ssl_results
    })
}

async fn handle_webserver_migrate(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let st = state.clone();
    match tokio::task::spawn_blocking(move || migrate_sites_to_active_webserver(&st.db)).await {
        Ok(rep) => {
            state.db.log_audit("admin", "WEBSERVER_MIGRATE", "sites", &rep["webserver"].to_string());
            Json(json!({ "success": true, "report": rep })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

fn provision_webserver_site(
    domain: &str,
    site_type: &str,
    web_root: &str,
    proxy_port: i64,
    php_ver: &str,
) {
    if !cfg!(unix) {
        return;
    }
    let _ = fs::create_dir_all("/www/wwwlogs");
    engine::ensure_starting_page();
    let ws = detect_active_webserver();
    if ws == "apache2" {
        let conf = write_apache_site_conf(domain, site_type, web_root, proxy_port, php_ver);
        let avail = format!("/etc/apache2/sites-available/{}.conf", domain);
        let _ = fs::write(&avail, &conf);
        let _ = Command::new("a2enmod")
            .args(["rewrite", "proxy", "proxy_http", "proxy_fcgi", "setenvif", "ssl"])
            .output();
        let _ = Command::new("a2ensite").arg(format!("{}.conf", domain)).output();
        let _ = reload_active_webserver("apache2");
    } else {
        let conf = write_nginx_site_conf(domain, site_type, web_root, proxy_port, php_ver);
        let avail = format!("/etc/nginx/sites-available/{}.conf", domain);
        let enabled = format!("/etc/nginx/sites-enabled/{}.conf", domain);
        let _ = fs::write(&avail, &conf);
        let _ = Command::new("ln").args(["-sf", &avail, &enabled]).output();
        let _ = reload_active_webserver("nginx");
    }
}

/// Parse alias domains configured in nginx `server_name` or apache2 `ServerAlias`.
fn parse_site_aliases(ws: &str, content: &str, primary: &str) -> Vec<String> {
    let mut aliases: Vec<String> = Vec::new();
    for line in content.lines() {
        let t = line.trim();
        if ws == "nginx" && t.starts_with("server_name ") {
            for tok in t.trim_start_matches("server_name ").trim_end_matches(';').split_whitespace() {
                if tok != primary && !aliases.contains(&tok.to_string()) {
                    aliases.push(tok.to_string());
                }
            }
        } else if ws == "apache2" && t.starts_with("ServerAlias ") {
            for tok in t.trim_start_matches("ServerAlias ").split_whitespace() {
                if tok != primary && !aliases.contains(&tok.to_string()) {
                    aliases.push(tok.to_string());
                }
            }
        }
    }
    aliases
}

/// Collect the primary domain and any non-wildcard alias domains for HTTP-01 certbot issuance.
fn collect_site_ssl_domains(domain: &str) -> Vec<String> {
    let mut domains = vec![domain.to_string()];
    let (ws, conf_path) = active_site_conf_path(domain);
    if let Ok(content) = fs::read_to_string(&conf_path) {
        for alias in parse_site_aliases(ws, &content, domain) {
            if !alias.contains('*') && !domains.contains(&alias) {
                domains.push(alias);
            }
        }
    }
    domains
}

/// Issue a Let's Encrypt certificate via certbot for the active webserver (nginx or apache2).
pub(crate) fn run_certbot_auto(domain: &str) -> Result<(), String> {
    if !cfg!(unix) {
        return Ok(());
    }
    let ws = detect_active_webserver();
    reload_active_webserver(ws)?;
    let plugin = if ws == "apache2" { "--apache" } else { "--nginx" };
    let domains = collect_site_ssl_domains(domain);
    let mut args: Vec<String> = vec![plugin.to_string()];
    for d in &domains {
        args.push("-d".to_string());
        args.push(d.clone());
    }
    if domains.len() > 1 {
        args.push("--expand".to_string());
    }
    args.extend([
        "--non-interactive".to_string(),
        "--agree-tos".to_string(),
        "--register-unsafely-without-email".to_string(),
    ]);
    let out = Command::new("certbot")
        .args(&args)
        .output()
        .map_err(|e| format!("certbot execution failed: {}", e))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if err.is_empty() {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        } else {
            err
        };
        Err(if msg.is_empty() {
            format!("certbot exited with {:?}", out.status.code())
        } else {
            msg
        })
    }
}

fn render_default_welcome_html(domain: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Welcome to {domain} — CHost</title>
  <style>
    body {{ margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:#0b1220; color:#e2e8f0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; padding:24px; }}
    .card {{ max-width:540px; width:100%; background:#111b2e; border:1px solid #24324a; border-radius:16px; padding:34px 30px; box-shadow:0 20px 50px rgba(0,0,0,.35); }}
    .badge {{ display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:700; background:rgba(56,189,248,.15); color:#7dd3fc; border:1px solid rgba(56,189,248,.35); margin-bottom:14px; }}
    h1 {{ margin:0 0 10px; font-size:26px; color:#fff; word-break:break-all; }}
    p {{ margin:0 0 12px; color:#94a3b8; line-height:1.65; font-size:15px; }}
    code {{ background:#0b1220; border:1px solid #24324a; padding:2px 6px; border-radius:6px; color:#7dd3fc; font-size:13px; }}
    .foot {{ margin-top:20px; padding-top:14px; border-top:1px solid #1e293b; font-size:12px; color:#64748b; }}
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">CHost Ready</span>
    <h1>Welcome to {domain}</h1>
    <p>Your website has been successfully provisioned and is now live.</p>
    <p>Upload your site files or replace <code>index.html</code> in your web root directory to get started.</p>
    <div class="foot">Powered by CHost Web Server Panel</div>
  </div>
</body>
</html>
"#,
        domain = domain
    )
}

fn gen_random_secret(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

fn sanitize_ident(raw: Option<&str>, max_len: usize) -> String {
    raw.unwrap_or("")
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(max_len)
        .collect()
}

fn domain_prefix_slug(domain: &str, max_len: usize) -> String {
    let first_label = domain.trim().split('.').next().unwrap_or("");
    let slug: String = first_label
        .chars()
        .map(|c| if c == '-' { '_' } else { c.to_ascii_lowercase() })
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(max_len)
        .collect();
    if slug.is_empty() { "site".to_string() } else { slug }
}

fn provision_sftp_user(domain: &str, root_path: &str, custom_user: Option<&str>, custom_pass: Option<&str>) -> serde_json::Value {
    let cu = sanitize_ident(custom_user, 24);
    let user = if !cu.is_empty() {
        cu
    } else {
        format!("{}_ftp", domain_prefix_slug(domain, 20))
    };
    let cp_raw = custom_pass.unwrap_or("").trim();
    let pass = if !cp_raw.is_empty() { cp_raw.to_string() } else { gen_random_secret(14) };
    if !cfg!(unix) {
        return json!({ "created": false, "note": "Unix only" });
    }
    let _ = Command::new("useradd")
        .args(["-d", root_path, "-s", "/bin/bash", &user])
        .output();
    let chpasswd_cmd = format!("echo '{}:{}' | chpasswd", user, pass.replace('\'', ""));
    let cp = Command::new("sh").args(["-c", &chpasswd_cmd]).output();
    let _ = Command::new("chown")
        .args(["-R", &format!("{}:www-data", user), root_path])
        .output();
    let _ = Command::new("chmod")
        .args(["-R", "g+rwX", root_path])
        .output();
    let ok = cp.map(|o| o.status.success()).unwrap_or(false);
    json!({
        "created": ok,
        "protocol": "SFTP (SSH Port 22)",
        "user": user,
        "password": pass,
        "root_path": root_path
    })
}

fn provision_database(domain: &str, custom_db: Option<&str>, custom_user: Option<&str>, custom_pass: Option<&str>) -> serde_json::Value {
    let prefix = domain_prefix_slug(domain, 20);
    let cdb = sanitize_ident(custom_db, 32);
    let cu = sanitize_ident(custom_user, 24);
    let db_name = if !cdb.is_empty() { cdb } else { format!("{}_db", prefix) };
    let db_user = if !cu.is_empty() { cu } else { format!("{}_db", prefix) };
    let cp_raw = custom_pass.unwrap_or("").trim();
    let db_pass = if !cp_raw.is_empty() { cp_raw.to_string() } else { gen_random_secret(14) };
    let db_pass_sql = db_pass.replace('\'', "");
    if !cfg!(unix) {
        return json!({ "created": false, "note": "Unix only" });
    }
    let sql = format!(
        "CREATE DATABASE IF NOT EXISTS `{}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; CREATE USER IF NOT EXISTS '{}'@'localhost' IDENTIFIED BY '{}'; GRANT ALL PRIVILEGES ON `{}`.* TO '{}'@'localhost'; FLUSH PRIVILEGES;",
        db_name, db_user, db_pass_sql, db_name, db_user
    );
    match Command::new("mysql").args(["-e", &sql]).output() {
        Ok(o) if o.status.success() => json!({
            "created": true,
            "engine": "MariaDB / MySQL",
            "host": "localhost",
            "db_name": db_name,
            "db_user": db_user,
            "db_pass": db_pass
        }),
        _ => json!({
            "created": false,
            "note": "MariaDB/MySQL is not installed or root socket access is required."
        }),
    }
}

pub(crate) fn app_service_name(domain: &str) -> String {
    let slug = sanitize_ident(Some(domain), 40);
    let s = if slug.is_empty() { "site".to_string() } else { slug };
    format!("chost-app-{}.service", s)
}

fn allocate_proxy_port(db: &Database, requested: Option<i64>) -> i64 {
    let used: std::collections::HashSet<i64> = db
        .list_sites()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.site_type == "proxy" && s.proxy_port > 0)
        .map(|s| s.proxy_port)
        .collect();

    let is_port_free = |p: i64| -> bool {
        if p <= 0 || p > 65535 || p == 8800 || used.contains(&p) {
            return false;
        }
        std::net::TcpListener::bind(("127.0.0.1", p as u16)).is_ok()
    };

    if let Some(p) = requested {
        if is_port_free(p) {
            return p;
        }
    }
    for p in 8080..=8999 {
        if is_port_free(p) {
            return p;
        }
    }
    8080
}

fn ensure_php_fpm_installed(php_ver: &str) {
    if !cfg!(unix) || !ops::valid_php_version(php_ver) {
        return;
    }
    let bin = format!("/usr/sbin/php-fpm{}", php_ver);
    let sock = format!("/run/php/php{}-fpm.sock", php_ver);
    if FsPath::new(&bin).exists() || FsPath::new(&sock).exists() {
        let _ = Command::new("systemctl").args(["start", &format!("php{}-fpm", php_ver)]).output();
        return;
    }
    let cmd = format!(
        "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq php{v}-fpm php{v}-mysql php{v}-mbstring php{v}-xml php{v}-curl php{v}-gd php{v}-zip && systemctl enable --now php{v}-fpm",
        v = php_ver
    );
    let _ = Command::new("sh").args(["-c", &cmd]).output();
}

fn provision_proxy_app(domain: &str, root_path: &str, language: &str, framework: &str, proxy_port: i64) -> (Option<String>, bool) {
    if !cfg!(unix) || proxy_port <= 0 {
        return (None, false);
    }
    let svc = app_service_name(domain);
    let unit_path = format!("/etc/systemd/system/{}", svc);

    match (language, framework) {
        ("rust", "crust") => {
            let cfg_path = FsPath::new(root_path).join("config.toml");
            if !cfg_path.exists() {
                let ex_path = FsPath::new(root_path).join("config.example.toml");
                let cfg_body = if let Ok(raw) = fs::read_to_string(&ex_path) {
                    raw.replace("port = 3000", &format!("port = {}", proxy_port))
                } else {
                    format!(
                        "[server]\nhost = \"127.0.0.1\"\nport = {}\ndev_mode = false\n\n[database]\nurl = \"sqlite://rust_board.db?mode=rwc\"\nmax_connections = 10\n",
                        proxy_port
                    )
                };
                let _ = fs::write(&cfg_path, cfg_body);
            }
            let unit = format!(
                "[Unit]\nDescription=CHost Rust App ({domain})\nAfter=network.target\n\n[Service]\nType=simple\nWorkingDirectory={root}\nExecStart={root}/target/release/rust_board\nRestart=always\nRestartSec=3\nEnvironment=RUST_LOG=info\n\n[Install]\nWantedBy=multi-user.target\n",
                domain = domain,
                root = root_path
            );
            let _ = fs::write(&unit_path, unit);
            let bin_exists = FsPath::new(root_path).join("target/release/rust_board").exists();
            if bin_exists {
                let _ = Command::new("sh").args(["-c", &format!("systemctl daemon-reload && systemctl enable --now {}", svc)]).output();
                return (Some(svc), false);
            }
            let root_owned = root_path.to_string();
            let svc_owned = svc.clone();
            tokio::task::spawn_blocking(move || {
                let path_env = format!("/root/.cargo/bin:{}", std::env::var("PATH").unwrap_or_default());
                let ok = Command::new("cargo")
                    .args(["build", "--release"])
                    .current_dir(&root_owned)
                    .env("PATH", path_env)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    let _ = Command::new("systemctl").arg("daemon-reload").output();
                    let _ = Command::new("systemctl").args(["enable", &svc_owned]).output();
                    let _ = Command::new("systemctl").args(["restart", &svc_owned]).output();
                }
            });
            return (Some(svc), true);
        }
        ("rust", "rust_app") => {
            let bin_name = engine::cargo_bin_name(root_path).unwrap_or_else(|| "app".to_string());
            let unit = format!(
                "[Unit]\nDescription=CHost Rust App ({domain})\nAfter=network.target\n\n[Service]\nType=simple\nWorkingDirectory={root}\nExecStart={root}/target/release/{bin}\nEnvironment=PORT={port}\nEnvironment=HOST=127.0.0.1\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
                domain = domain, root = root_path, bin = bin_name, port = proxy_port
            );
            let _ = fs::write(&unit_path, unit);
            let root_owned = root_path.to_string();
            let svc_owned = svc.clone();
            tokio::task::spawn_blocking(move || {
                let path_env = format!("/root/.cargo/bin:{}", std::env::var("PATH").unwrap_or_default());
                let ok = Command::new("cargo")
                    .args(["build", "--release"])
                    .current_dir(&root_owned)
                    .env("PATH", path_env)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    let _ = Command::new("systemctl").arg("daemon-reload").output();
                    let _ = Command::new("systemctl").args(["enable", &svc_owned]).output();
                    let _ = Command::new("systemctl").args(["restart", &svc_owned]).output();
                }
            });
            return (Some(svc), true);
        }
        ("python", "django") => {
            let wsgi = engine::django_wsgi_module(root_path).unwrap_or_else(|| "mysite.wsgi:application".to_string());
            let unit = format!(
                "[Unit]\nDescription=CHost Django App ({domain})\nAfter=network.target\n\n[Service]\nType=simple\nWorkingDirectory={root}\nExecStart={root}/venv/bin/python -m gunicorn --bind 127.0.0.1:{port} --workers 2 {wsgi}\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
                domain = domain, root = root_path, port = proxy_port, wsgi = wsgi
            );
            let _ = fs::write(&unit_path, unit);
            let root_owned = root_path.to_string();
            let svc_owned = svc.clone();
            tokio::task::spawn_blocking(move || {
                let setup_cmd = format!(
                    "{base} && cd '{r}' && ([ -f '{r}/manage.py' ] || ('{r}/venv/bin/python' -m django startproject mysite . && sed -i \"s/ALLOWED_HOSTS = \\\\[\\\\]/ALLOWED_HOSTS = ['*']/\" '{r}/mysite/settings.py')); systemctl daemon-reload && systemctl enable '{s}' && systemctl restart '{s}'",
                    base = engine::python_setup_cmd(&root_owned), r = root_owned, s = svc_owned
                );
                let _ = Command::new("sh").args(["-c", &setup_cmd]).output();
            });
            return (Some(svc), true);
        }
        ("python", "python_app") => {
            let args = engine::python_exec_args(root_path, proxy_port);
            let unit = format!(
                "[Unit]\nDescription=CHost Python App ({domain})\nAfter=network.target\n\n[Service]\nType=simple\nWorkingDirectory={root}\nExecStart={root}/venv/bin/python {args}\nEnvironment=PORT={port}\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
                domain = domain, root = root_path, args = args, port = proxy_port
            );
            let _ = fs::write(&unit_path, unit);
            let root_owned = root_path.to_string();
            let svc_owned = svc.clone();
            tokio::task::spawn_blocking(move || {
                let cmd = format!(
                    "{base} && systemctl daemon-reload && systemctl enable '{s}' && systemctl restart '{s}'",
                    base = engine::python_setup_cmd(&root_owned), s = svc_owned
                );
                let _ = Command::new("sh").args(["-c", &cmd]).output();
            });
            return (Some(svc), true);
        }
        ("node", "node_app") => {
            let unit = format!(
                "[Unit]\nDescription=CHost Node.js App ({domain})\nAfter=network.target\n\n[Service]\nType=simple\nWorkingDirectory={root}\nExecStart=/usr/bin/env npm start\nEnvironment=PORT={port}\nEnvironment=HOST=127.0.0.1\nEnvironment=NODE_ENV=production\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
                domain = domain, root = root_path, port = proxy_port
            );
            let _ = fs::write(&unit_path, unit);
            let root_owned = root_path.to_string();
            let svc_owned = svc.clone();
            tokio::task::spawn_blocking(move || {
                let cmd = format!(
                    "cd '{r}' && (command -v node >/dev/null 2>&1 || (curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && apt-get install -y -qq nodejs)) && npm install --silent && npm run build --if-present && systemctl daemon-reload && systemctl enable '{s}' && systemctl restart '{s}'",
                    r = root_owned, s = svc_owned
                );
                let _ = Command::new("sh").args(["-c", &cmd]).output();
            });
            return (Some(svc), true);
        }
        ("python", _) => {
            let app_py = FsPath::new(root_path).join("app.py");
            if !app_py.exists() {
                let code = format!(
                    "import os, http.server, socketserver\nPORT = int(os.environ.get('PORT', {port}))\nclass H(http.server.BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.send_header('Content-type', 'text/html; charset=utf-8')\n        self.end_headers()\n        self.wfile.write(b'<h1>{domain}</h1><p>Python App running on CHost (Port {port})</p>')\n    def log_message(self, *a): pass\nwith socketserver.TCPServer(('127.0.0.1', PORT), H) as httpd:\n    httpd.serve_forever()\n",
                    port = proxy_port, domain = domain
                );
                let _ = fs::write(&app_py, code);
            }
            let py_bin = if FsPath::new(&format!("{}/venv/bin/python", root_path)).exists() {
                format!("{}/venv/bin/python", root_path)
            } else {
                "/usr/bin/python3".to_string()
            };
            let unit = format!(
                "[Unit]\nDescription=CHost Python App ({domain})\nAfter=network.target\n\n[Service]\nType=simple\nWorkingDirectory={root}\nExecStart={py} {root}/app.py\nEnvironment=PORT={port}\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
                domain = domain, root = root_path, py = py_bin, port = proxy_port
            );
            let _ = fs::write(&unit_path, unit);
            let _ = Command::new("sh").args(["-c", &format!("systemctl daemon-reload && systemctl enable --now {}", svc)]).output();
            return (Some(svc), false);
        }
        ("node", "express") => {
            let unit = format!(
                "[Unit]\nDescription=CHost Express App ({domain})\nAfter=network.target\n\n[Service]\nType=simple\nWorkingDirectory={root}\nExecStart=/usr/bin/node {root}/server.js\nEnvironment=PORT={port}\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
                domain = domain, root = root_path, port = proxy_port
            );
            let _ = fs::write(&unit_path, unit);
            let server_js = FsPath::new(root_path).join("server.js");
            if !server_js.exists() {
                let code = format!(
                    "const express = require('express');\nconst app = express();\nconst port = process.env.PORT || {port};\napp.get('/', (req, res) => {{\n  res.send('<h1>{domain}</h1><p>Express.js App running on CHost (Port ' + port + ')</p>');\n}});\napp.listen(port, '127.0.0.1', () => console.log('Listening on', port));\n",
                    port = proxy_port, domain = domain
                );
                let _ = fs::write(&server_js, code);
            }
            let root_owned = root_path.to_string();
            let svc_owned = svc.clone();
            tokio::spawn(async move {
                let cmd = format!(
                    "cd '{r}' && (command -v node >/dev/null 2>&1 || (curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && apt-get install -y -qq nodejs)) && ([ -f package.json ] || npm init -y >/dev/null 2>&1) && ([ -d node_modules/express ] || npm install --silent express) && systemctl daemon-reload && systemctl enable '{s}' && systemctl restart '{s}'",
                    r = root_owned, s = svc_owned
                );
                let _ = Command::new("sh").args(["-c", &cmd]).output();
            });
            return (Some(svc), true);
        }
        ("node", "nextjs") => {
            let unit = format!(
                "[Unit]\nDescription=CHost Next.js App ({domain})\nAfter=network.target\n\n[Service]\nType=simple\nWorkingDirectory={root}\nExecStart=/usr/bin/npx next start -H 127.0.0.1 -p {port}\nEnvironment=NODE_ENV=production\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
                domain = domain, root = root_path, port = proxy_port
            );
            let _ = fs::write(&unit_path, unit);
            let pkg_json = FsPath::new(root_path).join("package.json");
            if !pkg_json.exists() {
                let pkg = "{\n  \"name\": \"chost-nextjs\",\n  \"private\": true,\n  \"scripts\": { \"dev\": \"next dev\", \"build\": \"next build\", \"start\": \"next start\" },\n  \"dependencies\": { \"next\": \"^15.0.0\", \"react\": \"^19.0.0\", \"react-dom\": \"^19.0.0\" },\n  \"devDependencies\": { \"typescript\": \"^5.0.0\", \"@types/node\": \"^22.0.0\", \"@types/react\": \"^19.0.0\" }\n}\n";
                let _ = fs::write(&pkg_json, pkg);
                let app_dir = FsPath::new(root_path).join("app");
                let _ = fs::create_dir_all(&app_dir);
                let _ = fs::write(app_dir.join("layout.tsx"), "export default function RootLayout({ children }: { children: React.ReactNode }) {\n  return <html lang=\"en\"><body>{children}</body></html>;\n}\n");
                let _ = fs::write(
                    app_dir.join("page.tsx"),
                    format!("export default function Page() {{\n  return <main style={{{{ padding: 40, fontFamily: 'sans-serif' }}}}><h1>{domain}</h1><p>Next.js (TypeScript) running on CHost</p></main>;\n}}\n", domain = domain),
                );
            }
            let root_owned = root_path.to_string();
            let svc_owned = svc.clone();
            tokio::spawn(async move {
                let cmd = format!(
                    "cd '{r}' && (command -v node >/dev/null 2>&1 || (curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && apt-get install -y -qq nodejs)) && npm install --silent && npm run build && systemctl daemon-reload && systemctl enable '{s}' && systemctl restart '{s}'",
                    r = root_owned, s = svc_owned
                );
                let _ = Command::new("sh").args(["-c", &cmd]).output();
            });
            return (Some(svc), true);
        }
        ("node", _) => {
            let server_js = FsPath::new(root_path).join("server.js");
            if !server_js.exists() {
                let code = format!(
                    "const http = require('http');\nconst port = process.env.PORT || {port};\nhttp.createServer((req, res) => {{\n  res.writeHead(200, {{ 'Content-Type': 'text/html; charset=utf-8' }});\n  res.end('<h1>{domain}</h1><p>Node.js App running on CHost (Port ' + port + ')</p>');\n}}).listen(port, '127.0.0.1');\n",
                    port = proxy_port, domain = domain
                );
                let _ = fs::write(&server_js, code);
            }
            let node_bin = if FsPath::new("/usr/bin/node").exists() { "/usr/bin/node" } else { "/usr/local/bin/node" };
            let unit = format!(
                "[Unit]\nDescription=CHost Node.js App ({domain})\nAfter=network.target\n\n[Service]\nType=simple\nWorkingDirectory={root}\nExecStart={node} {root}/server.js\nEnvironment=PORT={port}\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
                domain = domain, root = root_path, node = node_bin, port = proxy_port
            );
            let _ = fs::write(&unit_path, unit);
            let _ = Command::new("sh").args(["-c", &format!("systemctl daemon-reload && systemctl enable --now {}", svc)]).output();
            return (Some(svc), false);
        }
        ("java", _) => {
            let jar = FsPath::new(root_path).join("app.jar");
            if jar.exists() {
                let unit = format!(
                    "[Unit]\nDescription=CHost Java App ({domain})\nAfter=network.target\n\n[Service]\nType=simple\nWorkingDirectory={root}\nExecStart=/usr/bin/java -jar {root}/app.jar --server.port={port}\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
                    domain = domain, root = root_path, port = proxy_port
                );
                let _ = fs::write(&unit_path, unit);
                let _ = Command::new("sh").args(["-c", &format!("systemctl daemon-reload && systemctl enable --now {}", svc)]).output();
                return (Some(svc), false);
            }
        }
        _ => {}
    }
    (None, false)
}

fn is_valid_domain(d: &str) -> bool {
    if d.len() < 3 || d.len() > 253 || !d.contains('.') || d.starts_with('.') || d.ends_with('.') || d.contains("..") {
        return false;
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    if let Some(tld) = labels.last() {
        if tld.len() < 2 || tld.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    true
}

async fn handle_create_site(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateSiteReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let domain = req.domain.trim().to_lowercase();
    if !is_valid_domain(&domain) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "Invalid domain format. (e.g. example.com)" })),
        )
            .into_response();
    }
    let root_path = format!("/www/wwwroot/{}", domain);
    let _ = fs::create_dir_all(&root_path);

    let mut site_type = req.site_type.clone();
    let mut fw_str = req.framework.as_deref().unwrap_or("blank").trim().to_string();
    let mut git_lang: Option<String> = None;
    let mut php_ver_override: Option<String> = None;
    let mut detected: Option<Value> = None;
    match try_git_import(&root_path, req.git_url.as_deref()).await {
        Ok(Some(det)) => {
            site_type = det["site_type"].as_str().unwrap_or("static").to_string();
            fw_str = det["framework"].as_str().unwrap_or("blank").to_string();
            git_lang = det["language"].as_str().map(|v| v.to_string());
            php_ver_override = det["php_version"].as_str().filter(|v| !v.is_empty()).map(|v| v.to_string());
            detected = Some(det);
        }
        Ok(None) => {
            if !fw_str.is_empty() && fw_str != "blank" {
                provision_framework(&root_path, &fw_str, &domain);
            }
        }
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "success": false, "error": e })),
            )
                .into_response();
        }
    }

    let index_file = FsPath::new(&root_path).join("index.html");
    let index_php = FsPath::new(&root_path).join("index.php");
    let pub_php = FsPath::new(&root_path).join("public").join("index.php");
    if !index_file.exists() && !index_php.exists() && !pub_php.exists() {
        let _ = fs::write(&index_file, render_default_welcome_html(&domain));
    }

    let proxy_port = if site_type == "proxy" {
        allocate_proxy_port(&state.db, req.proxy_port)
    } else {
        req.proxy_port.unwrap_or(0)
    };
    let php_ver = php_ver_override.or(req.php_version).unwrap_or_default().trim().to_string();
    if site_type == "php" {
        if !ops::valid_php_version(&php_ver) {
            return bad_req("Invalid PHP version.");
        }
        ensure_php_fpm_installed(&php_ver);
        engine::ensure_php_extensions(&php_ver);
    }
    let web_root = if pub_php.exists() { format!("{}/public", root_path) } else { root_path.clone() };
    provision_webserver_site(&domain, &site_type, &web_root, proxy_port, &php_ver);

    let app_lang = if let Some(l) = git_lang.as_deref() { l } else if fw_str == "crust" { "rust" } else if fw_str == "django" { "python" } else if fw_str == "express" || fw_str == "nextjs" { "node" } else if fw_str == "springboot" { "java" } else { site_type.as_str() };
    let (app_service, app_building) = if site_type == "proxy" {
        provision_proxy_app(&domain, &root_path, app_lang, &fw_str, proxy_port)
    } else {
        (None, false)
    };

    let ftp_info = if req.create_ssh.unwrap_or(false) {
        Some(provision_sftp_user(&domain, &root_path, req.ftp_user.as_deref(), req.ftp_pass.as_deref()))
    } else {
        None
    };
    let db_info = if req.create_db.unwrap_or(false) {
        Some(provision_database(&domain, req.db_name.as_deref(), req.db_user.as_deref(), req.db_pass.as_deref()))
    } else {
        None
    };

    match state
        .db
        .create_site(&domain, &site_type, &root_path, proxy_port, &php_ver)
    {
        Ok(id) => {
            let fu = ftp_info.as_ref().and_then(|v| v.get("user")).and_then(|v| v.as_str()).unwrap_or("");
            let fp = ftp_info.as_ref().and_then(|v| v.get("password")).and_then(|v| v.as_str()).unwrap_or("");
            let dn = db_info.as_ref().and_then(|v| v.get("db_name")).and_then(|v| v.as_str()).unwrap_or("");
            let du = db_info.as_ref().and_then(|v| v.get("db_user")).and_then(|v| v.as_str()).unwrap_or("");
            let dp = db_info.as_ref().and_then(|v| v.get("db_pass")).and_then(|v| v.as_str()).unwrap_or("");
            if !fu.is_empty() || !dn.is_empty() {
                let _ = state.db.update_site_credentials(id, fu, fp, dn, du, dp);
            }
            let mut ssl_enabled = false;
            let mut ssl_error: Option<String> = None;
            if req.issue_ssl.unwrap_or(false) && cfg!(unix) {
                match run_certbot_auto(&domain) {
                    Ok(()) => {
                        let _ = state.db.update_site_ssl(id, true);
                        ssl_enabled = true;
                    }
                    Err(e) => {
                        ssl_error = Some(e);
                    }
                }
            }
            if let Some(svc) = app_service.clone() {
                spawn_health_watch(state.clone(), domain.clone(), proxy_port, svc, false);
            }
            state
                .db
                .log_audit("admin", "CREATE_SITE", &domain, &format!("type={}, port={}", site_type, proxy_port));
            Json(json!({
                "success": true,
                "id": id,
                "domain": domain,
                "root_path": root_path,
                "proxy_port": proxy_port,
                "app_service": app_service,
                "app_building": app_building,
                "ssl_enabled": ssl_enabled,
                "ssl_error": ssl_error,
                "ftp_info": ftp_info,
                "db_info": db_info,
                "detected": detected
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

fn provision_framework(root_path: &str, framework: &str, domain: &str) {
    if !cfg!(unix) {
        return;
    }
    match framework {
        "cmake_board" => {
            let _ = Command::new("git")
                .args(["clone", "--depth", "1", "https://github.com/1clickmake/CBoard.git", root_path])
                .output();
            let _ = engine::setup_php_project(root_path, "cmake_board");
        }
        "laravel" | "gnuboard7" => {
            let repo = if framework == "laravel" {
                "https://github.com/laravel/laravel.git"
            } else {
                "https://github.com/gnuboard/g7.git"
            };
            let _ = Command::new("git").args(["clone", "--depth", "1", repo, root_path]).output();
            let _ = engine::setup_php_project(root_path, framework);
        }
        "crust" => {
            let _ = Command::new("git")
                .args(["clone", "--depth", "1", "https://github.com/1clickmake/CRust.git", root_path])
                .output();
        }
        "gnuboard5" => {
            let _ = Command::new("git")
                .args(["clone", "--depth", "1", "https://github.com/gnuboard/gnuboard5.git", root_path])
                .output();
            let cmd = format!("mkdir -p '{r}/data' && chown -R www-data:www-data '{r}' && chmod -R g+rwX '{r}' && chmod -R 775 '{r}/data'", r = root_path);
            let _ = Command::new("sh").args(["-c", &cmd]).output();
        }
        "wordpress" => {
            let cmd = format!(
                "curl -sSL https://wordpress.org/latest.tar.gz | tar -xz --strip-components=1 -C '{r}' && chown -R www-data:www-data '{r}' && chmod -R g+rwX '{r}'",
                r = root_path
            );
            let _ = Command::new("sh").args(["-c", &cmd]).output();
        }
        "django" => {}
        "springboot" => {
            let run_sh = FsPath::new(root_path).join("run.sh");
            let _ = fs::write(&run_sh, "#!/bin/bash\njava -jar app.jar\n");
        }
        _ => {}
    }
    let idx = FsPath::new(root_path).join("index.html");
    let idx_php = FsPath::new(root_path).join("index.php");
    let pub_php = FsPath::new(root_path).join("public").join("index.php");
    if !idx.exists() && !idx_php.exists() && !pub_php.exists() {
        let _ = fs::write(
            &idx,
            format!(
                "<!doctype html><html><head><meta charset='utf-8'><title>{}</title></head><body><h1>{}</h1><p>Framework: {} | Provisioned by CHost</p></body></html>",
                domain, domain, framework
            ),
        );
    }
}

async fn handle_create_subdomain(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateSubdomainReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let mut prefix = req.prefix.trim().to_lowercase();
    let mut parent = req.parent_domain.trim().to_lowercase();
    if parent.is_empty() {
        if let Some((p, rest)) = prefix.split_once('.') {
            let p_str = p.to_string();
            parent = rest.to_string();
            prefix = p_str;
        }
    }
    if prefix.is_empty()
        || parent.is_empty()
        || !is_valid_domain(&format!("{}.{}", prefix, parent))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "Invalid subdomain or parent domain." })),
        )
            .into_response();
    }

    let full_domain = format!("{}.{}", prefix, parent);
    let root_path = format!("/www/wwwroot/{}", full_domain);
    let _ = fs::create_dir_all(&root_path);

    let mut language = req.language.trim().to_string();
    let mut framework = req.framework.trim().to_string();
    let mut php_ver_override: Option<String> = None;
    let mut detected: Option<Value> = None;
    match try_git_import(&root_path, req.git_url.as_deref()).await {
        Ok(Some(det)) => {
            language = det["language"].as_str().unwrap_or("static").to_string();
            framework = det["framework"].as_str().unwrap_or("blank").to_string();
            php_ver_override = det["php_version"].as_str().filter(|v| !v.is_empty()).map(|v| v.to_string());
            detected = Some(det);
        }
        Ok(None) => provision_framework(&root_path, &framework, &full_domain),
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "success": false, "error": e })),
            )
                .into_response();
        }
    }

    let index_file = FsPath::new(&root_path).join("index.html");
    let index_php = FsPath::new(&root_path).join("index.php");
    let pub_php = FsPath::new(&root_path).join("public").join("index.php");
    if !index_file.exists() && !index_php.exists() && !pub_php.exists() {
        let _ = fs::write(&index_file, render_default_welcome_html(&full_domain));
    }

    let site_type = match language.as_str() {
        "php" => "php",
        "rust" | "python" | "node" | "java" => "proxy",
        _ => "static",
    };
    let proxy_port = if site_type == "proxy" {
        allocate_proxy_port(&state.db, req.proxy_port)
    } else {
        req.proxy_port.unwrap_or(0)
    };
    let php_ver = php_ver_override.or(req.php_version).unwrap_or_else(|| "8.3".to_string()).trim().to_string();
    if site_type == "php" {
        if !ops::valid_php_version(&php_ver) {
            return bad_req("Invalid PHP version.");
        }
        ensure_php_fpm_installed(&php_ver);
        engine::ensure_php_extensions(&php_ver);
    }
    let web_root = if pub_php.exists() { format!("{}/public", root_path) } else { root_path.clone() };
    provision_webserver_site(&full_domain, site_type, &web_root, proxy_port, &php_ver);
    let (app_service, app_building) = if site_type == "proxy" {
        provision_proxy_app(&full_domain, &root_path, language.as_str(), framework.as_str(), proxy_port)
    } else {
        (None, false)
    };
    let ftp_info = if req.create_ssh.unwrap_or(false) {
        Some(provision_sftp_user(&full_domain, &root_path, req.ftp_user.as_deref(), req.ftp_pass.as_deref()))
    } else {
        None
    };
    let db_info = if req.create_db.unwrap_or(false) {
        Some(provision_database(&full_domain, req.db_name.as_deref(), req.db_user.as_deref(), req.db_pass.as_deref()))
    } else {
        None
    };

    match state
        .db
        .create_site(&full_domain, site_type, &root_path, proxy_port, &php_ver)
    {
        Ok(id) => {
            let fu = ftp_info.as_ref().and_then(|v| v.get("user")).and_then(|v| v.as_str()).unwrap_or("");
            let fp = ftp_info.as_ref().and_then(|v| v.get("password")).and_then(|v| v.as_str()).unwrap_or("");
            let dn = db_info.as_ref().and_then(|v| v.get("db_name")).and_then(|v| v.as_str()).unwrap_or("");
            let du = db_info.as_ref().and_then(|v| v.get("db_user")).and_then(|v| v.as_str()).unwrap_or("");
            let dp = db_info.as_ref().and_then(|v| v.get("db_pass")).and_then(|v| v.as_str()).unwrap_or("");
            if !fu.is_empty() || !dn.is_empty() {
                let _ = state.db.update_site_credentials(id, fu, fp, dn, du, dp);
            }
            let mut ssl_enabled = false;
            let mut ssl_error: Option<String> = None;
            if req.issue_ssl.unwrap_or(false) && cfg!(unix) {
                match run_certbot_auto(&full_domain) {
                    Ok(()) => {
                        let _ = state.db.update_site_ssl(id, true);
                        ssl_enabled = true;
                    }
                    Err(e) => {
                        ssl_error = Some(e);
                    }
                }
            }
            if let Some(svc) = app_service.clone() {
                spawn_health_watch(state.clone(), full_domain.clone(), proxy_port, svc, false);
            }
            state.db.log_audit(
                "admin",
                "CREATE_SUBDOMAIN",
                &full_domain,
                &format!("lang={}, fw={}, port={}", language, framework, proxy_port),
            );
            Json(json!({
                "success": true,
                "id": id,
                "domain": full_domain,
                "root_path": root_path,
                "proxy_port": proxy_port,
                "app_service": app_service,
                "app_building": app_building,
                "ssl_enabled": ssl_enabled,
                "ssl_error": ssl_error,
                "ftp_info": ftp_info,
                "db_info": db_info,
                "detected": detected
            }))
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn try_git_import(root_path: &str, git_url: Option<&str>) -> Result<Option<Value>, String> {
    let Some(url) = git_url.map(str::trim).filter(|u| !u.is_empty()) else {
        return Ok(None);
    };
    let (u, rp) = (url.to_string(), root_path.to_string());
    let det = tokio::task::spawn_blocking(move || engine::import_git(&rp, &u))
        .await
        .map_err(|e| e.to_string())??;
    if det["site_type"] == "php" && cfg!(unix) {
        let rp2 = root_path.to_string();
        let tag = det["framework"].as_str().unwrap_or("php").to_string();
        let _ = tokio::task::spawn_blocking(move || engine::setup_php_project(&rp2, &tag)).await;
    }
    Ok(Some(det))
}

#[derive(Deserialize)]
struct DetectReq {
    git_url: String,
}

async fn handle_detect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DetectReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let url = req.git_url.trim().to_string();
    match tokio::task::spawn_blocking(move || engine::detect_remote(&url)).await {
        Ok(Ok(det)) => Json(json!({ "success": true, "detected": det })).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": e }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

fn svc_active_ts(svc: &str) -> String {
    Command::new("systemctl")
        .args(["show", "-p", "ActiveEnterTimestampMonotonic", "--value", svc])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn spawn_health_watch(state: Arc<AppState>, domain: String, port: i64, svc: String, wait_restart: bool) {
    if !cfg!(unix) || port <= 0 {
        return;
    }
    tokio::spawn(async move {
        let mut elapsed: u64 = 0;
        let ts0 = if wait_restart { svc_active_ts(&svc) } else { String::new() };
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            elapsed += 5;
            if wait_restart && elapsed < 1200 && svc_active_ts(&svc) == ts0 {
                // 새 빌드가 끝나 서비스가 재시작될 때까지 기존 앱은 그대로 서비스 중
                continue;
            }
            let (p, d) = (port, domain.clone());
            let code = tokio::task::spawn_blocking(move || engine::probe_http(p, &d))
                .await
                .ok()
                .flatten();
            if let Some(c) = code.filter(|c| *c < 500) {
                state.db.log_audit("system", "HEALTHCHECK_OK", &domain, &format!("http={} after {}s", c, elapsed));
                return;
            }
            let svc_c = svc.clone();
            let st = tokio::task::spawn_blocking(move || {
                Command::new("systemctl")
                    .args(["is-active", &svc_c])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default()
            })
            .await
            .unwrap_or_default();
            if st == "failed" || elapsed >= 1200 {
                let svc_c = svc.clone();
                let tail = tokio::task::spawn_blocking(move || engine::journal_tail(&svc_c)).await.unwrap_or_default();
                state.db.log_audit(
                    "system",
                    "HEALTHCHECK_FAIL",
                    &domain,
                    &format!("service={} after {}s :: {}", st, elapsed, tail),
                );
                return;
            }
        }
    });
}

async fn handle_site_git_info(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let Ok(Some(site)) = state.db.get_site(id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response();
    };
    let root = site.root_path.clone();
    let info = tokio::task::spawn_blocking(move || engine::git_info(&root)).await.ok().flatten();
    match info {
        Some(i) => Json(json!({ "success": true, "has_git": true, "git": i })).into_response(),
        None => Json(json!({ "success": true, "has_git": false })).into_response(),
    }
}

async fn handle_site_git_update(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let Ok(Some(site)) = state.db.get_site(id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response();
    };
    let root = site.root_path.clone();
    if !FsPath::new(&root).join(".git").exists() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "This site was not installed from Git." })),
        )
            .into_response();
    }
    let rp = root.clone();
    let res = tokio::task::spawn_blocking(move || engine::git_update(&rp)).await;
    let upd = match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": e }))).into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "success": false, "error": e.to_string() })),
            )
                .into_response();
        }
    };
    let deployed = if upd["changed"] == true {
        reprovision_after_git(&state, &site.domain, &site.root_path, &site.site_type, site.proxy_port).await
    } else {
        "none"
    };
    state.db.log_audit(
        "admin",
        "GIT_UPDATE",
        &site.domain,
        &format!("{} -> {} (changed={})", upd["old"].as_str().unwrap_or(""), upd["new"].as_str().unwrap_or(""), upd["changed"]),
    );
    Json(json!({ "success": true, "update": upd, "deployed": deployed })).into_response()
}

async fn reprovision_after_git(state: &Arc<AppState>, domain: &str, root_path: &str, site_type: &str, proxy_port: i64) -> &'static str {
    if !cfg!(unix) {
        return "none";
    }
    let root = root_path.to_string();
    let det = engine::detect_project(FsPath::new(&root));
    let fw = det["framework"].as_str().unwrap_or("blank").to_string();
    let lang = det["language"].as_str().unwrap_or("static").to_string();
    if site_type == "php" {
        let rp = root.clone();
        let tag = fw.clone();
        let _ = tokio::task::spawn_blocking(move || engine::setup_php_project(&rp, &tag)).await;
        "php"
    } else if site_type == "proxy" {
        if lang == "rust" {
            let bin = if fw == "crust" { "rust_board".to_string() } else { engine::cargo_bin_name(&root).unwrap_or_default() };
            if !bin.is_empty() {
                let _ = fs::remove_file(FsPath::new(&root).join("target/release").join(bin));
            }
        }
        let (service, _building) = provision_proxy_app(domain, &root, &lang, &fw, proxy_port);
        if let Some(svc) = service {
            spawn_health_watch(state.clone(), domain.to_string(), proxy_port, svc, true);
        }
        "proxy"
    } else {
        "none"
    }
}

#[derive(Deserialize)]
struct GitRollbackReq {
    hash: String,
}

async fn handle_site_git_rollback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<GitRollbackReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let Ok(Some(site)) = state.db.get_site(id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response();
    };
    let root = site.root_path.clone();
    if !FsPath::new(&root).join(".git").exists() {
        return bad_req("This site was not installed from Git.");
    }
    let h = req.hash.clone();
    let rp = root.clone();
    let res = tokio::task::spawn_blocking(move || engine::git_rollback(&rp, &h)).await;
    let rb = match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return bad_req(&e),
        Err(e) => return bad_req(&e.to_string()),
    };
    let deployed = if rb["changed"] == true {
        reprovision_after_git(&state, &site.domain, &site.root_path, &site.site_type, site.proxy_port).await
    } else {
        "none"
    };
    state.db.log_audit(
        "admin",
        "GIT_ROLLBACK",
        &site.domain,
        &format!("{} -> {} (changed={})", rb["old"].as_str().unwrap_or(""), rb["new"].as_str().unwrap_or(""), rb["changed"]),
    );
    Json(json!({ "success": true, "rollback": rb, "deployed": deployed })).into_response()
}

async fn handle_dashboard_sites(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let sites = state.db.list_sites().unwrap_or_default();
    let apps = state.db.list_apps().unwrap_or_default();
    let handles: Vec<_> = sites
        .into_iter()
        .map(|s| {
            std::thread::spawn(move || {
                let (code, service) = if s.site_type == "proxy" {
                    let svc = app_service_name(&s.domain);
                    let st = if cfg!(unix) {
                        Command::new("systemctl")
                            .args(["is-active", &svc])
                            .output()
                            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    (engine::probe_http(s.proxy_port, &s.domain), st)
                } else {
                    (engine::probe_http(80, &s.domain), String::new())
                };
                let status = match (code, service.as_str()) {
                    (Some(c), _) if c < 500 => "healthy",
                    (Some(_), _) => "error",
                    (None, "active") | (None, "activating") => "starting",
                    _ => "down",
                };
                json!({
                    "id": s.id, "domain": s.domain, "type": s.site_type,
                    "port": if s.site_type == "proxy" { s.proxy_port } else { 0 },
                    "ssl": s.ssl_enabled, "status": status, "http": code
                })
            })
        })
        .collect();
    let mut out: Vec<Value> = Vec::new();
    for h in handles {
        if let Ok(v) = h.join() {
            out.push(v);
        }
    }
    let app_list: Vec<Value> = apps
        .into_iter()
        .map(|a| json!({ "id": a.id, "name": a.name, "language": a.language, "port": a.port, "status": a.status }))
        .collect();
    Json(json!({ "success": true, "sites": out, "apps": app_list })).into_response()
}

#[derive(Deserialize)]
struct AlertSettingsReq {
    enabled: bool,
    webhook_url: String,
    telegram_token: String,
    telegram_chat: String,
    #[serde(default)]
    retention_days: Option<i64>,
}

#[derive(Deserialize)]
struct SmtpSettingsReq {
    enabled: bool,
    preset: String,
    host: String,
    port: u16,
    tls_mode: String,
    user: String,
    pass: String,
    from: String,
    php_relay: bool,
}

#[derive(Deserialize)]
struct SmtpTestReq {
    to: String,
}

#[derive(Debug, Deserialize)]
struct DefaultLangReq {
    lang: String,
}

async fn handle_default_lang_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    Json(json!({
        "success": true,
        "default_lang": state.db.get_setting("default_lang", "en")
    }))
    .into_response()
}

async fn handle_default_lang_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DefaultLangReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let lang = req.lang.trim();
    if !["en", "ko", "ja", "zh-CN", "es"].contains(&lang) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "Unsupported language code." })),
        )
            .into_response();
    }
    if let Err(e) = state.db.set_setting("default_lang", lang) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": e.to_string() })),
        )
            .into_response();
    }
    state.db.log_audit("admin", "DEFAULT_LANG", lang, "Updated panel default language");
    Json(json!({ "success": true, "default_lang": lang })).into_response()
}

#[derive(Debug, Deserialize)]
struct PanelDomainReq {
    domain: String,
    ssl: Option<bool>,
    lock_ip: Option<bool>,
}

async fn handle_panel_domain_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    Json(json!({
        "success": true,
        "domain": state.db.get_setting("panel_domain", ""),
        "ssl": state.db.get_setting("panel_domain_ssl", "1") == "1",
        "lock_ip": state.db.get_setting("panel_domain_lock", "0") == "1",
        "entry": state.db.get_setting("secure_path", ""),
    })).into_response()
}

async fn handle_panel_domain_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PanelDomainReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let domain = req.domain.trim().to_lowercase();
    let use_ssl = req.ssl.unwrap_or(true);
    let lock_ip = req.lock_ip.unwrap_or(false);

    if domain.is_empty() {
        let _ = std::fs::remove_file("/etc/nginx/sites-enabled/chost_panel_domain.conf");
        let _ = std::fs::remove_file("/etc/nginx/sites-available/chost_panel_domain.conf");
        let _ = std::process::Command::new("systemctl").args(["reload", "nginx"]).output();
        let _ = state.db.set_setting("panel_domain", "");
        let _ = state.db.set_setting("panel_domain_ssl", "1");
        let _ = state.db.set_setting("panel_domain_lock", "0");
        return Json(json!({
            "success": true,
            "domain": "",
            "message": "✅ Panel domain binding has been removed."
        })).into_response();
    }

    if !domain.contains('.') || domain.contains(' ') || domain.contains('/') || domain.contains(';') {
        return (StatusCode::BAD_REQUEST, Json(json!({
            "success": false,
            "error": "Invalid domain format. (e.g. panel.example.com)"
        }))).into_response();
    }

    let port = std::env::var("CHOST_PORT").unwrap_or_else(|_| "8800".to_string());

    // 동일 도메인이 사이트 목록에 이미 존재할 경우 sites-enabled 충돌 방지
    let existing_enabled = format!("/etc/nginx/sites-enabled/{}.conf", domain);
    if std::path::Path::new(&existing_enabled).exists() {
        let _ = std::fs::remove_file(&existing_enabled);
    }

    let nginx_conf = format!(
        "server {{\n    listen 80;\n    server_name {domain};\n\n    location /.well-known/acme-challenge/ {{\n        root /var/www/html;\n    }}\n\n    location / {{\n        proxy_pass http://127.0.0.1:{port};\n        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $remote_addr;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }}\n}}\n",
        domain = domain,
        port = port
    );

    let avail_path = "/etc/nginx/sites-available/chost_panel_domain.conf";
    let enabled_path = "/etc/nginx/sites-enabled/chost_panel_domain.conf";
    if let Err(e) = std::fs::write(avail_path, &nginx_conf) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
            "success": false,
            "error": format!("Failed to save Nginx config: {}", e)
        }))).into_response();
    }
    let _ = std::fs::remove_file(enabled_path);
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(avail_path, enabled_path);
    }

    let test_out = std::process::Command::new("nginx").arg("-t").output();
    match test_out {
        Ok(o) if o.status.success() => {
            let _ = std::process::Command::new("systemctl").args(["reload", "nginx"]).output();
        }
        Ok(o) => {
            let err_str = String::from_utf8_lossy(&o.stderr).to_string();
            let _ = std::fs::remove_file(enabled_path);
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
                "success": false,
                "error": format!("Nginx syntax error: {}", err_str)
            }))).into_response();
        }
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
                "success": false,
                "error": format!("Nginx execution error: {}", e)
            }))).into_response();
        }
    }

    let mut ssl_ok = false;
    let mut ssl_note = String::new();
    if use_ssl {
        let cert_out = std::process::Command::new("certbot")
            .args([
                "--nginx",
                "-d", &domain,
                "--non-interactive",
                "--agree-tos",
                "--register-unsafely-without-email",
                "--redirect",
            ])
            .output();
        match cert_out {
            Ok(o) if o.status.success() => {
                ssl_ok = true;
                let _ = std::process::Command::new("systemctl").args(["reload", "nginx"]).output();
            }
            Ok(o) => {
                let err_str = String::from_utf8_lossy(&o.stderr).to_string();
                ssl_note = format!(" (Connected via HTTP due to SSL failure: {})", err_str.lines().last().unwrap_or("Check DNS"));
            }
            Err(e) => {
                ssl_note = format!(" (certbot unavailable: {})", e);
            }
        }
    }

    let _ = state.db.set_setting("panel_domain", &domain);
    let _ = state.db.set_setting("panel_domain_ssl", if use_ssl { "1" } else { "0" });
    let _ = state.db.set_setting("panel_domain_lock", if lock_ip { "1" } else { "0" });
    state.db.log_audit("admin", "PANEL_DOMAIN", &domain, if ssl_ok { "HTTPS" } else { "HTTP" });

    let proto = if ssl_ok { "https" } else { "http" };
    let entry = state.db.get_setting("secure_path", "");
    let access_url = format!("{}://{}{}", proto, domain, entry);
    Json(json!({
        "success": true,
        "domain": domain,
        "entry": entry,
        "ssl_active": ssl_ok,
        "url": access_url,
        "message": format!("✅ Applied! You can now access the panel at {}.{}", access_url, ssl_note)
    })).into_response()
}

async fn handle_alerts_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let tok = {
        let t = state.db.get_setting("alert_tg_token", "");
        if t.is_empty() { state.db.get_setting("mcp_tg_token", "") } else { t }
    };
    let chat = {
        let c = state.db.get_setting("alert_tg_chat", "");
        if c.is_empty() { state.db.get_setting("mcp_tg_chat_id", "") } else { c }
    };
    let wh = {
        let w = state.db.get_setting("alert_webhook_url", "");
        if w.is_empty() { state.db.get_setting("mcp_webhook_url", "") } else { w }
    };
    Json(json!({
        "success": true,
        "enabled": state.db.get_setting("alert_enabled", "0") == "1",
        "webhook_url": wh,
        "telegram_token": if tok.is_empty() { "".to_string() } else { "********".to_string() },
        "telegram_chat": chat,
        "retention_days": state.db.get_alert_retention_days()
    }))
    .into_response()
}

async fn handle_alerts_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AlertSettingsReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let bad = |m: &str| (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": m }))).into_response();
    let url = req.webhook_url.trim().to_string();
    if !url.is_empty() && !ops::valid_http_url(&url) {
        return bad("Invalid webhook URL (http:// or https:// only).");
    }
    let mut token = req.telegram_token.trim().to_string();
    if token == "********" {
        token = state.db.get_setting("alert_tg_token", "");
    }
    if !token.is_empty() && !ops::valid_tg_token(&token) {
        return bad("Invalid Telegram bot token.");
    }
    let chat = req.telegram_chat.trim().to_string();
    if !chat.is_empty() && !ops::valid_tg_chat(&chat) {
        return bad("Invalid Telegram chat id.");
    }
    let _ = state.db.set_setting("alert_enabled", if req.enabled { "1" } else { "0" });
    let _ = state.db.set_setting("alert_webhook_url", &url);
    let _ = state.db.set_setting("alert_tg_token", &token);
    let _ = state.db.set_setting("alert_tg_chat", &chat);
    if let Some(days) = req.retention_days {
        state.db.set_alert_retention_days(days);
    }
    state.db.log_audit("admin", "ALERT_SETTINGS", "panel", &format!("enabled={}", req.enabled));
    Json(json!({ "success": true })).into_response()
}

async fn handle_alerts_test(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let (w, t, c) = (
        state.db.get_setting("alert_webhook_url", ""),
        state.db.get_setting("alert_tg_token", ""),
        state.db.get_setting("alert_tg_chat", ""),
    );
    let host = System::host_name().unwrap_or_else(|| "server".into());
    let alert_text = format!("✅ [CHost] Test alert from {}", host);
    let mut res = tokio::task::spawn_blocking({
        let msg = alert_text.clone();
        move || ops::send_alert(&w, &t, &c, &msg)
    })
    .await
    .unwrap_or_default();
    let (ps, pf) = send_web_push_all(&state.db, "CHost 알림", &alert_text, "/").await;
    if ps + pf > 0 {
        res.push(format!("webpush:sent={}:failed={}", ps, pf));
    }
    let ok = res.iter().any(|r| r.ends_with(":ok")) || ps > 0;
    let ch = if res.is_empty() { "none".to_string() } else { res.join(", ") };
    state.db.log_alert("system", "장애·리소스 테스트 알림", &alert_text, &ch, if ok { "sent" } else { "failed" });
    Json(json!({ "success": ok, "results": res })).into_response()
}

#[derive(Deserialize)]
struct AlertPurgeReq {
    before_date: String,
}

fn parse_yyyy_mm_dd_cutoff_ts(date_str: &str) -> Option<i64> {
    let fmt = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]").ok()?;
    let d = time::Date::parse(date_str.trim(), &fmt).ok()?;
    let dt = d.with_hms(0, 0, 0).ok()?.assume_utc();
    Some(dt.unix_timestamp())
}

async fn handle_alerts_logs(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let logs = state.db.list_alert_logs(200).unwrap_or_default();
    Json(json!({
        "success": true,
        "retention_days": state.db.get_alert_retention_days(),
        "logs": logs
    }))
    .into_response()
}

async fn handle_alerts_logs_purge(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AlertPurgeReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let Some(cutoff) = parse_yyyy_mm_dd_cutoff_ts(&req.before_date) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "날짜 형식이 올바르지 않습니다 (YYYY-MM-DD)." })),
        )
            .into_response();
    };
    let deleted = state.db.purge_alert_logs_before_ts(cutoff);
    state.db.log_audit("admin", "ALERT_LOGS_PURGE", "panel", &format!("before={} deleted={}", req.before_date, deleted));
    Json(json!({ "success": true, "deleted": deleted })).into_response()
}

fn is_valid_smtp_host(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.len() <= 253
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn is_valid_email_addr(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.len() <= 254
        && !t.chars().any(|c| c.is_control() || c.is_whitespace())
        && t.contains('@')
}

fn sanitize_msmtp_val(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string()
}

async fn handle_smtp_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let pass = state.db.get_setting("smtp_pass", "");
    Json(json!({
        "success": true,
        "enabled": state.db.get_setting("smtp_enabled", "0") == "1",
        "preset": state.db.get_setting("smtp_preset", "naver"),
        "host": state.db.get_setting("smtp_host", "smtp.naver.com"),
        "port": state.db.get_setting("smtp_port", "587").parse::<u16>().unwrap_or(587),
        "tls_mode": state.db.get_setting("smtp_tls_mode", "starttls"),
        "user": state.db.get_setting("smtp_user", ""),
        "pass": if pass.is_empty() { "".to_string() } else { "********".to_string() },
        "from": state.db.get_setting("smtp_from", ""),
        "php_relay": state.db.get_setting("smtp_php_relay", "0") == "1"
    }))
    .into_response()
}

async fn handle_smtp_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SmtpSettingsReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let bad = |m: &str| (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": m }))).into_response();

    let preset = match req.preset.trim() {
        "naver" | "gmail" | "resend" | "custom" => req.preset.trim().to_string(),
        _ => "custom".to_string(),
    };
    let host = req.host.trim().to_string();
    let user = sanitize_msmtp_val(&req.user);
    let from = if req.from.trim().is_empty() {
        user.clone()
    } else {
        sanitize_msmtp_val(&req.from)
    };
    let tls_mode = if req.tls_mode.trim() == "ssl" { "ssl" } else { "starttls" };

    let mut pass = sanitize_msmtp_val(&req.pass);
    if pass == "********" {
        pass = state.db.get_setting("smtp_pass", "");
    }

    if req.enabled {
        if !is_valid_smtp_host(&host) {
            return bad("Invalid SMTP host.");
        }
        if req.port == 0 {
            return bad("Invalid SMTP port.");
        }
        if user.is_empty() || pass.is_empty() {
            return bad("SMTP user and password/API key are required.");
        }
        if !is_valid_email_addr(&from) {
            return bad("Invalid From email address.");
        }
    }

    let _ = state.db.set_setting("smtp_enabled", if req.enabled { "1" } else { "0" });
    let _ = state.db.set_setting("smtp_preset", &preset);
    let _ = state.db.set_setting("smtp_host", &host);
    let _ = state.db.set_setting("smtp_port", &req.port.to_string());
    let _ = state.db.set_setting("smtp_tls_mode", tls_mode);
    let _ = state.db.set_setting("smtp_user", &user);
    let _ = state.db.set_setting("smtp_pass", &pass);
    let _ = state.db.set_setting("smtp_from", &from);
    let _ = state.db.set_setting("smtp_php_relay", if req.php_relay { "1" } else { "0" });

    if req.enabled && cfg!(unix) {
        let port = req.port;
        let starttls = if tls_mode == "starttls" { "on" } else { "off" };
        let php_relay = req.php_relay;
        let host_c = host.clone();
        let user_c = user.clone();
        let pass_c = pass.clone();
        let from_c = from.clone();

        let apply_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
            if !cmd_exists("msmtp") {
                let st = Command::new("sh")
                    .args(["-c", "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq msmtp msmtp-mta ca-certificates"])
                    .status()
                    .map_err(|e| format!("msmtp install failed: {}", e))?;
                if !st.success() {
                    return Err("Failed to install msmtp package.".into());
                }
            }
            let conf = format!(
                "# Generated by CHost SMTP Relay\ndefaults\nauth on\ntls on\ntls_starttls {starttls}\ntls_certcheck on\ntls_trust_file /etc/ssl/certs/ca-certificates.crt\nlogfile /var/log/msmtp.log\n\naccount default\nhost {host_c}\nport {port}\nfrom {from_c}\nuser {user_c}\npassword {pass_c}\n"
            );
            std::fs::write("/etc/msmtprc", conf).map_err(|e| format!("Failed to write /etc/msmtprc: {}", e))?;
            let _ = std::fs::write("/var/log/msmtp.log", "");
            if php_relay {
                let _ = Command::new("sh")
                    .args(["-c", "chown root:www-data /etc/msmtprc && chmod 640 /etc/msmtprc && chown root:www-data /var/log/msmtp.log && chmod 660 /var/log/msmtp.log"])
                    .status();
            } else {
                let _ = Command::new("sh")
                    .args(["-c", "chown root:root /etc/msmtprc && chmod 600 /etc/msmtprc && chown root:root /var/log/msmtp.log && chmod 600 /var/log/msmtp.log"])
                    .status();
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));

        if let Err(err) = apply_res {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "success": false, "error": err }))).into_response();
        }
    }

    state.db.log_audit("admin", "SMTP_SETTINGS", "panel", &format!("enabled={}, preset={}, php_relay={}", req.enabled, preset, req.php_relay));
    Json(json!({ "success": true })).into_response()
}

async fn handle_smtp_test(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SmtpTestReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if state.db.get_setting("smtp_enabled", "0") != "1" {
        return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": "SMTP is disabled. Enable and save first." }))).into_response();
    }
    let from = state.db.get_setting("smtp_from", "");
    let user = state.db.get_setting("smtp_user", "");
    let from_addr = if from.is_empty() { user } else { from };
    let to_addr = if req.to.trim().is_empty() {
        from_addr.clone()
    } else {
        sanitize_msmtp_val(&req.to)
    };
    if !is_valid_email_addr(&to_addr) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": "Invalid recipient email address." }))).into_response();
    }
    if !cfg!(unix) {
        return Json(json!({ "success": false, "error": "SMTP test requires Linux host with msmtp." })).into_response();
    }

    let host_name = System::host_name().unwrap_or_else(|| "server".into());
    let mail_body = format!(
        "From: {from_addr}\r\nTo: {to_addr}\r\nSubject: [CHost] SMTP Relay Test ({host_name})\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nCHost SMTP relay test succeeded on {host_name}.\r\n"
    );

    let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        use std::io::Write;
        use std::process::Stdio;
        let mut child = Command::new("msmtp")
            .args(["-C", "/etc/msmtprc", "-t"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to run msmtp: {}", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(mail_body.as_bytes());
        }
        let out = child.wait_with_output().map_err(|e| format!("msmtp wait failed: {}", e))?;
        if out.status.success() {
            Ok(())
        } else {
            let err_txt = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(if err_txt.is_empty() { format!("msmtp exited with {:?}", out.status.code()) } else { err_txt })
        }
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));

    match res {
        Ok(()) => Json(json!({ "success": true, "to": to_addr })).into_response(),
        Err(e) => Json(json!({ "success": false, "error": e })).into_response(),
    }
}

#[allow(dead_code)]
struct AlertCheck {
    key: String,
    bad: Option<bool>,
    bad_text: String,
    ok_text: String,
    need: u32,
}

#[allow(dead_code)]
fn collect_alert_checks(db: &Database, check_ssl: bool) -> Vec<AlertCheck> {
    let host = System::host_name().unwrap_or_else(|| "server".into());
    let mut out: Vec<AlertCheck> = Vec::new();
    // disk
    let disks = Disks::new_with_refreshed_list();
    let (mut total, mut avail) = (0u64, 0u64);
    for d in disks.list() {
        total += d.total_space();
        avail += d.available_space();
    }
    if total > 0 {
        let pct = (total.saturating_sub(avail)) as f64 / total as f64 * 100.0;
        out.push(AlertCheck {
            key: "disk".into(),
            bad: Some(pct >= 90.0),
            bad_text: format!("🚨 [CHost:{}] Disk usage is {:.1}% (>= 90%)", host, pct),
            ok_text: format!("✅ [CHost:{}] Disk usage is back to {:.1}%", host, pct),
            need: 2,
        });
    }
    for s in db.list_sites().unwrap_or_default() {
        let (code, svc_state) = if s.site_type == "proxy" {
            let svc = app_service_name(&s.domain);
            let st = Command::new("systemctl")
                .args(["is-active", &svc])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            (engine::probe_http(s.proxy_port, &s.domain), st)
        } else {
            (engine::probe_http(80, &s.domain), String::new())
        };
        let bad = match (code, svc_state.as_str()) {
            (Some(c), _) if c < 500 => Some(false),
            (None, "activating") => None,
            _ => Some(true),
        };
        out.push(AlertCheck {
            key: format!("site:{}", s.domain),
            bad,
            bad_text: format!("🚨 [CHost:{}] Site DOWN: {} (http={:?}, service={})", host, s.domain, code, svc_state),
            ok_text: format!("✅ [CHost:{}] Site recovered: {}", host, s.domain),
            need: 2,
        });
        if check_ssl && s.ssl_enabled {
            if let Some(days) = ops::cert_days_left(&s.domain) {
                out.push(AlertCheck {
                    key: format!("ssl:{}", s.domain),
                    bad: Some(days <= 14),
                    bad_text: format!("⚠️ [CHost:{}] SSL certificate of {} expires in {} days", host, s.domain, days),
                    ok_text: format!("✅ [CHost:{}] SSL certificate of {} renewed ({} days left)", host, s.domain, days),
                    need: 1,
                });
            }
        }
    }
    out
}

#[allow(dead_code)]
fn spawn_alert_monitor(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut seen: std::collections::HashMap<String, (u32, bool)> = std::collections::HashMap::new();
        let mut tick: u64 = 0;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            tick += 1;
            if state.db.get_setting("alert_enabled", "0") != "1" {
                continue;
            }
            let st = state.clone();
            let check_ssl = tick % 60 == 1;
            let checks = tokio::task::spawn_blocking(move || collect_alert_checks(&st.db, check_ssl))
                .await
                .unwrap_or_default();
            let (w, t, c) = (
                state.db.get_setting("alert_webhook_url", ""),
                state.db.get_setting("alert_tg_token", ""),
                state.db.get_setting("alert_tg_chat", ""),
            );
            for ck in checks {
                let Some(bad) = ck.bad else { continue };
                let e = seen.entry(ck.key.clone()).or_insert((0, false));
                let mut msg: Option<String> = None;
                if bad {
                    e.0 += 1;
                    if e.0 >= ck.need && !e.1 {
                        e.1 = true;
                        msg = Some(ck.bad_text.clone());
                    }
                } else {
                    if e.1 {
                        msg = Some(ck.ok_text.clone());
                    }
                    *e = (0, false);
                }
                if let Some(m) = msg {
                    let (w2, t2, c2, key) = (w.clone(), t.clone(), c.clone(), ck.key.clone());
                    let m2 = m.clone();
                    let mut res = tokio::task::spawn_blocking(move || ops::send_alert(&w2, &t2, &c2, &m2)).await.unwrap_or_default();
                    let (kind, title) = if key.starts_with("ssl:") {
                        ("ssl", if bad { "SSL 만료 임박" } else { "SSL 갱신 복구" })
                    } else if key.starts_with("site:") {
                        ("site", if bad { "사이트 장애" } else { "사이트 복구" })
                    } else {
                        ("system", if bad { "리소스 경고" } else { "리소스 정상화" })
                    };
                    let (ps, pf) = send_web_push_all(&state.db, title, &m, "/#alerts").await;
                    if ps + pf > 0 {
                        res.push(format!("webpush:sent={}:failed={}", ps, pf));
                    }
                    let sent_ok = res.iter().any(|r| r.ends_with(":ok")) || ps > 0;
                    let ch = if res.is_empty() { "none".to_string() } else { res.join(", ") };
                    state.db.log_alert(kind, title, &m, &ch, if sent_ok { "sent" } else { "failed" });
                    state.db.log_audit("system", if bad { "ALERT_SENT" } else { "ALERT_RECOVERED" }, &key, &format!("{} :: {}", m, res.join(",")));
                }
            }
        }
    });
}

async fn handle_firewall_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let st = tokio::task::spawn_blocking(ops::ufw_status).await.unwrap_or(json!({}));
    Json(json!({ "success": true, "ufw": st })).into_response()
}

#[derive(Deserialize)]
struct FirewallReq {
    enable: bool,
}

async fn handle_firewall_apply(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<FirewallReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let panel_port: u16 = std::env::var("CHOST_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8800);
    let enable = req.enable;
    let res = tokio::task::spawn_blocking(move || if enable { ops::ufw_enable(panel_port) } else { ops::ufw_disable() })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(msg) => {
            state.traffic_rt.lock().unwrap().ufw_cache = (OffsetDateTime::now_utc().unix_timestamp(), enable);
            state.db.log_audit("admin", if enable { "UFW_ENABLE" } else { "UFW_DISABLE" }, "firewall", &msg);
            Json(json!({ "success": true, "message": msg })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct PhpIniQuery {
    version: String,
}

async fn handle_php_ini_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<PhpIniQuery>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !ops::valid_php_version(&q.version) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": "Invalid PHP version." }))).into_response();
    }
    let v = q.version.clone();
    let info = tokio::task::spawn_blocking(move || ops::php_ini_get(&v)).await.unwrap_or(json!({}));
    Json(json!({ "success": true, "ini": info })).into_response()
}

#[derive(Deserialize)]
struct PhpIniReq {
    version: String,
    upload_max_filesize: String,
    post_max_size: String,
    memory_limit: String,
    max_execution_time: String,
}

async fn handle_php_ini_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PhpIniReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let bad = |m: &str| (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": m }))).into_response();
    if !ops::valid_php_version(&req.version) {
        return bad("Invalid PHP version.");
    }
    let vals = vec![
        ("upload_max_filesize".to_string(), req.upload_max_filesize.trim().to_string()),
        ("post_max_size".to_string(), req.post_max_size.trim().to_string()),
        ("memory_limit".to_string(), req.memory_limit.trim().to_string()),
        ("max_execution_time".to_string(), req.max_execution_time.trim().to_string()),
    ];
    for (k, v) in &vals {
        if !ops::valid_ini_value(k, v) {
            return bad(&format!("Invalid value for {} (e.g. 64M / 300).", k));
        }
    }
    let ver = req.version.clone();
    let res = tokio::task::spawn_blocking(move || ops::php_ini_set(&ver, &vals)).await.unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(()) => {
            state.db.log_audit("admin", "PHP_INI", &format!("php{}", req.version), "core options updated");
            Json(json!({ "success": true })).into_response()
        }
        Err(e) => bad(&e),
    }
}

fn cookie_val(headers: &HeaderMap, name: &str) -> Option<String> {
    let hdr = headers.get(header::COOKIE)?.to_str().ok()?;
    let prefix = format!("{}=", name);
    hdr.split(';').map(|p| p.trim()).find_map(|p| p.strip_prefix(prefix.as_str()).map(|v| v.to_string()))
}

fn record_login_failure(db: &Database, ip: &str, now: i64) -> (u32, u32, i64) {
    let (mut fails, mut window_start, _) = db.get_login_guard(ip);
    if window_start == 0 || now - window_start > LOGIN_WINDOW_SECS {
        fails = 0;
        window_start = now;
    }
    fails += 1;
    let lock_secs = lockout_duration_for_fails(fails);
    let locked_until = if lock_secs > 0 { now + lock_secs } else { 0 };
    let _ = db.set_login_guard(ip, fails, window_start, locked_until);
    let left = LOGIN_MAX_FAILS.saturating_sub(fails);
    (fails, left, lock_secs)
}

fn login_fail_response(state: &AppState, ip: &str, now: i64, msg: &str) -> Response {
    let (fails, left, lock_secs) = record_login_failure(&state.db, ip, now);
    state.db.log_audit("anonymous", "LOGIN_FAILED", "panel", &format!("{} ({}, #{})", msg, ip, fails));
    if lock_secs > 0 {
        state.db.log_audit(
            "system",
            "LOGIN_LOCKED",
            "panel",
            &format!("{} locked for {} min (fails: {})", ip, lock_secs / 60, fails),
        );
        if fails >= 5 {
            spawn_security_alert(
                &state.db,
                format!("🚨 [CHost Security] IP {} locked for {} min after {} failed login attempts.", ip, lock_secs / 60, fails),
            );
        }
        return login_locked_response(lock_secs);
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "success": false, "error": msg, "attempts_left": left })),
    )
        .into_response()
}

fn not_found_page() -> Response {
    (
        StatusCode::NOT_FOUND,
        Html("<!doctype html><html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>"),
    )
        .into_response()
}

async fn serve_root(State(state): State<Arc<AppState>>) -> Response {
    if !state.db.get_setting("secure_path", "").is_empty() {
        return not_found_page();
    }
    serve_panel().await
}

fn build_pwa_manifest_json(entry: &str) -> serde_json::Value {
    let trimmed = entry.trim().trim_start_matches('/');
    let start_url = if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", trimmed)
    };
    serde_json::json!({
        "name": "CHost Server Panel",
        "short_name": "CHost",
        "description": "Lightweight Rust web server control panel",
        "start_url": start_url,
        "scope": "/",
        "display": "standalone",
        "background_color": "#0b1120",
        "theme_color": "#0b1120",
        "icons": [
            {
                "src": "/pwa-icon-192.png",
                "sizes": "192x192",
                "type": "image/png",
                "purpose": "any maskable"
            },
            {
                "src": "/pwa-icon-512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any maskable"
            },
            {
                "src": "/pwa-icon.svg",
                "sizes": "any",
                "type": "image/svg+xml",
                "purpose": "any maskable"
            }
        ],
        "shortcuts": [
            {
                "name": "Sites & Domains",
                "short_name": "Sites",
                "url": format!("{}#sites", start_url),
                "icons": [{ "src": "/pwa-icon-192.png", "sizes": "192x192", "type": "image/png" }]
            },
            {
                "name": "Web Processes",
                "short_name": "Apps",
                "url": format!("{}#apps", start_url),
                "icons": [{ "src": "/pwa-icon-192.png", "sizes": "192x192", "type": "image/png" }]
            },
            {
                "name": "DB Studio",
                "short_name": "DB",
                "url": format!("{}#db", start_url),
                "icons": [{ "src": "/pwa-icon-192.png", "sizes": "192x192", "type": "image/png" }]
            },
            {
                "name": "CHost Pro",
                "short_name": "Pro",
                "url": format!("{}#pro", start_url),
                "icons": [{ "src": "/pwa-icon-192.png", "sizes": "192x192", "type": "image/png" }]
            }
        ]
    })
}

async fn serve_pwa_manifest(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let entry = state.db.get_setting("secure_path", "");
    if !entry.is_empty()
        && cookie_val(&headers, "chost_entry").as_deref()
            != Some(security::entry_token(&state.jwt_secret, &entry).as_str())
    {
        return not_found_page();
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/manifest+json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        build_pwa_manifest_json(&entry).to_string(),
    )
        .into_response()
}

async fn serve_pwa_sw() -> Response {
    const SW_JS: &str = r#"self.addEventListener('install', () => { self.skipWaiting(); });
self.addEventListener('activate', (e) => { e.waitUntil(self.clients.claim()); });
self.addEventListener('fetch', () => {});
self.addEventListener('push', (e) => {
  let data = { title: 'CHost Panel', body: '새 서버 알림이 도착했습니다.', url: '/' };
  try {
    if (e.data) {
      const parsed = e.data.json();
      if (parsed && typeof parsed === 'object') data = { ...data, ...parsed };
    }
  } catch (_) {
    if (e.data) data.body = e.data.text();
  }
  e.waitUntil(
    self.registration.showNotification(data.title || 'CHost Panel', {
      body: data.body || '',
      icon: '/pwa-icon-192.png',
      badge: '/pwa-badge-96.png',
      tag: 'chost-alert-' + Date.now(),
      renotify: true,
      data: { url: data.url || '/' }
    })
  );
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const target = (e.notification.data && e.notification.data.url) || '/';
  e.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
      for (const c of list) {
        if ('focus' in c) return c.focus();
      }
      if (self.clients.openWindow) return self.clients.openWindow(target);
    })
  );
});
"#;
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
        ],
        SW_JS,
    )
        .into_response()
}

async fn serve_pwa_icon_192() -> Response {
    const PNG_192: &[u8] = include_bytes!("../panel/pwa-icon-192.png");
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        PNG_192,
    )
        .into_response()
}

async fn serve_pwa_icon_512() -> Response {
    const PNG_512: &[u8] = include_bytes!("../panel/pwa-icon-512.png");
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        PNG_512,
    )
        .into_response()
}

async fn serve_pwa_badge_96() -> Response {
    const BADGE_96: &[u8] = include_bytes!("../panel/pwa-badge-96.png");
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        BADGE_96,
    )
        .into_response()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PushSubRecord {
    endpoint: String,
    p256dh: String,
    auth: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    created_at: i64,
}

#[derive(Debug, Deserialize)]
struct PushSubKeys {
    p256dh: String,
    auth: String,
}

#[derive(Debug, Deserialize)]
struct PushSubscribeReq {
    endpoint: String,
    keys: PushSubKeys,
    #[serde(default)]
    label: String,
}

#[derive(Debug, Deserialize)]
struct PushUnsubscribeReq {
    endpoint: String,
}

fn ensure_vapid_keys(db: &Database) -> Result<(String, String), String> {
    let priv_pem = db.get_setting("pwa_vapid_private_pem", "");
    let pub_b64 = db.get_setting("pwa_vapid_public_b64", "");
    if !priv_pem.is_empty() && !pub_b64.is_empty() {
        return Ok((priv_pem, pub_b64));
    }
    use p256::elliptic_curve::{Generate, sec1::ToSec1Point};
    use p256::pkcs8::EncodePrivateKey;
    use base64::Engine;
    let sk = p256::SecretKey::generate();
    let pem = sk
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .map_err(|e| e.to_string())?
        .to_string();
    let pub_bytes = sk.public_key().to_sec1_point(false);
    let pub_enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pub_bytes.as_bytes());
    let _ = db.set_setting("pwa_vapid_private_pem", &pem);
    let _ = db.set_setting("pwa_vapid_public_b64", &pub_enc);
    Ok((pem, pub_enc))
}

fn load_push_subs(db: &Database) -> Vec<PushSubRecord> {
    let raw = db.get_setting("pwa_push_subs", "[]");
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_push_subs(db: &Database, subs: &[PushSubRecord]) {
    if let Ok(s) = serde_json::to_string(subs) {
        let _ = db.set_setting("pwa_push_subs", &s);
    }
}

pub(crate) async fn send_web_push_all(db: &Database, title: &str, body: &str, url: &str) -> (usize, usize) {
    let subs = load_push_subs(db);
    if subs.is_empty() {
        return (0, 0);
    }
    let Ok((priv_pem, _)) = ensure_vapid_keys(db) else {
        return (0, subs.len());
    };
    let payload_str = serde_json::json!({
        "title": title,
        "body": body,
        "url": url,
    })
    .to_string();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let mut sent = 0usize;
    let mut failed = 0usize;
    let mut active_subs = Vec::with_capacity(subs.len());

    for sub in subs {
        let sub_info = web_push::SubscriptionInfo::new(&sub.endpoint, &sub.p256dh, &sub.auth);
        let sig_builder = match web_push::VapidSignatureBuilder::from_pem(
            priv_pem.as_bytes(),
            &sub_info,
        ) {
            Ok(mut b) => {
                b.add_claim("sub", "mailto:info@cmake.work");
                match b.build() {
                    Ok(s) => s,
                    Err(_) => {
                        failed += 1;
                        active_subs.push(sub);
                        continue;
                    }
                }
            }
            Err(_) => {
                failed += 1;
                active_subs.push(sub);
                continue;
            }
        };
        let mut msg_builder = web_push::WebPushMessageBuilder::new(&sub_info);
        msg_builder.set_payload(web_push::ContentEncoding::Aes128Gcm, payload_str.as_bytes());
        msg_builder.set_vapid_signature(sig_builder);
        let msg = match msg_builder.build() {
            Ok(m) => m,
            Err(_) => {
                failed += 1;
                active_subs.push(sub);
                continue;
            }
        };
        let mut req = client
            .post(msg.endpoint.to_string())
            .header("TTL", msg.ttl.to_string())
            .header("Urgency", "high");
        if let Some(pl) = msg.payload {
            let mut has_ct = false;
            for (k, v) in pl.crypto_headers {
                if k.eq_ignore_ascii_case("content-type") {
                    has_ct = true;
                }
                req = req.header(k, v);
            }
            if !has_ct {
                req = req.header("Content-Type", "application/octet-stream");
            }
            req = req.body(pl.content);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                sent += 1;
                active_subs.push(sub);
            }
            Ok(resp) if resp.status().as_u16() == 404 || resp.status().as_u16() == 410 => {
                failed += 1;
            }
            _ => {
                failed += 1;
                active_subs.push(sub);
            }
        }
    }
    save_push_subs(db, &active_subs);
    (sent, failed)
}

async fn handle_push_vapid_key(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    match ensure_vapid_keys(&state.db) {
        Ok((_, pub_b64)) => {
            let subs = load_push_subs(&state.db);
            let devices: Vec<serde_json::Value> = subs
                .iter()
                .map(|s| json!({ "label": s.label, "created_at": s.created_at }))
                .collect();
            Json(json!({
                "success": true,
                "public_key": pub_b64,
                "subscribed_count": subs.len(),
                "devices": devices
            }))
            .into_response()
        }
        Err(e) => Json(json!({ "success": false, "error": e })).into_response(),
    }
}

async fn handle_push_subscribe(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PushSubscribeReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let ep = req.endpoint.trim().to_string();
    if !ep.starts_with("https://") || req.keys.p256dh.trim().is_empty() || req.keys.auth.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": "Invalid push subscription" }))).into_response();
    }
    let mut subs = load_push_subs(&state.db);
    subs.retain(|s| s.endpoint != ep);
    if subs.len() >= 32 {
        subs.remove(0);
    }
    subs.push(PushSubRecord {
        endpoint: ep,
        p256dh: req.keys.p256dh.trim().to_string(),
        auth: req.keys.auth.trim().to_string(),
        label: req.label.trim().chars().take(60).collect(),
        created_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
    });
    save_push_subs(&state.db, &subs);
    Json(json!({ "success": true, "subscribed_count": subs.len() })).into_response()
}

async fn handle_push_unsubscribe(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PushUnsubscribeReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let mut subs = load_push_subs(&state.db);
    subs.retain(|s| s.endpoint != req.endpoint.trim());
    save_push_subs(&state.db, &subs);
    Json(json!({ "success": true, "subscribed_count": subs.len() })).into_response()
}

async fn handle_push_test(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let entry = state.db.get_setting("secure_path", "");
    let url = if entry.is_empty() { "/".to_string() } else { format!("/{}", entry.trim_start_matches('/')) };
    let host = System::host_name().unwrap_or_else(|| "server".into());
    let body_msg = format!("✅ [{}] Web Push 알림이 정상 연결되었습니다!", host);
    let (sent, failed) = send_web_push_all(&state.db, "CHost Panel", &body_msg, &url).await;
    state.db.log_alert(
        "webpush",
        "Web Push 테스트",
        &body_msg,
        &format!("webpush(sent={},failed={})", sent, failed),
        if sent > 0 { "sent" } else { "failed" },
    );
    Json(json!({ "success": sent > 0, "sent": sent, "failed": failed })).into_response()
}

async fn serve_pwa_icon() -> Response {
    const ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <defs>
    <linearGradient id="g" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#6366f1"/>
      <stop offset="100%" stop-color="#22d3ee"/>
    </linearGradient>
  </defs>
  <rect width="512" height="512" rx="112" fill="#0b1120"/>
  <rect x="36" y="36" width="440" height="440" rx="92" fill="#111827" stroke="#243047" stroke-width="8"/>
  <path d="M164 176h184v44H208v72h140v44H164V176z" fill="url(#g)"/>
  <circle cx="336" cy="256" r="20" fill="#22c55e"/>
</svg>"##;
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        ICON_SVG,
    )
        .into_response()
}

async fn handle_fallback(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let entry = state.db.get_setting("secure_path", "");
    let p = uri.path().trim_end_matches('/');
    if !entry.is_empty() && p == entry {
        let tok = security::entry_token(&state.jwt_secret, &entry);
        let mut resp = serve_panel().await;
        if let Ok(v) = header::HeaderValue::from_str(&format!(
            "chost_entry={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000",
            tok
        )) {
            resp.headers_mut().insert(header::SET_COOKIE, v);
        }
        return resp;
    }
    not_found_page()
}

async fn ip_guard(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let list = state.db.get_setting("ip_whitelist", "");
    if !list.trim().is_empty() {
        let ip = client_ip(&addr, req.headers());
        if !security::ip_allowed(&list, &ip) {
            return (StatusCode::FORBIDDEN, "403 Forbidden: this IP is not allowed to access the CHost panel.").into_response();
        }
    }
    let m = req.method();
    if m != axum::http::Method::GET && m != axum::http::Method::HEAD && m != axum::http::Method::OPTIONS {
        if let Some(sfs) = req.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if sfs.eq_ignore_ascii_case("cross-site") {
                return (StatusCode::FORBIDDEN, "403 Forbidden: cross-site request refused.").into_response();
            }
        }
        if !same_origin(req.headers()) {
            return (StatusCode::FORBIDDEN, "403 Forbidden: cross-origin state-changing request refused.").into_response();
        }
    }
    next.run(req).await
}

/// 서버에서 직접 실행하는 비상 복구 명령. (처리했으면 true)
fn reset_admin_password_cli(db: &Database, data_dir: &FsPath, custom_pw: Option<&str>) -> std::result::Result<String, String> {
    let new_pw = match custom_pw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pw) => {
            if pw.len() < 12 || pw.len() > 128 {
                return Err("Password must be 12-128 characters.".into());
            }
            if pw.chars().collect::<std::collections::HashSet<_>>().len() < 4 {
                return Err("Password is too simple (use at least 4 distinct characters).".into());
            }
            pw.to_string()
        }
        None => rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(16)
            .map(char::from)
            .collect(),
    };
    db.set_setting("admin_pw_hash", &hash_password(&new_pw))
        .map_err(|e| e.to_string())?;
    let next_ver = db
        .get_setting("jwt_token_version", "1")
        .trim()
        .parse::<u64>()
        .unwrap_or(1)
        .saturating_add(1);
    let _ = db.set_setting("jwt_token_version", &next_ver.to_string());
    let _ = db.clear_all_login_guards();
    let pw_file = data_dir.join("init_password.txt");
    if pw_file.exists() {
        let _ = fs::remove_file(&pw_file);
    }
    db.log_audit("cli", "PASSWORD_RESET_CLI", "panel", "Admin password reset from server console (all sessions & locks cleared)");
    Ok(new_pw)
}

fn run_cli(db: &Database, data_dir: &FsPath, args: &[String]) -> bool {
    let cmd = args[0].as_str();
    match cmd {
        "--reset-password" => {
            match reset_admin_password_cli(db, data_dir, args.get(1).map(|s| s.as_str())) {
                Ok(pw) => println!("Admin password has been reset. New password: {}\nAll existing sessions and login locks were cleared.", pw),
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(2);
                }
            }
        }
        "--unlock-login" => {
            if let Some(ip) = args.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let _ = db.clear_login_guard(ip);
                db.log_audit("cli", "LOGIN_UNLOCK_CLI", "panel", &format!("Unlocked IP {}", ip));
                println!("Unlocked login lock for IP: {}", ip);
            } else {
                let n = db.clear_all_login_guards().unwrap_or(0);
                db.log_audit("cli", "LOGIN_UNLOCK_CLI", "panel", &format!("Cleared {} login lock(s)", n));
                println!("Cleared {} login lock(s).", n);
            }
        }
        "--reset-2fa" => {
            let _ = db.set_setting("totp_enabled", "0");
            let _ = db.set_setting("totp_secret", "");
            db.log_audit("cli", "TOTP_RESET", "panel", "2FA disabled from server console");
            println!("2FA (OTP) has been disabled.");
        }
        "--clear-ip-whitelist" => {
            let _ = db.set_setting("ip_whitelist", "");
            db.log_audit("cli", "IP_WHITELIST_CLEAR", "panel", "cleared from server console");
            println!("Panel IP whitelist cleared (all IPs allowed).");
        }
        "--reset-entry" => {
            let _ = db.set_setting("secure_path", "");
            db.log_audit("cli", "ENTRY_RESET", "panel", "secure entry path removed from server console");
            println!("Secure entry path removed. The panel is available at /");
        }
        "--show-entry" => {
            let p = db.get_setting("secure_path", "");
            println!("{}", if p.is_empty() { "/".to_string() } else { p });
        }
        "--set-entry" => {
            let want = args.get(1).map(|s| s.as_str()).unwrap_or("random");
            let p = if want == "random" { security::random_entry() } else { want.to_string() };
            if !security::valid_entry(&p) {
                eprintln!("Invalid path. Use /letters-digits (4-40 chars), e.g. /my-panel-7x");
                std::process::exit(2);
            }
            let _ = db.set_setting("secure_path", &p);
            db.log_audit("cli", "ENTRY_SET", "panel", &p);
            println!("{}", p);
        }
        "--help" | "-h" => {
            println!("CHost panel\n  --reset-password [pw]  reset admin password (12-128 chars or random)\n  --unlock-login [ip]    clear login lockout (all or specific IP)\n  --reset-2fa            disable 2FA (OTP)\n  --clear-ip-whitelist   allow all IPs\n  --show-entry           print secure entry path\n  --set-entry [random|/path]\n  --reset-entry          remove secure entry path");
        }
        _ => return false,
    }
    true
}

#[derive(Deserialize)]
struct TotpCodeReq {
    #[serde(default)]
    code: String,
    #[serde(default)]
    password: String,
}

#[derive(Deserialize)]
struct WhitelistReq {
    list: String,
}

#[derive(Deserialize)]
struct EntryReq {
    path: String,
}

async fn handle_security_get(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    Json(json!({
        "success": true,
        "totp_enabled": state.db.get_setting("totp_enabled", "0") == "1",
        "ip_whitelist": state.db.get_setting("ip_whitelist", ""),
        "secure_path": state.db.get_setting("secure_path", ""),
        "client_ip": client_ip(&addr, &headers),
        "panel_port": std::env::var("CHOST_PORT").unwrap_or_else(|_| "8800".to_string())
    }))
    .into_response()
}

async fn handle_totp_setup(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let secret = security::new_totp_secret();
    let _ = state.db.set_setting("totp_pending", &secret);
    let host = System::host_name().unwrap_or_else(|| "server".into());
    let url = security::totp_url(&secret, &host);
    Json(json!({ "success": true, "secret": secret, "url": url, "qr_svg": security::qr_svg(&url) })).into_response()
}

async fn handle_totp_enable(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TotpCodeReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let pending = state.db.get_setting("totp_pending", "");
    if pending.is_empty() || !security::totp_check(&pending, &req.code) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": "Invalid OTP code. Check the time on your phone and try again." }))).into_response();
    }
    let _ = state.db.set_setting("totp_secret", &pending);
    let _ = state.db.set_setting("totp_enabled", "1");
    let _ = state.db.set_setting("totp_pending", "");
    state.db.log_audit("admin", "TOTP_ENABLE", "panel", "2FA enabled");
    Json(json!({ "success": true })).into_response()
}

async fn handle_totp_disable(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TotpCodeReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let stored = state.db.get_setting("admin_pw_hash", "");
    if !verify_password(&stored, req.password.trim()) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": "Current password is incorrect." }))).into_response();
    }
    if !security::totp_check(&state.db.get_setting("totp_secret", ""), &req.code) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": "Invalid OTP code." }))).into_response();
    }
    let _ = state.db.set_setting("totp_enabled", "0");
    let _ = state.db.set_setting("totp_secret", "");
    state.db.log_audit("admin", "TOTP_DISABLE", "panel", "2FA disabled");
    Json(json!({ "success": true })).into_response()
}

async fn handle_whitelist_save(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<WhitelistReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let list = match security::parse_ip_list(&req.list) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": e }))).into_response(),
    };
    let joined = list.join("\n");
    let me = client_ip(&addr, &headers);
    if !list.is_empty() && !security::ip_allowed(&joined, &me) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "code": "self_lockout", "error": format!("Your current IP ({}) is not in the list. Add it first so you don't lock yourself out.", me) })),
        )
            .into_response();
    }
    let _ = state.db.set_setting("ip_whitelist", &joined);
    state.db.log_audit("admin", "IP_WHITELIST", "panel", &if joined.is_empty() { "cleared".to_string() } else { joined.replace('\n', ", ") });
    Json(json!({ "success": true, "list": joined })).into_response()
}

async fn handle_entry_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<EntryReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let raw = req.path.trim();
    let p = if raw == "random" { security::random_entry() } else { raw.trim_end_matches('/').to_string() };
    if !p.is_empty() && !security::valid_entry(&p) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": "Invalid path. Use /letters-digits (4-40 chars), e.g. /my-panel-7x" }))).into_response();
    }
    let _ = state.db.set_setting("secure_path", &p);
    state.db.log_audit("admin", "ENTRY_SET", "panel", if p.is_empty() { "removed" } else { &p });
    let mut resp = Json(json!({ "success": true, "path": if p.is_empty() { "/".to_string() } else { p.clone() } })).into_response();
    if !p.is_empty() {
        if let Ok(v) = header::HeaderValue::from_str(&format!(
            "chost_entry={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000",
            security::entry_token(&state.jwt_secret, &p)
        )) {
            resp.headers_mut().insert(header::SET_COOKIE, v);
        }
    }
    resp
}

#[derive(Deserialize)]
struct WebshellActionReq {
    path: String,
    action: String,
}

fn is_upload_like_dir(path_lower: &str) -> bool {
    ["/data/", "/uploads/", "/upload/", "/files/", "/images/", "/img/", "/attach/"]
        .iter()
        .any(|seg| path_lower.contains(seg))
}

fn detect_webshell_pattern(content: &str) -> Option<&'static str> {
    let lower = content.to_ascii_lowercase();
    let patterns = [
        ("eval(", "eval("),
        ("shell_exec(", "shell_exec("),
        ("system(", "system("),
        ("passthru(", "passthru("),
        ("proc_open(", "proc_open("),
        ("popen(", "popen("),
        ("gzinflate(", "gzinflate("),
        ("assert($_", "assert($_"),
    ];
    for (pat, label) in patterns {
        if let Some(pos) = lower.find(pat) {
            if pat == "eval(" || pat == "system(" {
                // Avoid matching benign words like "interval(" or "filesystem("
                if pos > 0 {
                    let prev = lower.as_bytes()[pos - 1];
                    if prev.is_ascii_alphanumeric() || prev == b'_' {
                        continue;
                    }
                }
            }
            return Some(label);
        }
    }
    if lower.contains("base64_decode(") && (lower.contains("eval") || lower.contains("$_")) {
        return Some("base64_decode + eval/$_");
    }
    None
}

fn scan_dir_webshells(
    dir: &std::path::Path,
    scanned_files: &mut usize,
    findings: &mut Vec<serde_json::Value>,
) {
    if findings.len() >= 200 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if findings.len() >= 200 {
            break;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if matches!(
                name.as_str(),
                "node_modules" | ".git" | "target" | "vendor" | ".quarantine" | "chost_quarantine"
            ) {
                continue;
            }
            scan_dir_webshells(&path, scanned_files, findings);
            continue;
        }
        if !path.is_file() {
            continue;
        }
        *scanned_files += 1;
        let path_str = path.to_string_lossy().replace('\\', "/");
        let path_lower = path_str.to_ascii_lowercase();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();

        let is_exec_ext = matches!(
            ext.as_str(),
            "php" | "phtml" | "php3" | "php4" | "php5" | "php7" | "phar" | "sh" | "cgi" | "pl"
        );
        let in_upload = is_upload_like_dir(&path_lower);

        let Ok(meta) = entry.metadata() else { continue };
        let size = meta.len();
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut reasons: Vec<String> = Vec::new();
        let mut preview = String::new();

        if in_upload && is_exec_ext {
            reasons.push(format!("업로드 폴더 내 실행 확장자 (.{})", ext));
        }

        if (is_exec_ext || in_upload) && size > 0 && size <= 1_048_576 {
            if let Ok(bytes) = std::fs::read(&path) {
                let text = String::from_utf8_lossy(&bytes);
                if let Some(pat) = detect_webshell_pattern(&text) {
                    reasons.push(format!("위험 함수 패턴 ({})", pat));
                    let lower = text.to_ascii_lowercase();
                    if let Some(pos) = lower.find(&pat.split(' ').next().unwrap_or(pat)) {
                        let start = text[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
                        let end = text[pos..].find('\n').map(|i| pos + i).unwrap_or(text.len());
                        preview = text[start..end].trim().chars().take(160).collect();
                    }
                }
            }
        }

        if !reasons.is_empty() {
            if preview.is_empty() && size > 0 && size <= 65_536 {
                if let Ok(bytes) = std::fs::read(&path) {
                    let text = String::from_utf8_lossy(&bytes);
                    preview = text.lines().next().unwrap_or("").trim().chars().take(160).collect();
                }
            }
            findings.push(json!({
                "path": path_str,
                "reason": reasons.join(", "),
                "size": size,
                "modified_ts": modified,
                "preview": preview,
            }));
        }
    }
}

async fn handle_webshell_scan(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let root = std::path::Path::new("/www/wwwroot");
    let mut scanned_files = 0_usize;
    let mut findings: Vec<serde_json::Value> = Vec::new();
    let scan_root_str = if root.is_dir() {
        scan_dir_webshells(root, &mut scanned_files, &mut findings);
        "/www/wwwroot".to_string()
    } else {
        "N/A (/www/wwwroot 없음)".to_string()
    };
    state.db.log_audit(
        "admin",
        "WEBSHELL_SCAN",
        &scan_root_str,
        &format!("files={}, findings={}", scanned_files, findings.len()),
    );
    Json(json!({
        "success": true,
        "scan_root": scan_root_str,
        "scanned_files": scanned_files,
        "findings": findings,
    }))
    .into_response()
}

async fn handle_webshell_action(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WebshellActionReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let base = match std::fs::canonicalize("/www/wwwroot") {
        Ok(b) => b,
        Err(_) => return bad_req("/www/wwwroot 경로를 찾을 수 없습니다."),
    };
    let target = match std::fs::canonicalize(req.path.trim()) {
        Ok(t) => t,
        Err(_) => return bad_req("대상 파일을 찾을 수 없습니다."),
    };
    if !target.starts_with(&base) || !target.is_file() {
        return bad_req("허용된 /www/wwwroot 내부 파일만 처리할 수 있습니다.");
    }
    let target_str = target.to_string_lossy().to_string();
    match req.action.as_str() {
        "quarantine" => {
            let qdir = std::path::Path::new("/var/backups/chost_quarantine");
            let _ = std::fs::create_dir_all(qdir);
            let fname = target.file_name().and_then(|s| s.to_str()).unwrap_or("file");
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let dest = qdir.join(format!("{}_{}.quarantined", ts, fname));
            if let Err(e) = std::fs::rename(&target, &dest) {
                return bad_req(&format!("격리 실패: {}", e));
            }
            state.db.log_audit("admin", "WEBSHELL_QUARANTINE", &target_str, &dest.to_string_lossy());
            Json(json!({ "success": true, "message": format!("격리 완료: {}", dest.to_string_lossy()) })).into_response()
        }
        "delete" => {
            if let Err(e) = std::fs::remove_file(&target) {
                return bad_req(&format!("삭제 실패: {}", e));
            }
            state.db.log_audit("admin", "WEBSHELL_DELETE", &target_str, "deleted by admin");
            Json(json!({ "success": true, "message": "삭제 완료" })).into_response()
        }
        _ => bad_req("지원하지 않는 작업입니다."),
    }
}

fn bad_req(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": msg }))).into_response()
}

fn csv_download(name: &str, body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}.csv\"", name)),
        ],
        body,
    )
        .into_response()
}

#[derive(Deserialize)]
struct DbTableQuery {
    db: String,
    table: String,
}

async fn handle_maria_csv(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(q): Query<DbTableQuery>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !dbtools::valid_ident(&q.db) || !dbtools::valid_ident(&q.table) {
        return bad_req("Invalid database or table name.");
    }
    let sql = format!("SELECT * FROM `{}`;", q.table);
    let (db, table) = (q.db.clone(), q.table.clone());
    match tokio::task::spawn_blocking(move || dbtools::mysql(&["-B", "-D", &db, "-e", &sql])).await {
        Ok(Ok(tsv)) => {
            state.db.log_audit("admin", "MARIADB_CSV", &format!("{}.{}", q.db, table), "CSV exported");
            csv_download(&format!("{}-{}", q.db, table), dbtools::mysql_tsv_to_csv(&tsv))
        }
        Ok(Err(e)) => bad_req(&e),
        Err(e) => bad_req(&e.to_string()),
    }
}

#[derive(Deserialize)]
struct SqliteCsvQuery {
    path: String,
    table: String,
}

async fn handle_sqlite_csv(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(q): Query<SqliteCsvQuery>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !dbtools::valid_ident(&q.table) {
        return bad_req("Invalid table name.");
    }
    let Ok(safe_path) = resolve_safe_sqlite_path(q.path.trim(), false) else {
        return bad_req("Access denied: invalid or restricted SQLite path.");
    };
    let Ok(mut conn) = Connection::open_with_flags(&safe_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else {
        return bad_req("Cannot open SQLite file.");
    };
    install_sqlite_sandbox_authorizer(&mut conn, true);
    let Ok(mut stmt) = conn.prepare(&format!("SELECT * FROM \"{}\"", q.table)) else {
        return bad_req("Table not found.");
    };
    let cols: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
    let n = cols.len();
    let mut out = String::from("\u{FEFF}");
    out.push_str(&dbtools::csv_line(&cols));
    if let Ok(mut rows) = stmt.query([]) {
        while let Ok(Some(r)) = rows.next() {
            let mut vals = Vec::with_capacity(n);
            for i in 0..n {
                vals.push(match r.get_ref(i) {
                    Ok(rusqlite::types::ValueRef::Null) | Err(_) => String::new(),
                    Ok(rusqlite::types::ValueRef::Integer(v)) => v.to_string(),
                    Ok(rusqlite::types::ValueRef::Real(v)) => v.to_string(),
                    Ok(rusqlite::types::ValueRef::Text(t)) => String::from_utf8_lossy(t).to_string(),
                    Ok(rusqlite::types::ValueRef::Blob(b)) => format!("<BLOB {} bytes>", b.len()),
                });
            }
            out.push_str(&dbtools::csv_line(&vals));
        }
    }
    state.db.log_audit("admin", "SQLITE_CSV", q.path.trim(), &q.table);
    csv_download(&q.table, out)
}

async fn handle_maria_users(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    match tokio::task::spawn_blocking(dbtools::maria_users).await {
        Ok(Ok(u)) => Json(json!({ "success": true, "users": u })).into_response(),
        Ok(Err(e)) => bad_req(&e),
        Err(e) => bad_req(&e.to_string()),
    }
}

#[derive(Deserialize)]
struct DbCreateReq {
    db_name: String,
    db_user: String,
    db_pass: String,
}

async fn handle_maria_create(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<DbCreateReq>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let (d, u, p) = (req.db_name.trim().to_string(), req.db_user.trim().to_string(), req.db_pass.trim().to_string());
    if !dbtools::valid_ident(&d) || !dbtools::valid_ident(&u) {
        return bad_req("DB name / user: letters, digits and _ only.");
    }
    if !dbtools::valid_db_password(&p) {
        return bad_req("Password: 8-64 chars, no quotes, backslash or spaces.");
    }
    let sql = format!(
        "CREATE DATABASE IF NOT EXISTS `{d}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; CREATE USER IF NOT EXISTS '{u}'@'localhost' IDENTIFIED BY '{p}'; GRANT ALL PRIVILEGES ON `{d}`.* TO '{u}'@'localhost'; FLUSH PRIVILEGES;",
        d = d, u = u, p = p
    );
    match tokio::task::spawn_blocking(move || dbtools::mysql(&["-e", &sql])).await {
        Ok(Ok(_)) => {
            state.db.log_audit("admin", "MARIADB_CREATE", &d, &format!("user={}", u));
            Json(json!({ "success": true })).into_response()
        }
        Ok(Err(e)) => bad_req(&e),
        Err(e) => bad_req(&e.to_string()),
    }
}

#[derive(Deserialize)]
struct DbPassReq {
    user: String,
    #[serde(default)]
    host: String,
    password: String,
}

async fn handle_maria_password(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<DbPassReq>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let host = if req.host.trim().is_empty() { "localhost".to_string() } else { req.host.trim().to_string() };
    let (u, p) = (req.user.trim().to_string(), req.password.trim().to_string());
    if !dbtools::valid_ident(&u) || !dbtools::valid_host(&host) {
        return bad_req("Invalid user or host.");
    }
    if !dbtools::valid_db_password(&p) {
        return bad_req("Password: 8-64 chars, no quotes, backslash or spaces.");
    }
    let sql = format!("ALTER USER '{}'@'{}' IDENTIFIED BY '{}'; FLUSH PRIVILEGES;", u, host, p);
    match tokio::task::spawn_blocking(move || dbtools::mysql(&["-e", &sql])).await {
        Ok(Ok(_)) => {
            let _ = state.db.update_db_pass_for_user(&u, &p);
            state.db.log_audit("admin", "MARIADB_PASSWORD", &format!("{}@{}", u, host), "password changed");
            Json(json!({ "success": true })).into_response()
        }
        Ok(Err(e)) => bad_req(&e),
        Err(e) => bad_req(&e.to_string()),
    }
}

#[derive(Deserialize)]
struct PgDbQuery {
    #[serde(default)]
    db: String,
}

async fn handle_pg_databases(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let (avail, dbs) = tokio::task::spawn_blocking(|| {
        let a = dbtools::pg_available();
        (a, if a { dbtools::pg_databases() } else { Vec::new() })
    })
    .await
    .unwrap_or((false, Vec::new()));
    Json(json!({ "success": true, "installed": avail, "databases": dbs })).into_response()
}

async fn handle_pg_tables(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(q): Query<PgDbQuery>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !dbtools::valid_ident(&q.db) {
        return bad_req("Invalid database name.");
    }
    let db = q.db.clone();
    let t = tokio::task::spawn_blocking(move || dbtools::pg_tables(&db)).await.unwrap_or_default();
    Json(json!({ "success": true, "tables": t })).into_response()
}

#[derive(Deserialize)]
struct PgQueryReq {
    db: String,
    sql: String,
}

async fn handle_pg_query(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<PgQueryReq>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !dbtools::valid_ident(&req.db) || req.sql.trim().is_empty() {
        return bad_req("DB or SQL is empty.");
    }
    let (db, sql) = (req.db.clone(), req.sql.trim().to_string());
    state.db.log_audit("admin", "PG_QUERY", &req.db, req.sql.trim());
    match tokio::task::spawn_blocking(move || {
        // DB 소유자 권한으로 실행해, 만든 테이블을 앱 계정이 바로 쓸 수 있게 한다
        let owner = dbtools::psql(None, &format!("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '{}'", db), &["-At"])
            .unwrap_or_default()
            .trim()
            .to_string();
        if dbtools::valid_ident(&owner) && owner != "postgres" {
            let set_role = format!("SET ROLE \"{}\"", owner);
            dbtools::psql(Some(&db), &sql, &["-q", "-c", &set_role])
        } else {
            dbtools::psql(Some(&db), &sql, &[])
        }
    })
    .await
    {
        Ok(Ok(o)) => Json(json!({ "success": true, "output": o })).into_response(),
        Ok(Err(e)) => Json(json!({ "success": false, "output": e })).into_response(),
        Err(e) => bad_req(&e.to_string()),
    }
}

async fn handle_pg_backup(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(q): Query<PgDbQuery>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !dbtools::valid_ident(&q.db) {
        return bad_req("Invalid database name.");
    }
    let db = q.db.clone();
    match tokio::task::spawn_blocking(move || dbtools::pg_dump(&db)).await {
        Ok(Ok(bytes)) => {
            state.db.log_audit("admin", "PG_BACKUP", &q.db, "SQL dump downloaded");
            (
                [
                    (header::CONTENT_TYPE, "application/sql; charset=utf-8".to_string()),
                    (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}-pg.sql\"", q.db)),
                ],
                bytes,
            )
                .into_response()
        }
        Ok(Err(e)) => bad_req(&e),
        Err(e) => bad_req(&e.to_string()),
    }
}

async fn handle_pg_csv(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(q): Query<DbTableQuery>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !dbtools::valid_ident(&q.db) || !dbtools::valid_ident(&q.table) {
        return bad_req("Invalid database or table name.");
    }
    let sql = format!("COPY (SELECT * FROM \"{}\") TO STDOUT WITH CSV HEADER", q.table);
    let db = q.db.clone();
    match tokio::task::spawn_blocking(move || dbtools::psql(Some(&db), &sql, &[])).await {
        Ok(Ok(csv)) => {
            state.db.log_audit("admin", "PG_CSV", &format!("{}.{}", q.db, q.table), "CSV exported");
            csv_download(&format!("{}-{}", q.db, q.table), format!("\u{FEFF}{}", csv))
        }
        Ok(Err(e)) => bad_req(&e),
        Err(e) => bad_req(&e.to_string()),
    }
}

async fn handle_pg_create(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<DbCreateReq>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let (d, u, p) = (req.db_name.trim().to_lowercase(), req.db_user.trim().to_lowercase(), req.db_pass.trim().to_string());
    if !dbtools::valid_ident(&d) || !dbtools::valid_ident(&u) {
        return bad_req("DB name / user: letters, digits and _ only.");
    }
    if !dbtools::valid_db_password(&p) {
        return bad_req("Password: 8-64 chars, no quotes, backslash or spaces.");
    }
    let (d2, u2) = (d.clone(), u.clone());
    let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        dbtools::psql(None, &format!("CREATE USER {} WITH PASSWORD '{}'", u2, p), &[])?;
        dbtools::psql(None, &format!("CREATE DATABASE {} OWNER {} ENCODING 'UTF8'", d2, u2), &[])?;
        Ok(())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(()) => {
            state.db.log_audit("admin", "PG_CREATE", &d, &format!("user={}", u));
            Json(json!({ "success": true })).into_response()
        }
        Err(e) => bad_req(&e),
    }
}

async fn handle_pg_password(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<DbPassReq>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let (u, p) = (req.user.trim().to_lowercase(), req.password.trim().to_string());
    if !dbtools::valid_ident(&u) || !dbtools::valid_db_password(&p) {
        return bad_req("Invalid user, or password must be 8-64 chars without quotes/backslash/spaces.");
    }
    let u2 = u.clone();
    match tokio::task::spawn_blocking(move || dbtools::psql(None, &format!("ALTER USER {} WITH PASSWORD '{}'", u2, p), &[])).await {
        Ok(Ok(_)) => {
            state.db.log_audit("admin", "PG_PASSWORD", &u, "password changed");
            Json(json!({ "success": true })).into_response()
        }
        Ok(Err(e)) => bad_req(&e),
        Err(e) => bad_req(&e.to_string()),
    }
}

// ───────────── 예약 자동 백업 ─────────────

pub(crate) fn start_backup(state: Arc<AppState>, actor: &'static str) -> bool {
    if dbtools::BACKUP_RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return false;
    }
    tokio::spawn(async move {
        let st = state.clone();
        let rep = tokio::task::spawn_blocking(move || {
            let domains: Vec<String> = st.db.list_sites().unwrap_or_default().into_iter().map(|s| s.domain).collect();
            let keep: usize = st.db.get_setting("backup_keep", "7").parse().unwrap_or(7);
            let copy = |p: &str| st.db.vacuum_into(p).map_err(|e| e.to_string());
            dbtools::run_backup(&domains, &copy, keep)
        })
        .await
        .unwrap_or_else(|e| json!({ "ok": false, "error": e.to_string() }));
        dbtools::BACKUP_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        let ok = rep["ok"] == true;
        let _ = state.db.set_setting("backup_last_result", &rep.to_string());
        state.db.log_audit(
            actor,
            if ok { "BACKUP_DONE" } else { "BACKUP_FAILED" },
            rep["name"].as_str().unwrap_or("-"),
            &format!("files={} errors={}", rep["files"].as_array().map(|a| a.len()).unwrap_or(0), rep["errors"]),
        );
        if ok && state.db.get_setting("remote_backup_enabled", "0") == "1" && state.db.get_setting("remote_backup_auto", "0") == "1" {
            if let Some(dir_name) = rep["name"].as_str() {
                let cfg = load_remote_backup_cfg(&state.db);
                match pro::upload_backup_dir(&cfg, dir_name).await {
                    Ok(v) => state.db.log_audit(actor, "REMOTE_BACKUP", dir_name, &v.to_string()),
                    Err(e) => state.db.log_audit(actor, "REMOTE_BACKUP_ERR", dir_name, &e),
                }
            }
        }
        if !ok && state.db.get_setting("alert_enabled", "0") == "1" {
            let (w, t, c) = (
                state.db.get_setting("alert_webhook_url", ""),
                state.db.get_setting("alert_tg_token", ""),
                state.db.get_setting("alert_tg_chat", ""),
            );
            let host = System::host_name().unwrap_or_else(|| "server".into());
            let msg = format!("🚨 [CHost:{}] Backup failed: {}", host, rep["errors"]);
            let msg_clone = msg.clone();
            let mut res = tokio::task::spawn_blocking(move || ops::send_alert(&w, &t, &c, &msg_clone)).await.unwrap_or_default();
            let (ps, pf) = send_web_push_all(&state.db, "예약 백업 실패", &msg, "/#alerts").await;
            if ps + pf > 0 {
                res.push(format!("webpush:sent={}:failed={}", ps, pf));
            }
            let sent_ok = res.iter().any(|r| r.ends_with(":ok")) || ps > 0;
            let ch = if res.is_empty() { "none".to_string() } else { res.join(", ") };
            state.db.log_alert("backup", "예약 백업 실패", &msg, &ch, if sent_ok { "sent" } else { "failed" });
        }
    });
    true
}

fn spawn_backup_scheduler(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            if state.db.get_setting("backup_enabled", "0") != "1" {
                continue;
            }
            let now = local_now();
            let hour: u32 = state.db.get_setting("backup_hour", "3").parse().unwrap_or(3);
            let today = now.format(time::macros::format_description!("[year]-[month]-[day]")).unwrap_or_default();
            if now.hour() as u32 == hour && state.db.get_setting("backup_last_date", "") != today {
                let _ = state.db.set_setting("backup_last_date", &today);
                start_backup(state.clone(), "system");
            }
        }
    });
}

async fn handle_backup_settings_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let last: Value = serde_json::from_str(&state.db.get_setting("backup_last_result", "null")).unwrap_or(Value::Null);
    Json(json!({
        "success": true,
        "enabled": state.db.get_setting("backup_enabled", "0") == "1",
        "hour": state.db.get_setting("backup_hour", "3").parse::<u32>().unwrap_or(3),
        "keep": state.db.get_setting("backup_keep", "7").parse::<u32>().unwrap_or(7),
        "running": dbtools::BACKUP_RUNNING.load(std::sync::atomic::Ordering::SeqCst),
        "last": last,
        "dir": dbtools::BACKUP_ROOT
    }))
    .into_response()
}

#[derive(Deserialize)]
struct BackupSettingsReq {
    enabled: bool,
    hour: u32,
    keep: u32,
}

async fn handle_backup_settings_save(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<BackupSettingsReq>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if req.hour > 23 || req.keep == 0 || req.keep > 90 {
        return bad_req("Hour must be 0-23 and keep 1-90.");
    }
    let _ = state.db.set_setting("backup_enabled", if req.enabled { "1" } else { "0" });
    let _ = state.db.set_setting("backup_hour", &req.hour.to_string());
    let _ = state.db.set_setting("backup_keep", &req.keep.to_string());
    state.db.log_audit("admin", "BACKUP_SETTINGS", "backup", &format!("enabled={} hour={} keep={}", req.enabled, req.hour, req.keep));
    Json(json!({ "success": true })).into_response()
}

async fn handle_backup_run(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !cfg!(unix) {
        return bad_req("Unix only.");
    }
    let started = start_backup(state.clone(), "admin");
    Json(json!({ "success": started, "error": if started { Value::Null } else { json!("A backup is already running.") } })).into_response()
}

async fn handle_backup_list(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let list = tokio::task::spawn_blocking(dbtools::list_backups).await.unwrap_or_default();
    Json(json!({ "success": true, "running": dbtools::BACKUP_RUNNING.load(std::sync::atomic::Ordering::SeqCst), "backups": list })).into_response()
}

#[derive(Deserialize)]
struct BackupFileQuery {
    name: String,
    file: String,
}

async fn handle_backup_download(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(q): Query<BackupFileQuery>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !dbtools::valid_backup_name(&q.name) || !dbtools::valid_backup_file(&q.file) {
        return bad_req("Invalid backup file.");
    }
    let path = FsPath::new(dbtools::BACKUP_ROOT).join(&q.name).join(&q.file);
    let Ok(file) = tokio::fs::File::open(&path).await else {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    };
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    state.db.log_audit("admin", "BACKUP_DOWNLOAD", &q.name, &q.file);
    let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(file));
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}-{}\"", q.name, q.file)),
        ],
        body,
    )
        .into_response()
}

#[derive(Deserialize)]
struct BackupNameReq {
    name: String,
}

async fn handle_backup_delete(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<BackupNameReq>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !dbtools::valid_backup_name(&req.name) {
        return bad_req("Invalid backup name.");
    }
    match fs::remove_dir_all(FsPath::new(dbtools::BACKUP_ROOT).join(&req.name)) {
        Ok(()) => {
            state.db.log_audit("admin", "BACKUP_DELETE", &req.name, "deleted");
            Json(json!({ "success": true })).into_response()
        }
        Err(e) => bad_req(&e.to_string()),
    }
}

// ───────────── 파일 업로드 / 다운로드 / 압축 풀기 ─────────────

#[derive(Deserialize)]
struct UploadQuery {
    dir: String,
}

fn safe_upload_name(n: &str) -> Option<String> {
    let base = n.rsplit(|c| c == '/' || c == '\\').next()?.trim().to_string();
    if base.is_empty() || base == "." || base == ".." || base.len() > 200 || base.contains('\0') {
        return None;
    }
    Some(base)
}

fn is_allowed_panel_canon(canon: &FsPath) -> bool {
    const ALLOWED_ROOTS: [&str; 5] = [
        "/www/wwwroot",
        "/www/backup",
        "/var/log",
        "/etc/nginx",
        "/etc/caddy",
    ];
    ALLOWED_ROOTS.iter().any(|root| canon.starts_with(root))
}

fn resolve_safe_panel_path(raw: &str, allow_new_file: bool) -> Result<std::path::PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Invalid path.".into());
    }
    let p = FsPath::new(trimmed);
    let canon = if p.exists() {
        fs::canonicalize(p).map_err(|e| format!("Invalid path: {}", e))?
    } else if allow_new_file {
        let parent = p.parent().ok_or_else(|| "Invalid parent path.".to_string())?;
        let fname = p.file_name().ok_or_else(|| "Invalid file name.".to_string())?;
        let fname_s = fname.to_string_lossy();
        if fname_s == "." || fname_s == ".." {
            return Err("Invalid file name.".into());
        }
        let parent_canon = fs::canonicalize(parent).map_err(|e| format!("Parent folder not found: {}", e))?;
        parent_canon.join(fname)
    } else {
        return Err("Path does not exist.".into());
    };
    if !is_allowed_panel_canon(&canon) {
        return Err("Access denied: path outside allowed panel directories.".into());
    }
    Ok(canon)
}

fn resolve_safe_sqlite_path(raw: &str, allow_new_file: bool) -> Result<PathBuf, String> {
    let safe = resolve_safe_panel_path(raw, allow_new_file)?;
    let lower = safe.to_string_lossy().to_ascii_lowercase();
    if lower.starts_with("/var/lib/chost")
        || safe
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("chost.db"))
            .unwrap_or(false)
    {
        return Err("Access denied: panel system database cannot be opened here.".into());
    }
    Ok(safe)
}

async fn handle_file_upload(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<UploadQuery>,
    mut mp: axum::extract::Multipart,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let dir_raw = q.dir.trim().to_string();
    let dir_canon = match resolve_safe_panel_path(&dir_raw, false) {
        Ok(c) if c.is_dir() => c,
        Ok(_) => return bad_req("Target folder does not exist."),
        Err(e) => return bad_req(&e),
    };
    let dir = dir_canon.to_string_lossy().to_string();
    let mut saved: Vec<Value> = Vec::new();
    loop {
        let field = match mp.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => return bad_req(&format!("Upload failed: {}", e)),
        };
        let Some(name) = field.file_name().and_then(safe_upload_name) else {
            continue;
        };
        let path = FsPath::new(&dir).join(&name);
        let mut file = match tokio::fs::File::create(&path).await {
            Ok(f) => f,
            Err(e) => return bad_req(&format!("{}: {}", name, e)),
        };
        let mut field = field;
        let mut size: u64 = 0;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    size += chunk.len() as u64;
                    if let Err(e) = tokio::io::AsyncWriteExt::write_all(&mut file, &chunk).await {
                        return bad_req(&format!("{}: {}", name, e));
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tokio::fs::remove_file(&path).await;
                    return bad_req(&format!("{}: {}", name, e));
                }
            }
        }
        let _ = tokio::io::AsyncWriteExt::flush(&mut file).await;
        state.db.log_audit("admin", "FILE_UPLOAD", &path.to_string_lossy(), &format!("{} bytes", size));
        saved.push(json!({ "name": name, "size": size }));
    }
    if saved.is_empty() {
        return bad_req("No file received.");
    }
    Json(json!({ "success": true, "files": saved })).into_response()
}

async fn handle_file_download(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(q): Query<QueryPath>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let p = q.path.unwrap_or_default();
    let path = match resolve_safe_panel_path(&p, false) {
        Ok(c) if c.is_file() => c,
        _ => return (StatusCode::NOT_FOUND, "Not found").into_response(),
    };
    let Ok(file) = tokio::fs::File::open(&path).await else {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    };
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    let fname: String = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "download".into())
        .chars()
        .map(|c| if c == '"' || c.is_control() { '_' } else { c })
        .collect();
    state.db.log_audit("admin", "FILE_DOWNLOAD", p.trim(), &format!("{} bytes", len));
    let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(file));
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", fname)),
        ],
        body,
    )
        .into_response()
}

#[derive(Deserialize)]
struct ExtractReq {
    path: String,
}

fn validate_archive_entries(entries: &[String]) -> Result<(), String> {
    if entries.len() > 20_000 {
        return Err("Archive exceeds maximum 20,000 entries.".into());
    }
    for raw in entries {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.contains('\0') || entry.starts_with('/') || entry.starts_with('\\') {
            return Err(format!("Unsafe archive entry path blocked: {}", entry));
        }
        for comp in FsPath::new(entry).components() {
            match comp {
                std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => {
                    return Err(format!("Zip Slip path traversal blocked: {}", entry));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

async fn handle_file_extract(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<ExtractReq>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let p_raw = req.path.trim().to_string();
    let path = match resolve_safe_panel_path(&p_raw, false) {
        Ok(c) if c.is_file() => c,
        Ok(_) => return bad_req("File not found."),
        Err(e) => return bad_req(&e),
    };
    let p = path.to_string_lossy().to_string();
    let dir = path.parent().map(|d| d.to_string_lossy().to_string()).unwrap_or_else(|| "/www/wwwroot".into());
    let lower = p.to_lowercase();
    let out = tokio::task::spawn_blocking(move || -> std::io::Result<std::process::Output> {
        if lower.ends_with(".zip") {
            let vlist = Command::new("unzip").args(["-Z", &p]).output()?;
            if !vlist.status.success() {
                return Ok(vlist);
            }
            for line in String::from_utf8_lossy(&vlist.stdout).lines() {
                let t = line.trim_start();
                if t.starts_with('l') || t.starts_with('c') || t.starts_with('b') || t.starts_with('p') || t.starts_with('s') {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Symlinks or special files inside ZIP archive are blocked for security.",
                    ));
                }
            }
            let list = Command::new("unzip").args(["-Z1", &p]).output()?;
            if !list.status.success() {
                return Ok(list);
            }
            let entries: Vec<String> = String::from_utf8_lossy(&list.stdout).lines().map(|s| s.to_string()).collect();
            if let Err(e) = validate_archive_entries(&entries) {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, e));
            }
            Command::new("unzip").args(["-o", "-q", &p, "-d", &dir]).output()
        } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || lower.ends_with(".tar") {
            let flag_v = if lower.ends_with(".tar") { "-tvf" } else { "-tzvf" };
            let vlist = Command::new("tar").args([flag_v, &p]).output()?;
            if !vlist.status.success() {
                return Ok(vlist);
            }
            for line in String::from_utf8_lossy(&vlist.stdout).lines() {
                if line.starts_with('l')
                    || line.starts_with('h')
                    || line.starts_with('c')
                    || line.starts_with('b')
                    || line.starts_with('p')
                    || line.starts_with('s')
                    || line.starts_with('D')
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Symlinks/hardlinks/device files inside archive are blocked for security.",
                    ));
                }
            }
            let flag_l = if lower.ends_with(".tar") { "-tf" } else { "-tzf" };
            let plist = Command::new("tar").args([flag_l, &p]).output()?;
            if !plist.status.success() {
                return Ok(plist);
            }
            let entries: Vec<String> = String::from_utf8_lossy(&plist.stdout).lines().map(|s| s.to_string()).collect();
            if let Err(e) = validate_archive_entries(&entries) {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, e));
            }
            let flag_x = if lower.ends_with(".tar") { "-xf" } else { "-xzf" };
            Command::new("tar")
                .args(["--no-same-owner", "--no-absolute-names", flag_x, &p, "-C", &dir])
                .output()
        } else {
            Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Only .zip, .tar.gz, .tgz and .tar are supported."))
        }
    })
    .await;
    let p = path.to_string_lossy().to_string();
    let dir = path.parent().map(|d| d.to_string_lossy().to_string()).unwrap_or_else(|| "/www/wwwroot".into());
    match out {
        Ok(Ok(o)) if o.status.success() => {
            state.db.log_audit("admin", "FILE_EXTRACT", &p, &dir);
            Json(json!({ "success": true, "dir": dir })).into_response()
        }
        Ok(Ok(o)) => bad_req(String::from_utf8_lossy(&o.stderr).trim()),
        Ok(Err(e)) => bad_req(&e.to_string()),
        Err(e) => bad_req(&e.to_string()),
    }
}

// ───────────── 실시간 웹 터미널 (WebSocket + PTY) ─────────────

static TERM_SESSIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
const TERM_MAX_SESSIONS: usize = 5;

fn extract_authority(url_str: &str) -> Option<&str> {
    let rest = url_str
        .strip_prefix("https://")
        .or_else(|| url_str.strip_prefix("http://"))?;
    let auth = rest.split('/').next()?;
    if auth.is_empty() { None } else { Some(auth) }
}

fn same_origin(headers: &HeaderMap) -> bool {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        return !host.is_empty() && extract_authority(origin) == Some(host);
    }
    if let Some(referer) = headers.get(header::REFERER).and_then(|v| v.to_str().ok()) {
        return !host.is_empty() && extract_authority(referer) == Some(host);
    }
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        return sfs.eq_ignore_ascii_case("same-origin") || sfs.eq_ignore_ascii_case("none");
    }
    false
}

async fn handle_terminal_ws(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !same_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Cross-origin terminal connection refused.").into_response();
    }
    if TERM_SESSIONS.load(std::sync::atomic::Ordering::SeqCst) >= TERM_MAX_SESSIONS {
        return (StatusCode::TOO_MANY_REQUESTS, "Too many terminal sessions.").into_response();
    }
    ws.on_upgrade(move |socket| terminal_session(socket, state))
}

async fn terminal_session(socket: axum::extract::ws::WebSocket, state: Arc<AppState>) {
    use axum::extract::ws::Message;
    use futures_util::{SinkExt, StreamExt};
    use portable_pty::{native_pty_system, CommandBuilder, PtySize};
    use std::io::{Read, Write};

    TERM_SESSIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let (mut ws_tx, mut ws_rx) = socket.split();
    let pair = match native_pty_system().openpty(PtySize { rows: 30, cols: 120, pixel_width: 0, pixel_height: 0 }) {
        Ok(p) => p,
        Err(e) => {
            let _ = ws_tx.send(Message::Text(format!("PTY error: {}\r\n", e).into())).await;
            TERM_SESSIONS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            return;
        }
    };
    let mut cmd = if cfg!(windows) {
        CommandBuilder::new("cmd.exe")
    } else {
        let mut c = CommandBuilder::new(if FsPath::new("/bin/bash").exists() { "/bin/bash" } else { "/bin/sh" });
        c.arg("-l");
        c
    };
    cmd.env("TERM", "xterm-256color");
    cmd.env("LANG", "C.UTF-8");
    if cfg!(unix) {
        cmd.env("HOME", "/root");
        cmd.cwd("/root");
    }
    let mut child = match pair.slave.spawn_command(cmd) {
        Ok(c) => c,
        Err(e) => {
            let _ = ws_tx.send(Message::Text(format!("Shell error: {}\r\n", e).into())).await;
            TERM_SESSIONS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            return;
        }
    };
    drop(pair.slave);
    let master = pair.master;
    let mut reader = match master.try_clone_reader() {
        Ok(r) => r,
        Err(_) => {
            let _ = child.kill();
            TERM_SESSIONS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            return;
        }
    };
    let mut writer = match master.take_writer() {
        Ok(w) => w,
        Err(_) => {
            let _ = child.kill();
            TERM_SESSIONS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            return;
        }
    };
    state.db.log_audit("admin", "TERMINAL_OPEN", "pty", "interactive web terminal opened");
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    loop {
        tokio::select! {
            out = rx.recv() => {
                match out {
                    Some(data) => {
                        if ws_tx.send(Message::Binary(data.into())).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = ws_tx.send(Message::Text("\r\n[session ended]\r\n".to_string().into())).await;
                        break;
                    }
                }
            }
            msg = ws_rx.next() => {
                match msg {
                    Some(Ok(Message::Text(t))) => {
                        let v: Value = serde_json::from_str(t.as_str()).unwrap_or(Value::Null);
                        match v["t"].as_str() {
                            Some("i") => {
                                if let Some(d) = v["d"].as_str() {
                                    let _ = writer.write_all(d.as_bytes());
                                    let _ = writer.flush();
                                }
                            }
                            Some("r") => {
                                let cols = v["c"].as_u64().unwrap_or(120).clamp(20, 400) as u16;
                                let rows = v["r"].as_u64().unwrap_or(30).clamp(5, 200) as u16;
                                let _ = master.resize(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 });
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Binary(b))) => {
                        let _ = writer.write_all(&b);
                        let _ = writer.flush();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    TERM_SESSIONS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    state.db.log_audit("admin", "TERMINAL_CLOSE", "pty", "interactive web terminal closed");
}

pub(crate) fn run_storage_clean(days: u64, compress: bool) -> (usize, u64) {
    let cutoff = SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(days * 86400))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let scan_roots: Vec<&str> = if cfg!(unix) { vec!["/var/log", "/www/wwwlogs", "/tmp"] } else { vec![] };
    let mut cleaned_count: usize = 0;
    let mut freed_bytes: u64 = 0;
    for root in scan_roots {
        if !FsPath::new(root).exists() {
            continue;
        }
        for entry in WalkDir::new(root).max_depth(3).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            if is_protected_path(p) {
                continue;
            }
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !(name.ends_with(".log") || name.ends_with(".gz") || name.ends_with(".tmp")) {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if let Ok(modified) = meta.modified() {
                    if modified < cutoff {
                        let sz = meta.len();
                        if compress && name.ends_with(".log") {
                            if Command::new("gzip").args(["-f", &p.to_string_lossy()]).status().map(|s| s.success()).unwrap_or(false) {
                                cleaned_count += 1;
                                freed_bytes += sz / 2;
                            }
                        } else if fs::remove_file(p).is_ok() {
                            cleaned_count += 1;
                            freed_bytes += sz;
                        }
                    }
                }
            }
        }
    }
    (cleaned_count, freed_bytes)
}

const LOGROTATE_CONF: &str = "/etc/logrotate.d/chost-wwwlogs";

fn write_logrotate_conf(days: u64) -> Result<(), String> {
    let body = format!(
        "# managed by CHost\n/www/wwwlogs/*.log {{\n    daily\n    rotate {d}\n    maxage {d}\n    missingok\n    notifempty\n    compress\n    delaycompress\n    copytruncate\n    dateext\n}}\n",
        d = days
    );
    fs::write(LOGROTATE_CONF, body).map_err(|e| e.to_string())?;
    let out = Command::new("logrotate").args(["-d", LOGROTATE_CONF]).output();
    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).lines().filter(|l| l.contains("error")).collect::<Vec<_>>().join(" ")),
        Err(_) => Ok(()),
    }
}

fn run_log_policy(days: u64) -> String {
    let (n, freed) = run_storage_clean(days, true);
    let j = Command::new("journalctl")
        .args(["--vacuum-time", &format!("{}d", days)])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stderr).lines().last().unwrap_or("").to_string())
        .unwrap_or_default();
    format!("files={} freed_mb={:.1} journal: {}", n, freed as f64 / 1048576.0, j)
}

fn spawn_log_policy_scheduler(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            if state.db.get_setting("log_policy_enabled", "0") != "1" {
                continue;
            }
            let now = local_now();
            let today = now.format(time::macros::format_description!("[year]-[month]-[day]")).unwrap_or_default();
            if now.hour() as u32 == 4 && state.db.get_setting("log_policy_last_date", "") != today {
                let _ = state.db.set_setting("log_policy_last_date", &today);
                let days: u64 = state.db.get_setting("log_policy_days", "30").parse().unwrap_or(30);
                let res = tokio::task::spawn_blocking(move || run_log_policy(days)).await.unwrap_or_default();
                state.db.log_audit("system", "LOG_POLICY_RUN", "logs", &res);
            }
        }
    });
}

async fn handle_log_policy_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    Json(json!({
        "success": true,
        "enabled": state.db.get_setting("log_policy_enabled", "0") == "1",
        "days": state.db.get_setting("log_policy_days", "30").parse::<u64>().unwrap_or(30),
        "logrotate": FsPath::new(LOGROTATE_CONF).exists()
    }))
    .into_response()
}

#[derive(Deserialize)]
struct LogPolicyReq {
    enabled: bool,
    days: u64,
    #[serde(default)]
    run_now: bool,
}

async fn handle_log_policy_save(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<LogPolicyReq>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !(1..=365).contains(&req.days) {
        return bad_req("Days must be 1-365.");
    }
    if cfg!(unix) {
        if req.enabled {
            if let Err(e) = write_logrotate_conf(req.days) {
                let _ = fs::remove_file(LOGROTATE_CONF);
                return bad_req(&format!("logrotate config error: {}", e));
            }
        } else {
            let _ = fs::remove_file(LOGROTATE_CONF);
        }
    }
    let _ = state.db.set_setting("log_policy_enabled", if req.enabled { "1" } else { "0" });
    let _ = state.db.set_setting("log_policy_days", &req.days.to_string());
    state.db.log_audit("admin", "LOG_POLICY", "logs", &format!("enabled={} days={}", req.enabled, req.days));
    let mut result = Value::Null;
    if req.run_now && cfg!(unix) {
        let d = req.days;
        let res = tokio::task::spawn_blocking(move || run_log_policy(d)).await.unwrap_or_default();
        state.db.log_audit("admin", "LOG_POLICY_RUN", "logs", &res);
        result = json!(res);
    }
    Json(json!({ "success": true, "result": result })).into_response()
}

async fn handle_disk_top(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(q): Query<QueryPath>) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let path = q.path.unwrap_or_else(|| "/".to_string()).trim().to_string();
    if !path.starts_with('/') || !FsPath::new(&path).is_dir() {
        return bad_req("Folder not found.");
    }
    let p2 = path.clone();
    let out = tokio::task::spawn_blocking(move || Command::new("timeout").args(["90", "du", "-x", "-B1", "-d1", &p2]).output()).await;
    let stdout = match out {
        Ok(Ok(o)) => String::from_utf8_lossy(&o.stdout).to_string(),
        Ok(Err(e)) => return bad_req(&e.to_string()),
        Err(e) => return bad_req(&e.to_string()),
    };
    let base = path.trim_end_matches('/');
    let mut total: u64 = 0;
    let mut items: Vec<(u64, String)> = Vec::new();
    for line in stdout.lines() {
        let mut it = line.splitn(2, '\t');
        let (Some(sz), Some(p)) = (it.next(), it.next()) else { continue };
        let sz: u64 = sz.trim().parse().unwrap_or(0);
        let p = p.trim().to_string();
        if p.trim_end_matches('/') == base || (base.is_empty() && p == "/") {
            total = sz;
        } else {
            items.push((sz, p));
        }
    }
    items.sort_by(|a, b| b.0.cmp(&a.0));
    let list: Vec<Value> = items.into_iter().take(15).map(|(sz, p)| json!({ "path": p, "size": sz })).collect();
    Json(json!({ "success": true, "path": path, "total": total, "items": list })).into_response()
}


// ───────────── Pro Features (AI Doctor / Remote Backup / Multi-Server) ─────────────

async fn handle_site_diagnose(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let Ok(Some(site)) = state.db.get_site(id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response();
    };
    let domain = site.domain.clone();
    let stype = site.site_type.clone();
    let root = site.root_path.clone();
    let pport = site.proxy_port;
    let svc = app_service_name(&domain);
    let (logs, fw, lang, is_up) = tokio::task::spawn_blocking(move || {
        let is_up = pro::check_site_live_status(&domain, &stype, pport, &svc);
        let logs = pro::collect_site_diagnostics_logs(&domain, &stype, &svc);
        let det = engine::detect_project(FsPath::new(&root));
        let fw = det["framework"].as_str().unwrap_or("blank").to_string();
        let lang = det["language"].as_str().unwrap_or("static").to_string();
        (logs, fw, lang, is_up)
    })
    .await
    .unwrap_or_default();

    let provider = state.db.get_setting("ai_provider", "builtin");
    let api_key = state.db.get_setting("ai_api_key", "");
    let model = state.db.get_setting("ai_model", "");
    let diag = pro::ai_diagnose_with_status(&provider, &api_key, &model, &site.domain, &fw, &lang, &logs, is_up).await;
    state.db.log_audit("admin", "AI_DIAGNOSE", &site.domain, diag["mode"].as_str().unwrap_or("builtin"));
    Json(json!({ "success": true, "diagnosis": diag })).into_response()
}

#[derive(Deserialize)]
struct SiteDietCleanReq {
    items: Vec<String>,
}

async fn handle_site_diet_analyze(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let Ok(Some(site)) = state.db.get_site(id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response();
    };
    let root = site.root_path.clone();
    let res = tokio::task::spawn_blocking(move || pro::analyze_site_diet(&root))
        .await
        .unwrap_or_else(|_| json!({ "items": [], "total_human": "0 B", "cleanable_human": "0 B" }));
    Json(json!({ "success": true, "domain": site.domain, "analysis": res })).into_response()
}

async fn handle_site_diet_clean(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<SiteDietCleanReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let Ok(Some(site)) = state.db.get_site(id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response();
    };
    let root = site.root_path.clone();
    let items = req.items.clone();
    let res = tokio::task::spawn_blocking(move || pro::clean_site_diet(&root, &items))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(v) => {
            state.db.log_audit(
                "admin",
                "PRO_SITE_DIET",
                &site.domain,
                &format!("Freed {} ({} items)", v["freed_human"].as_str().unwrap_or("0 B"), v["cleaned_count"]),
            );
            Json(json!({ "success": true, "result": v })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": e }))).into_response(),
    }
}

const CHOST_PRO_PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAhIS3+VEb7mCbDl3iygwTZwTqqU2S21sLKWk6k2cIGzY=\n-----END PUBLIC KEY-----\n";

#[derive(Debug, Serialize, Deserialize)]
struct ProLicenseClaims {
    sub: String,
    tier: String,
    exp: usize,
}

#[derive(Deserialize)]
struct ProLicenseSaveReq {
    license_key: String,
}

fn verify_pro_license_key(raw: &str) -> Result<ProLicenseClaims, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("License key is empty.".to_string());
    }
    let token = trimmed.strip_prefix("CHOST-PRO-").unwrap_or(trimmed).trim();
    let key = DecodingKey::from_ed_pem(CHOST_PRO_PUB_PEM.as_bytes())
        .map_err(|e| format!("Invalid public key: {e}"))?;
    let mut val = Validation::new(Algorithm::EdDSA);
    val.validate_exp = true;
    decode::<ProLicenseClaims>(token, &key, &val)
        .map(|data| data.claims)
        .map_err(|e| format!("Invalid or expired Pro license: {e}"))
}

fn is_pro_active(state: &AppState) -> Option<ProLicenseClaims> {
    let raw = state.db.get_setting("pro_license_key", "");
    if raw.trim().is_empty() {
        return None;
    }
    verify_pro_license_key(&raw).ok()
}

fn pro_required_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "success": false,
            "pro_required": true,
            "error": "CHost Pro license required. Please activate your key or request one at https://forum.cmake.work"
        })),
    )
        .into_response()
}

async fn handle_pro_license_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let raw = state.db.get_setting("pro_license_key", "");
    if let Some(claims) = is_pro_active(&state) {
        let masked = if raw.len() > 20 {
            format!("{}...{}", &raw[..14], &raw[raw.len() - 6..])
        } else {
            "CHOST-PRO-***".to_string()
        };
        let exp_str = OffsetDateTime::from_unix_timestamp(claims.exp as i64)
            .ok()
            .and_then(|dt| dt.format(time::macros::format_description!("[year]-[month]-[day]")).ok())
            .unwrap_or_else(|| claims.exp.to_string());
        Json(json!({
            "success": true,
            "active": true,
            "holder": claims.sub,
            "tier": claims.tier,
            "expires_at": exp_str,
            "masked_key": masked,
        }))
        .into_response()
    } else {
        Json(json!({
            "success": true,
            "active": false,
            "holder": "",
            "tier": "free",
            "expires_at": "",
            "masked_key": "",
        }))
        .into_response()
    }
}

async fn handle_pro_license_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ProLicenseSaveReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let key = req.license_key.trim();
    if key.is_empty() {
        let _ = state.db.set_setting("pro_license_key", "");
        state.db.log_audit("admin", "PRO_LICENSE_CLEAR", "pro", "");
        return Json(json!({ "success": true, "active": false })).into_response();
    }
    match verify_pro_license_key(key) {
        Ok(claims) => {
            let _ = state.db.set_setting("pro_license_key", key);
            state
                .db
                .log_audit("admin", "PRO_LICENSE_ACTIVATE", &claims.sub, &claims.tier);
            let exp_str = OffsetDateTime::from_unix_timestamp(claims.exp as i64)
                .ok()
                .and_then(|dt| dt.format(time::macros::format_description!("[year]-[month]-[day]")).ok())
                .unwrap_or_else(|| claims.exp.to_string());
            Json(json!({
                "success": true,
                "active": true,
                "holder": claims.sub,
                "tier": claims.tier,
                "expires_at": exp_str,
            }))
            .into_response()
        }
        Err(e) => bad_req(&e),
    }
}

async fn handle_ai_settings_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let key = state.db.get_setting("ai_api_key", "");
    Json(json!({
        "success": true,
        "provider": state.db.get_setting("ai_provider", "builtin"),
        "model": state.db.get_setting("ai_model", ""),
        "has_key": !key.is_empty(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct AiSettingsReq {
    provider: String,
    #[serde(default)]
    api_key: String,
    #[serde(default)]
    model: String,
}

async fn handle_ai_settings_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AiSettingsReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let prov = req.provider.trim();
    if !matches!(prov, "builtin" | "openai" | "gemini") {
        return bad_req("Provider must be builtin, openai, or gemini.");
    }
    let _ = state.db.set_setting("ai_provider", prov);
    let _ = state.db.set_setting("ai_model", req.model.trim());
    if !req.api_key.trim().is_empty() {
        let _ = state.db.set_setting("ai_api_key", req.api_key.trim());
    } else if prov == "builtin" {
        let _ = state.db.set_setting("ai_api_key", "");
    }
    state.db.log_audit("admin", "AI_SETTINGS", prov, "");
    Json(json!({ "success": true })).into_response()
}

fn load_remote_backup_cfg(db: &Database) -> pro::RemoteBackupCfg {
    pro::RemoteBackupCfg {
        enabled: db.get_setting("remote_backup_enabled", "0") == "1",
        protocol: db.get_setting("remote_backup_protocol", "webdav"),
        endpoint: db.get_setting("remote_backup_endpoint", ""),
        bucket: db.get_setting("remote_backup_bucket", ""),
        region: db.get_setting("remote_backup_region", "us-east-1"),
        username: db.get_setting("remote_backup_user", ""),
        password: db.get_setting("remote_backup_pass", ""),
        prefix: db.get_setting("remote_backup_prefix", "chost"),
        auto_upload: db.get_setting("remote_backup_auto", "0") == "1",
    }
}

async fn handle_remote_backup_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let cfg = load_remote_backup_cfg(&state.db);
    Json(json!({
        "success": true,
        "enabled": cfg.enabled,
        "protocol": cfg.protocol,
        "endpoint": cfg.endpoint,
        "bucket": cfg.bucket,
        "region": cfg.region,
        "username": cfg.username,
        "has_password": !cfg.password.is_empty(),
        "prefix": cfg.prefix,
        "auto_upload": cfg.auto_upload,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RemoteBackupSaveReq {
    enabled: bool,
    protocol: String,
    endpoint: String,
    #[serde(default)]
    bucket: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    auto_upload: bool,
}

async fn handle_remote_backup_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RemoteBackupSaveReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let prev = load_remote_backup_cfg(&state.db);
    let pass = if req.password.trim().is_empty() { prev.password } else { req.password };
    let cfg = pro::RemoteBackupCfg {
        enabled: req.enabled,
        protocol: req.protocol.trim().to_string(),
        endpoint: req.endpoint.trim().to_string(),
        bucket: req.bucket.trim().to_string(),
        region: req.region.trim().to_string(),
        username: req.username.trim().to_string(),
        password: pass.clone(),
        prefix: req.prefix.trim().to_string(),
        auto_upload: req.auto_upload,
    };
    if let Err(e) = pro::validate_remote_cfg(&cfg) {
        return bad_req(&e);
    }
    let _ = state.db.set_setting("remote_backup_enabled", if cfg.enabled { "1" } else { "0" });
    let _ = state.db.set_setting("remote_backup_protocol", &cfg.protocol);
    let _ = state.db.set_setting("remote_backup_endpoint", &cfg.endpoint);
    let _ = state.db.set_setting("remote_backup_bucket", &cfg.bucket);
    let _ = state.db.set_setting("remote_backup_region", &cfg.region);
    let _ = state.db.set_setting("remote_backup_user", &cfg.username);
    let _ = state.db.set_setting("remote_backup_pass", &pass);
    let _ = state.db.set_setting("remote_backup_prefix", &cfg.prefix);
    let _ = state.db.set_setting("remote_backup_auto", if cfg.auto_upload { "1" } else { "0" });
    state.db.log_audit("admin", "REMOTE_BACKUP_CFG", &cfg.protocol, &cfg.endpoint);
    Json(json!({ "success": true })).into_response()
}

async fn handle_remote_backup_test(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let cfg = load_remote_backup_cfg(&state.db);
    match pro::test_remote_backup(&cfg).await {
        Ok(msg) => Json(json!({ "success": true, "message": msg })).into_response(),
        Err(e) => bad_req(&e),
    }
}

#[derive(Deserialize, Default)]
struct RemoteSyncReq {
    #[serde(default)]
    name: String,
}

async fn handle_remote_backup_sync(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<RemoteSyncReq>>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let cfg = load_remote_backup_cfg(&state.db);
    let req_name = body.map(|b| b.0.name).unwrap_or_default();
    let dir_name = if !req_name.trim().is_empty() {
        if !dbtools::valid_backup_name(req_name.trim()) {
            return bad_req("Invalid backup name.");
        }
        req_name.trim().to_string()
    } else {
        let list = tokio::task::spawn_blocking(dbtools::list_backups).await.unwrap_or_default();
        let Some(first) = list.first().and_then(|v| v["name"].as_str()) else {
            return bad_req("No local backups found.");
        };
        first.to_string()
    };
    match pro::upload_backup_dir(&cfg, &dir_name).await {
        Ok(rep) => {
            state.db.log_audit("admin", "REMOTE_BACKUP_SYNC", &dir_name, &rep.to_string());
            Json(json!({ "success": rep["ok"] == true, "name": dir_name, "report": rep })).into_response()
        }
        Err(e) => bad_req(&e),
    }
}

fn load_nodes(db: &Database) -> Vec<pro::NodeEntry> {
    let raw = db.get_setting("pro_nodes", "[]");
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_nodes(db: &Database, nodes: &[pro::NodeEntry]) {
    if let Ok(s) = serde_json::to_string(nodes) {
        let _ = db.set_setting("pro_nodes", &s);
    }
}

async fn handle_nodes_list(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let list: Vec<Value> = load_nodes(&state.db)
        .into_iter()
        .map(|n| json!({ "id": n.id, "name": n.name, "url": n.url, "entry_path": n.entry_path }))
        .collect();
    Json(json!({ "success": true, "nodes": list })).into_response()
}

#[derive(Deserialize)]
struct NodeAddReq {
    name: String,
    url: String,
    password: String,
    #[serde(default)]
    entry_path: String,
}

async fn handle_nodes_add(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<NodeAddReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let name = req.name.trim();
    let url = req.url.trim().trim_end_matches('/');
    if name.is_empty() || name.len() > 60 {
        return bad_req("Node name is required.");
    }
    if !pro::valid_node_url(url) {
        return bad_req("Valid http(s):// URL is required.");
    }
    if req.password.is_empty() {
        return bad_req("Panel password is required.");
    }
    let node = pro::NodeEntry {
        id: uuid::Uuid::new_v4().to_string()[..8].to_string(),
        name: name.to_string(),
        url: url.to_string(),
        password: req.password,
        entry_path: req.entry_path.trim().to_string(),
    };
    let status = pro::fetch_node_status(&node).await;
    let mut nodes = load_nodes(&state.db);
    nodes.push(node.clone());
    save_nodes(&state.db, &nodes);
    state.db.log_audit("admin", "NODE_ADD", &node.name, &node.url);
    Json(json!({
        "success": true,
        "node": { "id": node.id, "name": node.name, "url": node.url, "entry_path": node.entry_path },
        "status": status
    }))
    .into_response()
}

async fn handle_nodes_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let mut nodes = load_nodes(&state.db);
    let before = nodes.len();
    nodes.retain(|n| n.id != id);
    if nodes.len() == before {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response();
    }
    save_nodes(&state.db, &nodes);
    state.db.log_audit("admin", "NODE_DELETE", &id, "");
    Json(json!({ "success": true })).into_response()
}

async fn handle_node_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if is_pro_active(&state).is_none() {
        return pro_required_response();
    }
    let nodes = load_nodes(&state.db);
    let Some(node) = nodes.into_iter().find(|n| n.id == id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response();
    };
    let status = pro::fetch_node_status(&node).await;
    Json(json!({ "success": true, "id": id, "status": status })).into_response()
}

async fn handle_site_health(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let Ok(Some(site)) = state.db.get_site(id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response();
    };
    if site.site_type != "proxy" {
        return Json(json!({ "success": true, "applicable": false })).into_response();
    }
    let svc = app_service_name(&site.domain);
    let service = if cfg!(unix) {
        Command::new("systemctl")
            .args(["is-active", &svc])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let (port, host) = (site.proxy_port, site.domain.clone());
    let code = tokio::task::spawn_blocking(move || engine::probe_http(port, &host))
        .await
        .ok()
        .flatten();
    let is_building = if code.is_none() && cfg!(unix) && !site.root_path.is_empty() {
        Command::new("pgrep")
            .args(["-f", &site.root_path])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    } else {
        false
    };
    let status = match (code, service.as_str(), is_building) {
        (Some(c), _, _) if c < 500 => "healthy",
        (Some(_), _, _) => "error",
        (None, _, true) => "building",
        (None, "active", _) | (None, "activating", _) => "starting",
        _ => "down",
    };
    Json(json!({
        "success": true,
        "applicable": true,
        "status": status,
        "http_status": code,
        "service": service,
        "port": port
    }))
    .into_response()
}

async fn handle_switch_site_php(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<SwitchPhpReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let ver = req.php_version.trim();
    if !ops::valid_php_version(ver) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "Invalid PHP version." })),
        )
            .into_response();
    }
    if cfg!(unix) {
        let sock = format!("/run/php/php{}-fpm.sock", ver);
        let bin = format!("/usr/bin/php{}", ver);
        let svc_active = Command::new("systemctl")
            .args(["is-active", &format!("php{}-fpm", ver)])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
            .unwrap_or(false);
        if !FsPath::new(&sock).exists() && !svc_active {
            let err_msg = if FsPath::new(&bin).exists() {
                format!("PHP {} FPM service is not running. Please check [Runtime Store].", ver)
            } else {
                format!("PHP {} is not installed. Please install it from [Runtime Store] first.", ver)
            };
            return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": err_msg }))).into_response();
        }
    }
    if let Ok(Some(site)) = state.db.get_site(id) {
        if cfg!(unix) {
            let ws = detect_active_webserver();
            let conf_path = if ws == "apache2" {
                format!("/etc/apache2/sites-available/{}.conf", site.domain)
            } else {
                format!("/etc/nginx/sites-available/{}.conf", site.domain)
            };
            if let Ok(txt) = fs::read_to_string(&conf_path) {
                let mut updated = txt;
                for v in ["7.4", "8.0", "8.1", "8.2", "8.3", "8.4"] {
                    updated = updated.replace(&format!("php{}-fpm.sock", v), &format!("php{}-fpm.sock", ver));
                }
                let _ = fs::write(&conf_path, updated);
                let _ = reload_active_webserver(ws);
            }
        }
    }
    let _ = state.db.update_site_php(id, ver);
    state.db.log_audit(
        "admin",
        "SWITCH_PHP",
        &format!("site:{}", id),
        &format!("php={}", ver),
    );
    Json(json!({ "success": true })).into_response()
}

async fn handle_issue_ssl(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let sites = state.db.list_sites().unwrap_or_default();
    let Some(site) = sites.into_iter().find(|s| s.id == id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response();
    };
    let issued_domains = collect_site_ssl_domains(&site.domain);
    if cfg!(unix) {
        if let Err(err) = run_certbot_auto(&site.domain) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "success": false, "error": err })),
            )
                .into_response();
        }
    }
    let _ = state.db.update_site_ssl(id, true);
    state.db.log_audit(
        "admin",
        "ISSUE_SSL",
        &site.domain,
        &format!("SSL enabled ({})", issued_domains.join(", ")),
    );
    Json(json!({ "success": true, "domains": issued_domains })).into_response()
}

#[derive(Deserialize, Default)]
struct DeleteSiteQuery {
    del_ftp: Option<bool>,
    del_db: Option<bool>,
    del_files: Option<bool>,
}

async fn handle_delete_site(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(q): Query<DeleteSiteQuery>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let site = state.db.get_site(id).ok().flatten();
    if let Some(ref s) = site {
        if cfg!(unix) {
            let _ = fs::remove_file(format!("/etc/nginx/sites-enabled/{}.conf", s.domain));
            let _ = fs::remove_file(format!("/etc/nginx/sites-available/{}.conf", s.domain));
            let _ = Command::new("a2dissite").arg(format!("{}.conf", s.domain)).output();
            let _ = Command::new("a2dissite").arg(format!("{}-le-ssl.conf", s.domain)).output();
            let _ = fs::remove_file(format!("/etc/apache2/sites-available/{}.conf", s.domain));
            let _ = fs::remove_file(format!("/etc/apache2/sites-available/{}-le-ssl.conf", s.domain));
            let _ = reload_active_webserver(detect_active_webserver());

            // 이 사이트 전용 Let's Encrypt 인증서도 정리 (남겨두면 갱신 실패 알림의 원인이 됨)
            if s.ssl_enabled
                && !s.domain.contains('/')
                && !s.domain.contains("..")
                && FsPath::new(&format!("/etc/letsencrypt/live/{}", s.domain)).exists()
            {
                let _ = Command::new("certbot")
                    .args(["delete", "--cert-name", &s.domain, "--non-interactive"])
                    .output();
            }

            let app_svc = app_service_name(&s.domain);
            let app_unit = format!("/etc/systemd/system/{}", app_svc);
            if FsPath::new(&app_unit).exists() {
                let _ = Command::new("systemctl").args(["disable", "--now", &app_svc]).output();
                let _ = fs::remove_file(&app_unit);
                let _ = Command::new("systemctl").arg("daemon-reload").output();
            }

            if q.del_ftp.unwrap_or(false) {
                let safe_fu = sanitize_ident(Some(&s.ftp_user), 24);
                if !safe_fu.is_empty() {
                    let _ = Command::new("userdel").arg(&safe_fu).output();
                }
            }
            if q.del_db.unwrap_or(false) {
                let safe_dn = sanitize_ident(Some(&s.db_name), 32);
                let safe_du = sanitize_ident(Some(&s.db_user), 24);
                if !safe_dn.is_empty() || !safe_du.is_empty() {
                    let mut sql = String::new();
                    if !safe_dn.is_empty() {
                        sql.push_str(&format!("DROP DATABASE IF EXISTS `{}`; ", safe_dn));
                    }
                    if !safe_du.is_empty() {
                        sql.push_str(&format!("DROP USER IF EXISTS '{}'@'localhost'; ", safe_du));
                    }
                    sql.push_str("FLUSH PRIVILEGES;");
                    let _ = Command::new("mysql").args(["-e", &sql]).output();
                }
            }
            if q.del_files.unwrap_or(false) && s.root_path.starts_with("/www/wwwroot/") && s.root_path.len() > 14 {
                let _ = fs::remove_dir_all(&s.root_path);
            }
        }
        state.db.log_audit(
            "admin",
            "DELETE_SITE",
            &s.domain,
            &format!(
                "ftp={}, db={}, files={}",
                q.del_ftp.unwrap_or(false),
                q.del_db.unwrap_or(false),
                q.del_files.unwrap_or(false)
            ),
        );
    }
    let _ = state.db.delete_site(id);
    Json(json!({ "success": true })).into_response()
}

fn cmd_exists(bin: &str) -> bool {
    if !cfg!(unix) {
        return false;
    }
    Command::new("sh")
        .args([
            "-c",
            &format!(
                "export PATH=\"/root/.cargo/bin:$HOME/.cargo/bin:/usr/local/cargo/bin:$PATH\"; command -v {} >/dev/null 2>&1",
                bin
            ),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

async fn handle_runtimes_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let setup_completed = state.db.get_setting("setup_completed", "0") == "1";
    let nginx_active = service_is_active("nginx");
    let apache_active = service_is_active("apache2");
    let items = json!([
        { "id": "nginx", "name": "Nginx", "category": "web", "desc": "High-performance web server & reverse proxy", "installed": nginx_active, "binary_present": cmd_exists("nginx"), "active": nginx_active },
        { "id": "apache2", "name": "Apache2", "category": "web", "desc": "Classic web server with .htaccess support", "installed": apache_active, "binary_present": cmd_exists("apache2"), "active": apache_active },
        { "id": "mariadb", "name": "MariaDB (MySQL)", "category": "db", "desc": "MySQL-compatible relational database", "installed": cmd_exists("mariadb") || cmd_exists("mysql") },
        { "id": "certbot", "name": "Certbot (SSL)", "category": "web", "desc": "Automated free HTTPS via Let's Encrypt", "installed": cmd_exists("certbot") },
        { "id": "postgresql", "name": "PostgreSQL", "category": "db", "desc": "Advanced open-source relational database", "installed": FsPath::new("/usr/lib/postgresql").exists() },
        { "id": "php8.4", "name": "PHP 8.4", "category": "lang", "desc": "Latest PHP for modern frameworks", "installed": FsPath::new("/usr/sbin/php-fpm8.4").exists() || cmd_exists("php8.4") },
        { "id": "php8.3", "name": "PHP 8.3", "category": "lang", "desc": "Modern PHP-FPM runtime (Recommended for CBoard/WordPress)", "installed": FsPath::new("/usr/sbin/php-fpm8.3").exists() || cmd_exists("php8.3") },
        { "id": "php8.2", "name": "PHP 8.2", "category": "lang", "desc": "Stable PHP-FPM runtime", "installed": FsPath::new("/usr/sbin/php-fpm8.2").exists() || cmd_exists("php8.2") },
        { "id": "php8.1", "name": "PHP 8.1", "category": "lang", "desc": "Legacy-compatible PHP runtime", "installed": FsPath::new("/usr/sbin/php-fpm8.1").exists() || cmd_exists("php8.1") },
        { "id": "php7.4", "name": "PHP 7.4", "category": "lang", "desc": "Legacy Gnuboard5 / older PHP compatibility", "installed": FsPath::new("/usr/sbin/php-fpm7.4").exists() || cmd_exists("php7.4") },
        { "id": "python3", "name": "Python 3 (pip/venv)", "category": "lang", "desc": "FastAPI / Django / Flask runtime", "installed": cmd_exists("python3") && cmd_exists("pip3") },
        { "id": "node", "name": "Node.js 22 LTS", "category": "lang", "desc": "Next.js / Express / React runtime", "installed": cmd_exists("node") },
        { "id": "rust", "name": "Rust (cargo)", "category": "lang", "desc": "CRust / high-speed systems web runtime", "installed": FsPath::new("/root/.cargo/bin/cargo").exists() || cmd_exists("cargo") },
        { "id": "java", "name": "OpenJDK 21 LTS", "category": "lang", "desc": "Spring Boot / Java runtime", "installed": cmd_exists("java") }
    ]);
    Json(json!({
        "success": true,
        "setup_completed": setup_completed,
        "running": state.install_running.load(Ordering::SeqCst),
        "items": items
    }))
    .into_response()
}

async fn handle_runtimes_log(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let log_path = state.data_dir.join("install.log");
    let log = fs::read_to_string(&log_path).unwrap_or_default();
    Json(json!({
        "success": true,
        "running": state.install_running.load(Ordering::SeqCst),
        "log": log
    }))
    .into_response()
}

async fn handle_runtimes_skip_setup(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let _ = state.db.set_setting("setup_completed", "1");
    Json(json!({ "success": true })).into_response()
}

async fn handle_runtimes_install(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<InstallRuntimesReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if req.items.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "Please select at least one package to install." })),
        )
            .into_response();
    }
    if state.install_running.swap(true, Ordering::SeqCst) {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "success": false, "error": "Package installation is already in progress." })),
        )
            .into_response();
    }

    let items = req.items.clone();
    let log_path = state.data_dir.join("install.log");
    let _ = fs::write(&log_path, format!("=== CHost Runtime Installer Started ({}) ===\nSelected: {}\n\n", OffsetDateTime::now_utc().format(time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]")).unwrap_or_default(), items.join(", ")));
    state.db.log_audit("admin", "RUNTIME_INSTALL", "runtimes", &items.join(","));

    let st = state.clone();
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let append = |msg: &str| {
            if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&log_path) {
                let _ = writeln!(f, "{}", msg);
            }
        };

        if cfg!(unix) {
            let run_step = |label: &str, cmd: &str| {
                append(&format!("\n>>> Installing [{}]...", label));
                let safe_cmd = cmd.replace("apt-get ", "apt-get -o DPkg::Lock::Timeout=180 ");
                match Command::new("bash").args(["-c", &safe_cmd]).output() {
                    Ok(o) => {
                        let out = String::from_utf8_lossy(&o.stdout);
                        let err = String::from_utf8_lossy(&o.stderr);
                        let tail_out: Vec<&str> = out.lines().rev().take(12).collect();
                        for l in tail_out.into_iter().rev() {
                            append(l);
                        }
                        if !o.status.success() {
                            let tail_err: Vec<&str> = err.lines().rev().take(12).collect();
                            for l in tail_err.into_iter().rev() {
                                append(&format!("[ERR] {}", l));
                            }
                            append(&format!(">>> [{}] failed (code: {:?})", label, o.status.code()));
                        } else {
                            append(&format!(">>> [{}] completed!", label));
                        }
                    }
                    Err(e) => append(&format!(">>> [{}] execution error: {}", label, e)),
                }
            };

            run_step("APT Update", "DEBIAN_FRONTEND=noninteractive apt-get update -y");

            let need_php_ppa = items.iter().any(|x| x.starts_with("php"));
            if need_php_ppa {
                run_step(
                    "PHP PPA (ondrej/php)",
                    "DEBIAN_FRONTEND=noninteractive apt-get install -y software-properties-common ca-certificates && (grep -rq 'ondrej/php' /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null || LC_ALL=C.UTF-8 add-apt-repository -y ppa:ondrej/php) && apt-get update -y",
                );
            }

            for item in &items {
                match item.as_str() {
                    "nginx" => run_step("Nginx (80/443)", "systemctl disable --now apache2 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get install -y nginx && systemctl enable --now nginx"),
                    "apache2" => run_step("Apache2 (80/443)", "systemctl disable --now nginx 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get install -y apache2 && a2enmod rewrite proxy proxy_http proxy_fcgi setenvif ssl && systemctl enable --now apache2"),
                    "mariadb" => run_step("MariaDB", "DEBIAN_FRONTEND=noninteractive apt-get install -y mariadb-server && systemctl enable --now mariadb"),
                    "postgresql" => run_step("PostgreSQL", "DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql && systemctl enable --now postgresql"),
                    "certbot" => {
                        let use_apache = items.iter().any(|x| x == "apache2")
                            || (!items.iter().any(|x| x == "nginx") && detect_active_webserver() == "apache2");
                        let plugin_pkg = if use_apache { "python3-certbot-apache" } else { "python3-certbot-nginx" };
                        let cmd = format!("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot {}", plugin_pkg);
                        run_step("Certbot", &cmd);
                    }
                    "php8.3" => run_step("PHP 8.3", "DEBIAN_FRONTEND=noninteractive apt-get install -y php8.3-fpm php8.3-mysql php8.3-mbstring php8.3-xml php8.3-curl php8.3-zip php8.3-gd && systemctl enable --now php8.3-fpm && (systemctl is-enabled --quiet nginx 2>/dev/null && systemctl disable --now apache2 2>/dev/null || true)"),
                    "php8.4" => run_step("PHP 8.4", "DEBIAN_FRONTEND=noninteractive apt-get install -y php8.4-fpm php8.4-mysql php8.4-mbstring php8.4-xml php8.4-curl php8.4-zip php8.4-gd && systemctl enable --now php8.4-fpm && (systemctl is-enabled --quiet nginx 2>/dev/null && systemctl disable --now apache2 2>/dev/null || true)"),
                    "php8.1" => run_step("PHP 8.1", "DEBIAN_FRONTEND=noninteractive apt-get install -y php8.1-fpm php8.1-mysql php8.1-mbstring php8.1-xml php8.1-curl php8.1-zip php8.1-gd && systemctl enable --now php8.1-fpm && (systemctl is-enabled --quiet nginx 2>/dev/null && systemctl disable --now apache2 2>/dev/null || true)"),
                    "php8.2" => run_step("PHP 8.2", "DEBIAN_FRONTEND=noninteractive apt-get install -y php8.2-fpm php8.2-mysql php8.2-mbstring php8.2-xml php8.2-curl php8.2-zip php8.2-gd && systemctl enable --now php8.2-fpm && (systemctl is-enabled --quiet nginx 2>/dev/null && systemctl disable --now apache2 2>/dev/null || true)"),
                    "php7.4" => run_step("PHP 7.4", "DEBIAN_FRONTEND=noninteractive apt-get install -y php7.4-fpm php7.4-mysql php7.4-mbstring php7.4-xml php7.4-curl php7.4-zip php7.4-gd && systemctl enable --now php7.4-fpm && (systemctl is-enabled --quiet nginx 2>/dev/null && systemctl disable --now apache2 2>/dev/null || true)"),
                    "python3" => run_step("Python 3", "DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-pip python3-venv"),
                    "node" => run_step("Node.js 22 LTS", "curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && DEBIAN_FRONTEND=noninteractive apt-get install -y nodejs"),
                    "rust" => run_step("Rust", "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y"),
                    "java" => run_step("OpenJDK 21", "DEBIAN_FRONTEND=noninteractive apt-get install -y openjdk-21-jdk"),
                    _ => {}
                }
            }
            if items.iter().any(|x| x == "nginx" || x == "apache2") {
                append("\n>>> Migrating existing site configs to the new web server...");
                let rep = migrate_sites_to_active_webserver(&st.db);
                append(&format!(">>> Migration result: {}", rep));
            }
            append("\n=== All selected package installations finished ===");
        } else {
            append("Non-Unix environment: simulated install complete.");
        }

        let _ = st.db.set_setting("setup_completed", "1");
        st.install_running.store(false, Ordering::SeqCst);
    });

    Json(json!({ "success": true, "started": true })).into_response()
}


async fn handle_runtimes_uninstall(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UninstallRuntimeReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let target = req.id.trim();
    if target.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "Invalid package ID to uninstall." })),
        )
            .into_response();
    }

    if state.install_running.swap(true, Ordering::SeqCst) {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "success": false, "error": "Another package install/uninstall task is already in progress." })),
        )
            .into_response();
    }

    // Dependency check for PHP
    if target.starts_with("php") {
        let ver = target.trim_start_matches("php");
        if let Ok(sites) = state.db.list_sites() {
            let in_use: Vec<String> = sites
                .into_iter()
                .filter(|s| s.site_type == "php" && (s.php_version == ver || s.php_version == target))
                .map(|s| s.domain)
                .collect();
            if !in_use.is_empty() && !req.force.unwrap_or(false) {
                state.install_running.store(false, Ordering::SeqCst);
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "success": false,
                        "error": format!(
                            "Site [{}] is currently using {}. Change its PHP version in site settings first.",
                            in_use.join(", "),
                            target
                        )
                    })),
                )
                    .into_response();
            }
        }
    }

    // Dependency check for Web Server
    let nginx_act = service_is_active("nginx");
    let apache_act = service_is_active("apache2");
    if (target == "nginx" && nginx_act && !apache_act) || (target == "apache2" && apache_act && !nginx_act) {
        if !req.force.unwrap_or(false) {
            state.install_running.store(false, Ordering::SeqCst);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "success": false,
                    "error": "This is the only active web server. Start another web server first or force confirm."
                })),
            )
                .into_response();
        }
    }

    let log_path = state.data_dir.join("install.log");
    let _ = fs::write(
        &log_path,
        format!(
            "=== CHost Runtime Uninstaller Started ({}) ===\nTarget: {}\n\n",
            OffsetDateTime::now_utc().format(time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]")).unwrap_or_default(),
            target
        ),
    );
    state.db.log_audit("admin", "RUNTIME_UNINSTALL", "runtimes", target);

    let st = state.clone();
    let pkg_id = target.to_string();
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let append = |msg: &str| {
            if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&log_path) {
                let _ = writeln!(f, "{}", msg);
            }
        };

        if cfg!(unix) {
            let run_step = |label: &str, cmd: &str| {
                append(&format!("\n>>> Uninstalling [{}]...", label));
                match Command::new("bash").args(["-c", cmd]).output() {
                    Ok(o) => {
                        let out = String::from_utf8_lossy(&o.stdout);
                        let err = String::from_utf8_lossy(&o.stderr);
                        let tail_out: Vec<&str> = out.lines().rev().take(10).collect();
                        for l in tail_out.into_iter().rev() {
                            append(l);
                        }
                        if !o.status.success() {
                            let tail_err: Vec<&str> = err.lines().rev().take(10).collect();
                            for l in tail_err.into_iter().rev() {
                                append(&format!("[ERR] {}", l));
                            }
                            append(&format!(">>> [{}] failed (code: {:?})", label, o.status.code()));
                        } else {
                            append(&format!(">>> [{}] uninstalled!", label));
                        }
                    }
                    Err(e) => append(&format!(">>> [{}] execution error: {}", label, e)),
                }
            };

            match pkg_id.as_str() {
                "nginx" => run_step("Nginx", "systemctl stop nginx 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get remove -y nginx nginx-common nginx-core && apt-get autoremove -y"),
                "apache2" => run_step("Apache2", "systemctl stop apache2 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get remove -y apache2 apache2-bin && apt-get autoremove -y"),
                "mariadb" => run_step("MariaDB", "systemctl stop mariadb 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get remove -y mariadb-server mariadb-client && apt-get autoremove -y"),
                "postgresql" => run_step("PostgreSQL", "systemctl stop postgresql 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get remove -y postgresql && apt-get autoremove -y"),
                "certbot" => run_step("Certbot", "DEBIAN_FRONTEND=noninteractive apt-get remove -y certbot python3-certbot-nginx python3-certbot-apache && apt-get autoremove -y"),
                "php8.4" => run_step("PHP 8.4", "systemctl stop php8.4-fpm 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get remove -y php8.4-fpm php8.4-mysql php8.4-mbstring php8.4-xml php8.4-curl php8.4-zip php8.4-gd && apt-get autoremove -y"),
                "php8.3" => run_step("PHP 8.3", "systemctl stop php8.3-fpm 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get remove -y php8.3-fpm php8.3-mysql php8.3-mbstring php8.3-xml php8.3-curl php8.3-zip php8.3-gd && apt-get autoremove -y"),
                "php8.2" => run_step("PHP 8.2", "systemctl stop php8.2-fpm 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get remove -y php8.2-fpm php8.2-mysql php8.2-mbstring php8.2-xml php8.2-curl php8.2-zip php8.2-gd && apt-get autoremove -y"),
                "php8.1" => run_step("PHP 8.1", "systemctl stop php8.1-fpm 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get remove -y php8.1-fpm php8.1-mysql php8.1-mbstring php8.1-xml php8.1-curl php8.1-zip php8.1-gd && apt-get autoremove -y"),
                "php7.4" => run_step("PHP 7.4", "systemctl stop php7.4-fpm 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get remove -y php7.4-fpm php7.4-mysql php7.4-mbstring php7.4-xml php7.4-curl php7.4-zip php7.4-gd && apt-get autoremove -y"),
                "python3" => run_step("Python 3 Modules", "DEBIAN_FRONTEND=noninteractive apt-get remove -y python3-pip python3-venv && apt-get autoremove -y"),
                "node" => run_step("Node.js", "DEBIAN_FRONTEND=noninteractive apt-get remove -y nodejs && rm -f /etc/apt/sources.list.d/nodesource.list && apt-get autoremove -y"),
                "rust" => run_step("Rust", "rustup self uninstall -y 2>/dev/null || rm -rf /root/.cargo /root/.rustup"),
                "java" => run_step("OpenJDK 21", "DEBIAN_FRONTEND=noninteractive apt-get remove -y openjdk-21-jdk openjdk-21-jre-headless && apt-get autoremove -y"),
                _ => append(&format!(">>> Unknown package ID: {}", pkg_id)),
            }
            append("\n=== Package uninstallation finished ===");
        } else {
            append("Non-Unix environment: simulated uninstall complete.");
        }
        st.install_running.store(false, Ordering::SeqCst);
    });

    Json(json!({ "success": true, "started": true })).into_response()
}

async fn handle_php_versions(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let versions = ["7.4", "8.1", "8.2", "8.3", "8.4"];
    let items: Vec<Value> = versions
        .iter()
        .map(|v| {
            let sock = format!("/run/php/php{}-fpm.sock", v);
            let bin = format!("/usr/bin/php{}", v);
            let installed = FsPath::new(&sock).exists() || FsPath::new(&bin).exists();
            json!({ "version": v, "installed": installed })
        })
        .collect();
    Json(json!({ "success": true, "versions": items })).into_response()
}

async fn handle_list_apps(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let apps = state.db.list_apps().unwrap_or_default();
    Json(json!({ "success": true, "apps": apps })).into_response()
}

async fn handle_create_app(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateAppReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    match state.db.create_app(
        req.name.trim(),
        req.language.trim(),
        req.work_dir.trim(),
        req.exec_cmd.trim(),
        req.port.unwrap_or(0),
        req.description.as_deref().unwrap_or("").trim(),
    ) {
        Ok(id) => {
            state
                .db
                .log_audit("admin", "CREATE_APP", req.name.trim(), req.language.trim());
            Json(json!({ "success": true, "id": id })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_app_action(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<AppActionReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let new_status = match req.action.as_str() {
        "start" | "restart" => "running",
        "stop" => "stopped",
        _ => "stopped",
    };
    let _ = state.db.update_app_status(id, new_status);
    state.db.log_audit(
        "admin",
        "APP_ACTION",
        &format!("app:{}", id),
        &req.action,
    );
    Json(json!({ "success": true, "status": new_status })).into_response()
}

async fn handle_delete_app(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let _ = state.db.delete_app(id);
    Json(json!({ "success": true })).into_response()
}

async fn handle_sqlite_files(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    let www = PathBuf::from("/www/wwwroot");
    if www.exists() {
        roots.push(www);
    }
    let mut files: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for root in roots {
        let walker = walkdir::WalkDir::new(&root)
            .max_depth(5)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                if e.file_type().is_dir() && (name == "target" || name == "node_modules" || name == ".git" || name == "vendor") {
                    return false;
                }
                true
            });
        for entry in walker.filter_map(Result::ok) {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.eq_ignore_ascii_case("Thumbs.db") || fname.eq_ignore_ascii_case("chost.db") {
                continue;
            }
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
            if ext == "db" || ext == "sqlite" || ext == "sqlite3" {
                let full = p.to_string_lossy().to_string();
                if seen.insert(full.clone()) {
                    let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    let short = full.strip_prefix("/www/wwwroot/").unwrap_or(&full);
                    let size_lbl = if sz >= 1024 * 1024 {
                        format!("{:.1} MB", sz as f64 / 1048576.0)
                    } else {
                        format!("{} KB", (sz + 1023) / 1024)
                    };
                    files.push(json!({
                        "path": full,
                        "label": format!("{} ({})", short, size_lbl),
                        "size": sz
                    }));
                }
            }
        }
    }
    Json(json!({ "success": true, "files": files })).into_response()
}

async fn handle_sqlite_tables(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<QueryPath>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let Some(raw_path) = q.path.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Json(json!({ "success": false, "error": "SQLite path is required." })).into_response();
    };
    let safe_path = match resolve_safe_sqlite_path(raw_path, false) {
        Ok(p) => p,
        Err(e) => return Json(json!({ "success": false, "error": e })).into_response(),
    };
    let db_path = safe_path.to_string_lossy().to_string();
    let Ok(mut conn) = Connection::open_with_flags(&safe_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else {
        return Json(json!({ "success": false, "error": "Cannot open SQLite database." })).into_response();
    };
    install_sqlite_sandbox_authorizer(&mut conn, true);
    let Ok(mut stmt) = conn.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name") else {
        return Json(json!({ "success": false, "error": "Failed to query tables." })).into_response();
    };
    let tables: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default();
    Json(json!({ "success": true, "db_path": db_path, "tables": tables })).into_response()
}

fn install_sqlite_sandbox_authorizer(conn: &mut Connection, read_only: bool) {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    conn.authorizer(Some(move |ctx: AuthContext<'_>| -> Authorization {
        match ctx.action {
            AuthAction::Attach { .. }
            | AuthAction::Detach { .. }
            | AuthAction::CreateVtable { .. }
            | AuthAction::DropVtable { .. } => Authorization::Deny,
            AuthAction::Function { function_name }
                if function_name.eq_ignore_ascii_case("load_extension") =>
            {
                Authorization::Deny
            }
            AuthAction::Pragma { pragma_name, .. } => {
                let allowed = matches!(
                    pragma_name.to_ascii_lowercase().as_str(),
                    "table_info"
                        | "table_xinfo"
                        | "index_list"
                        | "index_info"
                        | "foreign_key_list"
                        | "database_list"
                        | "collation_list"
                );
                if allowed {
                    Authorization::Allow
                } else {
                    Authorization::Deny
                }
            }
            AuthAction::Insert { .. }
            | AuthAction::Update { .. }
            | AuthAction::Delete { .. }
            | AuthAction::CreateTable { .. }
            | AuthAction::DropTable { .. }
            | AuthAction::AlterTable { .. }
            | AuthAction::CreateIndex { .. }
            | AuthAction::DropIndex { .. }
            | AuthAction::CreateTrigger { .. }
            | AuthAction::DropTrigger { .. }
            | AuthAction::CreateView { .. }
            | AuthAction::DropView { .. }
            | AuthAction::Reindex { .. }
                if read_only =>
            {
                Authorization::Deny
            }
            _ => Authorization::Allow,
        }
    }));
}

async fn handle_sqlite_query(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SqliteQueryReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let safe_path = match resolve_safe_sqlite_path(req.db_path.trim(), false) {
        Ok(p) => p,
        Err(e) => return Json(json!({ "success": false, "error": e })).into_response(),
    };
    let sql = req.sql.trim();
    if sql.to_ascii_lowercase().contains("vacuum") {
        return Json(json!({ "success": false, "error": "VACUUM is restricted in DB Studio." })).into_response();
    }
    let is_ro = sql.to_lowercase().starts_with("select") || sql.to_lowercase().starts_with("pragma");
    let flags = if is_ro {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    let Ok(mut conn) = Connection::open_with_flags(&safe_path, flags) else {
        return Json(json!({ "success": false, "error": "Cannot open SQLite file." })).into_response();
    };
    install_sqlite_sandbox_authorizer(&mut conn, is_ro);
    if is_ro {
        let Ok(mut stmt) = conn.prepare(sql) else {
            return Json(json!({ "success": false, "error": "Invalid SQL." })).into_response();
        };
        let cols: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
        let col_cnt = cols.len();
        let rows_res = stmt.query_map([], |r| {
            let mut vals = Vec::with_capacity(col_cnt);
            for i in 0..col_cnt {
                let v = r.get_ref(i)?;
                let s = match v {
                    rusqlite::types::ValueRef::Null => "NULL".to_string(),
                    rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                    rusqlite::types::ValueRef::Real(f) => f.to_string(),
                    rusqlite::types::ValueRef::Text(t) => String::from_utf8_lossy(t).to_string(),
                    rusqlite::types::ValueRef::Blob(b) => format!("<BLOB {} bytes>", b.len()),
                };
                vals.push(s);
            }
            Ok(vals)
        });
        let rows: Vec<Vec<String>> = rows_res
            .map(|it| it.filter_map(Result::ok).take(100).collect())
            .unwrap_or_default();
        Json(json!({ "success": true, "columns": cols, "rows": rows })).into_response()
    } else {
        match conn.execute(sql, []) {
            Ok(n) => {
                state.db.log_audit("admin", "DB_EXEC", req.db_path.trim(), sql);
                Json(json!({ "success": true, "affected": n })).into_response()
            }
            Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
        }
    }
}

#[derive(Deserialize)]
struct DbBrowseQuery {
    kind: String,
    db: String,
    table: String,
    page: Option<i64>,
    per_page: Option<i64>,
}

#[derive(Deserialize)]
struct DbRowMutReq {
    kind: String,
    db: String,
    table: String,
    pk_col: Option<String>,
    pk_val: Option<String>,
    values: Option<serde_json::Map<String, Value>>,
}

fn sql_escape_str(s: &str, is_mysql: bool) -> String {
    if is_mysql {
        s.replace('\\', "\\\\").replace('\'', "\\'").replace('\0', "")
    } else {
        s.replace('\'', "''").replace('\0', "")
    }
}

fn unescape_mysql_batch(s: &str) -> Option<String> {
    if s == "\\N" {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('0') => out.push('\0'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

async fn handle_db_browse(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<DbBrowseQuery>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let table = sanitize_ident(Some(&q.table), 64);
    if table.is_empty() {
        return Json(json!({ "success": false, "error": "Invalid table name." })).into_response();
    }
    let page = q.page.unwrap_or(1).max(1);
    let per_page = q.per_page.unwrap_or(20).clamp(5, 100);
    let offset = (page - 1) * per_page;

    match q.kind.as_str() {
        "sqlite" => {
            let safe_path = match resolve_safe_sqlite_path(q.db.trim(), false) {
                Ok(p) => p,
                Err(e) => return Json(json!({ "success": false, "error": e })).into_response(),
            };
            let Ok(mut conn) = Connection::open_with_flags(&safe_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else {
                return Json(json!({ "success": false, "error": "Failed to open SQLite database." })).into_response();
            };
            install_sqlite_sandbox_authorizer(&mut conn, true);
            let pragma_sql = format!("PRAGMA table_info(\"{}\")", table);
            let mut cols: Vec<Value> = Vec::new();
            let mut pk_col = String::new();
            if let Ok(mut stmt) = conn.prepare(&pragma_sql) {
                if let Ok(mapped) = stmt.query_map([], |r| {
                    let name: String = r.get(1)?;
                    let ctype: String = r.get(2)?;
                    let pk: i64 = r.get(5)?;
                    Ok((name, ctype, pk > 0))
                }) {
                    for item in mapped.filter_map(Result::ok) {
                        if item.2 && pk_col.is_empty() {
                            pk_col = item.0.clone();
                        }
                        cols.push(json!({ "name": item.0, "type": item.1, "pk": item.2 }));
                    }
                }
            }
            let use_rowid = pk_col.is_empty();
            if use_rowid {
                pk_col = "_chost_rowid".to_string();
            }
            let total: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM \"{}\"", table), [], |r| r.get(0))
                .unwrap_or(0);
            let sel_sql = if use_rowid {
                format!("SELECT rowid AS _chost_rowid, * FROM \"{}\" LIMIT {} OFFSET {}", table, per_page, offset)
            } else {
                format!("SELECT * FROM \"{}\" LIMIT {} OFFSET {}", table, per_page, offset)
            };
            let mut rows: Vec<Vec<Option<String>>> = Vec::new();
            let mut row_pks: Vec<String> = Vec::new();
            if let Ok(mut stmt) = conn.prepare(&sel_sql) {
                let col_cnt = stmt.column_count();
                let pk_idx = if use_rowid {
                    0
                } else {
                    cols.iter().position(|c| c["name"].as_str() == Some(&pk_col)).unwrap_or(0)
                };
                if let Ok(mapped) = stmt.query_map([], |r| {
                    let mut vals: Vec<Option<String>> = Vec::with_capacity(col_cnt);
                    for i in 0..col_cnt {
                        let v = r.get_ref(i)?;
                        let s = match v {
                            rusqlite::types::ValueRef::Null => None,
                            rusqlite::types::ValueRef::Integer(n) => Some(n.to_string()),
                            rusqlite::types::ValueRef::Real(f) => Some(f.to_string()),
                            rusqlite::types::ValueRef::Text(t) => Some(String::from_utf8_lossy(t).to_string()),
                            rusqlite::types::ValueRef::Blob(b) => Some(format!("<BLOB {}B>", b.len())),
                        };
                        vals.push(s);
                    }
                    Ok(vals)
                }) {
                    for mut vals in mapped.filter_map(Result::ok) {
                        let pk_v = vals.get(pk_idx).and_then(|x| x.clone()).unwrap_or_default();
                        row_pks.push(pk_v);
                        if use_rowid && !vals.is_empty() {
                            vals.remove(0);
                        }
                        rows.push(vals);
                    }
                }
            }
            Json(json!({
                "success": true,
                "columns": cols,
                "rows": rows,
                "row_pks": row_pks,
                "pk_col": pk_col,
                "total": total,
                "page": page,
                "per_page": per_page
            }))
            .into_response()
        }
        "mariadb" => {
            let db = sanitize_ident(Some(&q.db), 32);
            if db.is_empty() || !cfg!(unix) {
                return Json(json!({ "success": false, "error": "Invalid database." })).into_response();
            }
            let desc_out = Command::new("mysql").args(["-D", &db, "-N", "-B", "-e", &format!("DESCRIBE `{}`;", table)]).output();
            let mut cols: Vec<Value> = Vec::new();
            let mut pk_col = String::new();
            if let Ok(o) = desc_out {
                if o.status.success() {
                    for line in String::from_utf8_lossy(&o.stdout).lines() {
                        let parts: Vec<&str> = line.split('\t').collect();
                        if parts.len() >= 4 {
                            let is_pk = parts[3] == "PRI";
                            if is_pk && pk_col.is_empty() {
                                pk_col = parts[0].to_string();
                            }
                            cols.push(json!({ "name": parts[0], "type": parts[1], "pk": is_pk }));
                        }
                    }
                }
            }
            let cnt_out = Command::new("mysql").args(["-D", &db, "-N", "-B", "-e", &format!("SELECT COUNT(*) FROM `{}`;", table)]).output();
            let total: i64 = cnt_out
                .ok()
                .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<i64>().ok())
                .unwrap_or(0);
            let sel_out = Command::new("mysql")
                .args(["-D", &db, "-N", "-B", "-e", &format!("SELECT * FROM `{}` LIMIT {} OFFSET {};", table, per_page, offset)])
                .output();
            let mut rows: Vec<Vec<Option<String>>> = Vec::new();
            let mut row_pks: Vec<String> = Vec::new();
            let pk_idx = cols.iter().position(|c| c["name"].as_str() == Some(&pk_col)).unwrap_or(0);
            if let Ok(o) = sel_out {
                if o.status.success() {
                    for line in String::from_utf8_lossy(&o.stdout).lines() {
                        let vals: Vec<Option<String>> = line.split('\t').map(unescape_mysql_batch).collect();
                        let pk_v = if !pk_col.is_empty() {
                            vals.get(pk_idx).and_then(|x| x.clone()).unwrap_or_default()
                        } else {
                            String::new()
                        };
                        row_pks.push(pk_v);
                        rows.push(vals);
                    }
                }
            }
            Json(json!({
                "success": true,
                "columns": cols,
                "rows": rows,
                "row_pks": row_pks,
                "pk_col": pk_col,
                "total": total,
                "page": page,
                "per_page": per_page
            }))
            .into_response()
        }
        "pg" => {
            let db = sanitize_ident(Some(&q.db), 64);
            if db.is_empty() || !cfg!(unix) {
                return Json(json!({ "success": false, "error": "Invalid database." })).into_response();
            }
            let pk_q = format!(
                "SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) WHERE i.indrelid = '{}'::regclass AND i.indisprimary LIMIT 1;",
                table
            );
            let pk_col = Command::new("su")
                .args(["-", "postgres", "-c", &format!("psql -d {} -t -A -c \"{}\"", db, pk_q)])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            let col_q = format!(
                "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema='public' AND table_name='{}' ORDER BY ordinal_position;",
                table
            );
            let col_out = Command::new("su")
                .args(["-", "postgres", "-c", &format!("psql -d {} -t -A -F $'\\t' -c \"{}\"", db, col_q)])
                .output();
            let mut cols: Vec<Value> = Vec::new();
            if let Ok(o) = col_out {
                for line in String::from_utf8_lossy(&o.stdout).lines() {
                    let parts: Vec<&str> = line.split('\t').collect();
                    if parts.len() >= 2 {
                        let is_pk = !pk_col.is_empty() && parts[0] == pk_col;
                        cols.push(json!({ "name": parts[0], "type": parts[1], "pk": is_pk }));
                    }
                }
            }
            let total: i64 = Command::new("su")
                .args(["-", "postgres", "-c", &format!("psql -d {} -t -A -c \"SELECT COUNT(*) FROM \\\"{}\\\";\"", db, table)])
                .output()
                .ok()
                .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<i64>().ok())
                .unwrap_or(0);
            let sel_out = Command::new("su")
                .args(["-", "postgres", "-c", &format!("psql -d {} -t -A -F $'\\t' -P 'null=\\N' -c \"SELECT * FROM \\\"{}\\\" LIMIT {} OFFSET {};\"", db, table, per_page, offset)])
                .output();
            let mut rows: Vec<Vec<Option<String>>> = Vec::new();
            let mut row_pks: Vec<String> = Vec::new();
            let pk_idx = cols.iter().position(|c| c["name"].as_str() == Some(&pk_col)).unwrap_or(0);
            if let Ok(o) = sel_out {
                for line in String::from_utf8_lossy(&o.stdout).lines() {
                    let vals: Vec<Option<String>> = line.split('\t').map(|s| if s == "\\N" { None } else { Some(s.to_string()) }).collect();
                    let pk_v = if !pk_col.is_empty() {
                        vals.get(pk_idx).and_then(|x| x.clone()).unwrap_or_default()
                    } else {
                        String::new()
                    };
                    row_pks.push(pk_v);
                    rows.push(vals);
                }
            }
            Json(json!({
                "success": true,
                "columns": cols,
                "rows": rows,
                "row_pks": row_pks,
                "pk_col": pk_col,
                "total": total,
                "page": page,
                "per_page": per_page
            }))
            .into_response()
        }
        _ => Json(json!({ "success": false, "error": "Unsupported DB kind" })).into_response(),
    }
}

async fn handle_db_row_insert(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DbRowMutReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let table = sanitize_ident(Some(&req.table), 64);
    let Some(vals) = req.values else {
        return Json(json!({ "success": false, "error": "No values provided." })).into_response();
    };
    let mut cols: Vec<String> = Vec::new();
    let mut raw_vals: Vec<Option<String>> = Vec::new();
    for (k, v) in &vals {
        let ck = sanitize_ident(Some(k), 64);
        if ck.is_empty() {
            continue;
        }
        if v.is_null() {
            cols.push(ck);
            raw_vals.push(None);
        } else if let Some(s) = v.as_str() {
            if s == "__AUTO__" {
                continue;
            }
            if s == "__NULL__" {
                cols.push(ck);
                raw_vals.push(None);
            } else {
                cols.push(ck);
                raw_vals.push(Some(s.to_string()));
            }
        } else {
            cols.push(ck);
            raw_vals.push(Some(v.to_string()));
        }
    }
    if table.is_empty() || cols.is_empty() {
        return Json(json!({ "success": false, "error": "No column values provided." })).into_response();
    }
    match req.kind.as_str() {
        "sqlite" => {
            let safe_path = match resolve_safe_sqlite_path(req.db.trim(), false) {
                Ok(p) => p,
                Err(e) => return Json(json!({ "success": false, "error": e })).into_response(),
            };
            let Ok(mut conn) = Connection::open_with_flags(&safe_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE) else {
                return Json(json!({ "success": false, "error": "Cannot open SQLite DB." })).into_response();
            };
            install_sqlite_sandbox_authorizer(&mut conn, false);
            let col_list = cols.iter().map(|c| format!("\"{}\"", c)).collect::<Vec<_>>().join(", ");
            let ph_list = (1..=cols.len()).map(|i| format!("?{}", i)).collect::<Vec<_>>().join(", ");
            let sql = format!("INSERT INTO \"{}\" ({}) VALUES ({})", table, col_list, ph_list);
            let params: Vec<rusqlite::types::Value> = raw_vals
                .into_iter()
                .map(|opt| match opt {
                    Some(s) => rusqlite::types::Value::Text(s),
                    None => rusqlite::types::Value::Null,
                })
                .collect();
            match conn.execute(&sql, rusqlite::params_from_iter(params.iter())) {
                Ok(n) => {
                    state.db.log_audit("admin", "DB_ROW_INSERT", &table, &format!("sqlite rows={}", n));
                    Json(json!({ "success": true, "affected": n })).into_response()
                }
                Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
            }
        }
        "mariadb" => {
            let db = sanitize_ident(Some(&req.db), 32);
            let col_list = cols.iter().map(|c| format!("`{}`", c)).collect::<Vec<_>>().join(", ");
            let val_list = raw_vals
                .iter()
                .map(|opt| match opt {
                    Some(s) => format!("'{}'", sql_escape_str(s, true)),
                    None => "NULL".to_string(),
                })
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!("INSERT INTO `{}` ({}) VALUES ({});", table, col_list, val_list);
            let out = Command::new("mysql").args(["-D", &db, "-e", &sql]).output();
            match out {
                Ok(o) if o.status.success() => {
                    state.db.log_audit("admin", "DB_ROW_INSERT", &format!("{}.{}", db, table), "ok");
                    Json(json!({ "success": true })).into_response()
                }
                Ok(o) => Json(json!({ "success": false, "error": String::from_utf8_lossy(&o.stderr).to_string() })).into_response(),
                Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
            }
        }
        "pg" => {
            let db = sanitize_ident(Some(&req.db), 64);
            let col_list = cols.iter().map(|c| format!("\"{}\"", c)).collect::<Vec<_>>().join(", ");
            let val_list = raw_vals
                .iter()
                .map(|opt| match opt {
                    Some(s) => format!("'{}'", sql_escape_str(s, false)),
                    None => "NULL".to_string(),
                })
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!("INSERT INTO \"{}\" ({}) VALUES ({});", table, col_list, val_list);
            let out = Command::new("su").args(["-", "postgres", "-c", &format!("psql -d {} -c \"{}\"", db, sql.replace('"', "\\\""))]).output();
            match out {
                Ok(o) if o.status.success() => {
                    state.db.log_audit("admin", "DB_ROW_INSERT", &format!("{}.{}", db, table), "ok");
                    Json(json!({ "success": true })).into_response()
                }
                Ok(o) => Json(json!({ "success": false, "error": String::from_utf8_lossy(&o.stderr).to_string() })).into_response(),
                Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
            }
        }
        _ => Json(json!({ "success": false, "error": "Unsupported DB kind" })).into_response(),
    }
}

async fn handle_db_row_update(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DbRowMutReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let table = sanitize_ident(Some(&req.table), 64);
    let pk_col_raw = req.pk_col.as_deref().unwrap_or("");
    let pk_col = if pk_col_raw == "_chost_rowid" { "rowid".to_string() } else { sanitize_ident(Some(pk_col_raw), 64) };
    let pk_val = req.pk_val.unwrap_or_default();
    let Some(vals) = req.values else {
        return Json(json!({ "success": false, "error": "No values provided." })).into_response();
    };
    if table.is_empty() || pk_col.is_empty() || pk_val.is_empty() {
        return Json(json!({ "success": false, "error": "Cannot update row without primary key information." })).into_response();
    }
    let mut cols: Vec<String> = Vec::new();
    let mut raw_vals: Vec<Option<String>> = Vec::new();
    for (k, v) in &vals {
        let ck = sanitize_ident(Some(k), 64);
        if ck.is_empty() || ck == pk_col {
            continue;
        }
        cols.push(ck);
        if v.is_null() {
            raw_vals.push(None);
        } else if let Some(s) = v.as_str() {
            if s == "__NULL__" {
                raw_vals.push(None);
            } else {
                raw_vals.push(Some(s.to_string()));
            }
        } else {
            raw_vals.push(Some(v.to_string()));
        }
    }
    if cols.is_empty() {
        return Json(json!({ "success": false, "error": "No columns to update." })).into_response();
    }
    match req.kind.as_str() {
        "sqlite" => {
            let safe_path = match resolve_safe_sqlite_path(req.db.trim(), false) {
                Ok(p) => p,
                Err(e) => return Json(json!({ "success": false, "error": e })).into_response(),
            };
            let Ok(mut conn) = Connection::open_with_flags(&safe_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE) else {
                return Json(json!({ "success": false, "error": "Cannot open SQLite DB." })).into_response();
            };
            install_sqlite_sandbox_authorizer(&mut conn, false);
            let set_clause = cols.iter().enumerate().map(|(i, c)| format!("\"{}\" = ?{}", c, i + 1)).collect::<Vec<_>>().join(", ");
            let sql = format!("UPDATE \"{}\" SET {} WHERE \"{}\" = ?{}", table, set_clause, pk_col, cols.len() + 1);
            let mut params: Vec<rusqlite::types::Value> = raw_vals
                .into_iter()
                .map(|opt| match opt {
                    Some(s) => rusqlite::types::Value::Text(s),
                    None => rusqlite::types::Value::Null,
                })
                .collect();
            params.push(rusqlite::types::Value::Text(pk_val.clone()));
            match conn.execute(&sql, rusqlite::params_from_iter(params.iter())) {
                Ok(n) => {
                    state.db.log_audit("admin", "DB_ROW_UPDATE", &table, &format!("{}={}", pk_col, pk_val));
                    Json(json!({ "success": true, "affected": n })).into_response()
                }
                Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
            }
        }
        "mariadb" => {
            let db = sanitize_ident(Some(&req.db), 32);
            let set_clause = cols
                .iter()
                .zip(raw_vals.iter())
                .map(|(c, v)| match v {
                    Some(s) => format!("`{}` = '{}'", c, sql_escape_str(s, true)),
                    None => format!("`{}` = NULL", c),
                })
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!("UPDATE `{}` SET {} WHERE `{}` = '{}';", table, set_clause, pk_col, sql_escape_str(&pk_val, true));
            let out = Command::new("mysql").args(["-D", &db, "-e", &sql]).output();
            match out {
                Ok(o) if o.status.success() => {
                    state.db.log_audit("admin", "DB_ROW_UPDATE", &format!("{}.{}", db, table), &format!("{}={}", pk_col, pk_val));
                    Json(json!({ "success": true })).into_response()
                }
                Ok(o) => Json(json!({ "success": false, "error": String::from_utf8_lossy(&o.stderr).to_string() })).into_response(),
                Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
            }
        }
        "pg" => {
            let db = sanitize_ident(Some(&req.db), 64);
            let set_clause = cols
                .iter()
                .zip(raw_vals.iter())
                .map(|(c, v)| match v {
                    Some(s) => format!("\"{}\" = '{}'", c, sql_escape_str(s, false)),
                    None => format!("\"{}\" = NULL", c),
                })
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!("UPDATE \"{}\" SET {} WHERE \"{}\" = '{}';", table, set_clause, pk_col, sql_escape_str(&pk_val, false));
            let out = Command::new("su").args(["-", "postgres", "-c", &format!("psql -d {} -c \"{}\"", db, sql.replace('"', "\\\""))]).output();
            match out {
                Ok(o) if o.status.success() => {
                    state.db.log_audit("admin", "DB_ROW_UPDATE", &format!("{}.{}", db, table), &format!("{}={}", pk_col, pk_val));
                    Json(json!({ "success": true })).into_response()
                }
                Ok(o) => Json(json!({ "success": false, "error": String::from_utf8_lossy(&o.stderr).to_string() })).into_response(),
                Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
            }
        }
        _ => Json(json!({ "success": false, "error": "Unsupported DB kind" })).into_response(),
    }
}

async fn handle_db_row_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DbRowMutReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let table = sanitize_ident(Some(&req.table), 64);
    let pk_col_raw = req.pk_col.as_deref().unwrap_or("");
    let pk_col = if pk_col_raw == "_chost_rowid" { "rowid".to_string() } else { sanitize_ident(Some(pk_col_raw), 64) };
    let pk_val = req.pk_val.unwrap_or_default();
    if table.is_empty() || pk_col.is_empty() || pk_val.is_empty() {
        return Json(json!({ "success": false, "error": "Cannot delete row without primary key information." })).into_response();
    }
    match req.kind.as_str() {
        "sqlite" => {
            let safe_path = match resolve_safe_sqlite_path(req.db.trim(), false) {
                Ok(p) => p,
                Err(e) => return Json(json!({ "success": false, "error": e })).into_response(),
            };
            let Ok(mut conn) = Connection::open_with_flags(&safe_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE) else {
                return Json(json!({ "success": false, "error": "Cannot open SQLite DB." })).into_response();
            };
            install_sqlite_sandbox_authorizer(&mut conn, false);
            let sql = format!("DELETE FROM \"{}\" WHERE \"{}\" = ?1", table, pk_col);
            match conn.execute(&sql, [pk_val.as_str()]) {
                Ok(n) => {
                    state.db.log_audit("admin", "DB_ROW_DELETE", &table, &format!("{}={}", pk_col, pk_val));
                    Json(json!({ "success": true, "affected": n })).into_response()
                }
                Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
            }
        }
        "mariadb" => {
            let db = sanitize_ident(Some(&req.db), 32);
            let sql = format!("DELETE FROM `{}` WHERE `{}` = '{}';", table, pk_col, sql_escape_str(&pk_val, true));
            let out = Command::new("mysql").args(["-D", &db, "-e", &sql]).output();
            match out {
                Ok(o) if o.status.success() => {
                    state.db.log_audit("admin", "DB_ROW_DELETE", &format!("{}.{}", db, table), &format!("{}={}", pk_col, pk_val));
                    Json(json!({ "success": true })).into_response()
                }
                Ok(o) => Json(json!({ "success": false, "error": String::from_utf8_lossy(&o.stderr).to_string() })).into_response(),
                Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
            }
        }
        "pg" => {
            let db = sanitize_ident(Some(&req.db), 64);
            let sql = format!("DELETE FROM \"{}\" WHERE \"{}\" = '{}';", table, pk_col, sql_escape_str(&pk_val, false));
            let out = Command::new("su").args(["-", "postgres", "-c", &format!("psql -d {} -c \"{}\"", db, sql.replace('"', "\\\""))]).output();
            match out {
                Ok(o) if o.status.success() => {
                    state.db.log_audit("admin", "DB_ROW_DELETE", &format!("{}.{}", db, table), &format!("{}={}", pk_col, pk_val));
                    Json(json!({ "success": true })).into_response()
                }
                Ok(o) => Json(json!({ "success": false, "error": String::from_utf8_lossy(&o.stderr).to_string() })).into_response(),
                Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
            }
        }
        _ => Json(json!({ "success": false, "error": "Unsupported DB kind" })).into_response(),
    }
}

#[derive(Deserialize)]
struct DbHashReq {
    plain: String,
    algo: String,
}

async fn handle_db_hash(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DbHashReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if req.plain.is_empty() {
        return Json(json!({ "success": false, "error": "Please enter a plaintext password." })).into_response();
    }
    match req.algo.as_str() {
        "argon2id" => Json(json!({ "success": true, "hash": db::hash_password(&req.plain) })).into_response(),
        "sha256" => Json(json!({ "success": true, "hash": db::hash_secret(&req.plain) })).into_response(),
        "bcrypt" => {
            if !cfg!(unix) {
                return Json(json!({ "success": false, "error": "Bcrypt requires Linux PHP CLI." })).into_response();
            }
            let out = Command::new("php")
                .args(["-r", "echo password_hash($argv[1], PASSWORD_BCRYPT);", "--", &req.plain])
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    let h = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    Json(json!({ "success": true, "hash": h })).into_response()
                }
                _ => Json(json!({ "success": false, "error": "PHP CLI is required for Bcrypt hashing. (Install PHP from Runtime Store or use Argon2id)" })).into_response(),
            }
        }
        _ => Json(json!({ "success": false, "error": "Unsupported algorithm" })).into_response(),
    }
}

fn is_protected_path(p: &FsPath) -> bool {
    let s = p.to_string_lossy().to_lowercase();
    s.contains("uploads") || s.ends_with(".db") || s.contains("/var/lib/mysql") || s.contains("chost.db")
}

async fn handle_storage_scan(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<QueryPath>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let days = q.days.unwrap_or(30);
    let cutoff = SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(days * 86400))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    let scan_roots = if cfg!(unix) {
        vec!["/var/log", "/www/wwwlogs", "/tmp"]
    } else {
        vec!["."]
    };

    let mut candidates = Vec::new();
    let mut total_bytes: u64 = 0;

    for root in scan_roots {
        if !FsPath::new(root).exists() {
            continue;
        }
        for entry in WalkDir::new(root).max_depth(3).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            if is_protected_path(p) {
                continue;
            }
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !(name.ends_with(".log") || name.ends_with(".gz") || name.ends_with(".tmp")) {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if let Ok(modified) = meta.modified() {
                    if modified < cutoff {
                        total_bytes += meta.len();
                        candidates.push(json!({
                            "path": p.to_string_lossy(),
                            "size_kb": (meta.len() / 1024).max(1)
                        }));
                    }
                }
            }
            if candidates.len() >= 100 {
                break;
            }
        }
    }

    Json(json!({
        "success": true,
        "days": days,
        "total_mb": (total_bytes as f64 / 1048576.0 * 100.0).round() / 100.0,
        "count": candidates.len(),
        "candidates": candidates
    }))
    .into_response()
}

async fn handle_storage_clean(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<StorageCleanReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if req.preview {
        return Json(json!({ "success": true, "preview": true, "message": "Preview mode completed." })).into_response();
    }
    let (cleaned_count, freed_bytes) = run_storage_clean(req.days, req.compress);
    state.db.log_audit(
        "admin",
        "STORAGE_CLEAN",
        "logs",
        &format!("days={}, compress={}, count={}", req.days, req.compress, cleaned_count),
    );
    Json(json!({
        "success": true,
        "preview": false,
        "cleaned_count": cleaned_count,
        "freed_mb": (freed_bytes as f64 / 1048576.0 * 100.0).round() / 100.0,
        "message": format!("Safe log cleanup completed ({} files).", cleaned_count)
    }))
    .into_response()
}

async fn handle_file_read(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<QueryPath>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let path_raw = q.path.unwrap_or_default();
    let safe_path = match resolve_safe_panel_path(&path_raw, false) {
        Ok(c) => c,
        Err(e) => return Json(json!({ "success": false, "error": e })).into_response(),
    };
    match fs::read_to_string(&safe_path) {
        Ok(content) => Json(json!({ "success": true, "path": safe_path.to_string_lossy(), "content": content })).into_response(),
        Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
    }
}

async fn handle_file_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<FileSaveReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let safe_path = match resolve_safe_panel_path(&req.path, true) {
        Ok(c) => c,
        Err(e) => return Json(json!({ "success": false, "error": e })).into_response(),
    };
    let prev_bytes = if safe_path.starts_with("/etc/nginx") && safe_path.exists() {
        fs::read(&safe_path).ok()
    } else {
        None
    };
    match fs::write(&safe_path, &req.content) {
        Ok(_) => {
            if safe_path.starts_with("/etc/nginx") {
                if let Ok(test_out) = Command::new("nginx").arg("-t").output() {
                    if !test_out.status.success() {
                        if let Some(old) = prev_bytes {
                            let _ = fs::write(&safe_path, old);
                        }
                        let err_msg = String::from_utf8_lossy(&test_out.stderr).trim().to_string();
                        return Json(json!({ "success": false, "error": format!("nginx -t failed (reverted): {}", err_msg) })).into_response();
                    }
                }
            }
            state.db.log_audit("admin", "FILE_SAVE", &safe_path.to_string_lossy(), "Saved via panel");
            Json(json!({ "success": true })).into_response()
        }
        Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
    }
}

async fn handle_terminal_exec(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TerminalReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let cmd_str = req.cmd.trim().to_string();
    if cmd_str.is_empty() {
        return Json(json!({ "success": false, "output": "" })).into_response();
    }
    state.db.log_audit("admin", "TERMINAL_CMD", "shell", &cmd_str);
    let fut = tokio::task::spawn_blocking(move || {
        if cfg!(windows) {
            Command::new("cmd").args(["/C", &cmd_str]).output()
        } else {
            Command::new("sh").args(["-c", &cmd_str]).output()
        }
    });
    match tokio::time::timeout(std::time::Duration::from_secs(120), fut).await {
        Ok(Ok(Ok(o))) => {
            let mut combined = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            const MAX_TERM_BYTES: usize = 256 * 1024;
            if combined.len() > MAX_TERM_BYTES {
                let mut end = MAX_TERM_BYTES;
                while !combined.is_char_boundary(end) {
                    end -= 1;
                }
                combined.truncate(end);
                combined.push_str("\n... [output truncated at 256 KiB]");
            }
            Json(json!({
                "success": o.status.success(),
                "output": combined
            }))
            .into_response()
        }
        Ok(Ok(Err(e))) => Json(json!({ "success": false, "output": e.to_string() })).into_response(),
        Ok(Err(e)) => Json(json!({ "success": false, "output": format!("Task error: {}", e) })).into_response(),
        Err(_) => Json(json!({ "success": false, "output": "Command timed out after 120s." })).into_response(),
    }
}

fn is_valid_cron_schedule(s: &str) -> bool {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 5 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 32
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '*' | ',' | '-' | '/'))
    })
}

fn read_raw_crontab() -> String {
    if cfg!(windows) {
        return String::new();
    }
    match Command::new("crontab").arg("-l").output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        _ => String::new(),
    }
}

fn write_raw_crontab(content: &str) -> Result<(), String> {
    if cfg!(windows) {
        return Err("Crontab is only supported on Linux".to_string());
    }
    use std::io::Write;
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        let mut normalized = content.trim_end().to_string();
        if !normalized.is_empty() {
            normalized.push('\n');
        }
        stdin.write_all(normalized.as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn parse_chost_crons(raw: &str) -> (Vec<String>, Vec<CronEntry>) {
    let mut other_lines = Vec::new();
    let mut entries = Vec::new();
    let lines: Vec<&str> = raw.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim_end();
        if let Some(meta) = line.strip_prefix("# CHOST_CRON:") {
            let parts: Vec<&str> = meta.splitn(3, '|').collect();
            if parts.len() == 3 && i + 1 < lines.len() {
                let job_line = lines[i + 1].trim();
                let (enabled, active_line) = if let Some(rest) = job_line.strip_prefix("#DISABLED#") {
                    (false, rest.trim())
                } else {
                    (true, job_line)
                };
                let tokens: Vec<&str> = active_line.splitn(6, char::is_whitespace).collect();
                if tokens.len() == 6 {
                    let schedule = tokens[0..5].join(" ");
                    let command = tokens[5].trim().to_string();
                    entries.push(CronEntry {
                        id: parts[0].trim().to_string(),
                        title: parts[1].trim().to_string(),
                        file_path: parts[2].trim().to_string(),
                        schedule,
                        command,
                        enabled,
                    });
                    i += 2;
                    continue;
                }
            }
        }
        other_lines.push(line.to_string());
        i += 1;
    }
    (other_lines, entries)
}

fn build_crontab_text(other_lines: &[String], entries: &[CronEntry]) -> String {
    let mut out: Vec<String> = other_lines.to_vec();
    for e in entries {
        let safe_title = e.title.replace(['\r', '\n', '|'], " ");
        let safe_path = e.file_path.replace(['\r', '\n', '|'], "");
        out.push(format!("# CHOST_CRON:{}|{}|{}", e.id, safe_title, safe_path));
        if e.enabled {
            out.push(format!("{} {}", e.schedule, e.command));
        } else {
            out.push(format!("#DISABLED# {} {}", e.schedule, e.command));
        }
    }
    out.join("\n")
}

async fn handle_crons_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let raw = read_raw_crontab();
    let (_, entries) = parse_chost_crons(&raw);
    Json(json!({ "success": true, "crons": entries })).into_response()
}

async fn handle_crons_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CronSaveReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let schedule = req.schedule.split_whitespace().collect::<Vec<_>>().join(" ");
    if !is_valid_cron_schedule(&schedule) {
        return Json(json!({ "success": false, "error": "Invalid cron schedule expression (5 fields required)" })).into_response();
    }
    let command = req.command.replace(['\r', '\n'], " ").trim().to_string();
    if command.is_empty() {
        return Json(json!({ "success": false, "error": "Command cannot be empty" })).into_response();
    }
    let file_path = req.file_path.unwrap_or_default().trim().to_string();
    let title = req.title.unwrap_or_default().trim().to_string();

    let raw = read_raw_crontab();
    let (other_lines, mut entries) = parse_chost_crons(&raw);

    let target_id = req.id.unwrap_or_default().trim().to_string();
    let final_id = if !target_id.is_empty() {
        target_id.clone()
    } else {
        format!("c_{}", OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
    };

    if let Some(existing) = entries.iter_mut().find(|e| e.id == final_id || (!file_path.is_empty() && e.file_path == file_path)) {
        existing.title = title;
        existing.file_path = file_path;
        existing.schedule = schedule.clone();
        existing.command = command.clone();
        existing.enabled = req.enabled;
    } else {
        entries.push(CronEntry {
            id: final_id.clone(),
            title,
            file_path,
            schedule: schedule.clone(),
            command: command.clone(),
            enabled: req.enabled,
        });
    }

    let next_raw = build_crontab_text(&other_lines, &entries);
    match write_raw_crontab(&next_raw) {
        Ok(_) => {
            state.db.log_audit("admin", "CRON_SAVE", &final_id, &format!("{} {}", schedule, command));
            Json(json!({ "success": true, "id": final_id, "crons": entries })).into_response()
        }
        Err(e) => Json(json!({ "success": false, "error": e })).into_response(),
    }
}

async fn handle_crons_toggle(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CronToggleReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let raw = read_raw_crontab();
    let (other_lines, mut entries) = parse_chost_crons(&raw);
    let Some(item) = entries.iter_mut().find(|e| e.id == req.id) else {
        return Json(json!({ "success": false, "error": "Cron job not found" })).into_response();
    };
    item.enabled = req.enabled;
    let next_raw = build_crontab_text(&other_lines, &entries);
    match write_raw_crontab(&next_raw) {
        Ok(_) => {
            state.db.log_audit("admin", "CRON_TOGGLE", &req.id, if req.enabled { "enabled" } else { "disabled" });
            Json(json!({ "success": true, "crons": entries })).into_response()
        }
        Err(e) => Json(json!({ "success": false, "error": e })).into_response(),
    }
}

async fn handle_crons_run(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CronRunReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let raw = read_raw_crontab();
    let (_, entries) = parse_chost_crons(&raw);
    let Some(item) = entries.iter().find(|e| e.id == req.id) else {
        return Json(json!({ "success": false, "error": "Cron job not found" })).into_response();
    };
    let output = if cfg!(windows) {
        Command::new("cmd").args(["/C", &item.command]).output()
    } else {
        Command::new("sh").args(["-c", &item.command]).output()
    };
    state.db.log_audit("admin", "CRON_RUN", &req.id, &item.command);
    match output {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            let stderr = String::from_utf8_lossy(&o.stderr);
            Json(json!({
                "success": o.status.success(),
                "output": format!("{}{}", stdout, stderr)
            })).into_response()
        }
        Err(e) => Json(json!({ "success": false, "output": e.to_string() })).into_response(),
    }
}

async fn handle_crons_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let raw = read_raw_crontab();
    let (other_lines, mut entries) = parse_chost_crons(&raw);
    let before = entries.len();
    entries.retain(|e| e.id != id);
    if entries.len() == before {
        return Json(json!({ "success": false, "error": "Cron job not found" })).into_response();
    }
    let next_raw = build_crontab_text(&other_lines, &entries);
    match write_raw_crontab(&next_raw) {
        Ok(_) => {
            state.db.log_audit("admin", "CRON_DELETE", &id, "Deleted cron job");
            Json(json!({ "success": true, "crons": entries })).into_response()
        }
        Err(e) => Json(json!({ "success": false, "error": e })).into_response(),
    }
}

#[derive(Deserialize)]
struct AuditsQuery {
    page: Option<i64>,
    per_page: Option<i64>,
}

async fn handle_audits(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AuditsQuery>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    const MAX_AUDITS_CAP: i64 = 500;
    let page = q.page.unwrap_or(1).max(1);
    let per_page = q.per_page.unwrap_or(30).clamp(1, 100);

    let raw_total = state.db.count_audits().unwrap_or(0);
    let total = raw_total.min(MAX_AUDITS_CAP);
    let total_pages = if total == 0 { 1 } else { (total + per_page - 1) / per_page };
    let cur_page = page.min(total_pages);

    let offset = (cur_page - 1) * per_page;
    let remain = total.saturating_sub(offset);
    let fetch_limit = remain.min(per_page);

    let logs = if fetch_limit > 0 {
        state.db.list_audits(fetch_limit, offset).unwrap_or_default()
    } else {
        Vec::new()
    };

    Json(json!({
        "success": true,
        "logs": logs,
        "page": cur_page,
        "per_page": per_page,
        "total": total,
        "raw_total": raw_total,
        "total_pages": total_pages,
        "max_cap": MAX_AUDITS_CAP
    }))
    .into_response()
}

#[derive(Deserialize)]
struct UpdateSiteCredsReq {
    ftp_user: Option<String>,
    ftp_pass: Option<String>,
    db_name: Option<String>,
    db_user: Option<String>,
    db_pass: Option<String>,
    create_ftp: Option<bool>,
    create_db: Option<bool>,
}

async fn handle_update_site_credentials(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<UpdateSiteCredsReq>,
) -> impl IntoResponse {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let site = match state.db.get_site(id) {
        Ok(Some(s)) => s,
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "success": false, "error": "Site not found" })),
            )
                .into_response()
        }
    };

    let mut ftp_user = site.ftp_user.clone();
    let mut ftp_pass = site.ftp_pass.clone();
    let mut db_name = site.db_name.clone();
    let mut db_user = site.db_user.clone();
    let mut db_pass = site.db_pass.clone();

    let req_fu = sanitize_ident(req.ftp_user.as_deref(), 24);
    let req_fp = req.ftp_pass.as_deref().unwrap_or("").trim().to_string();
    if ftp_user.is_empty() && (req.create_ftp.unwrap_or(false) || !req_fu.is_empty()) {
        let info = provision_sftp_user(
            &site.domain,
            &site.root_path,
            if req_fu.is_empty() { None } else { Some(&req_fu) },
            if req_fp.is_empty() { None } else { Some(&req_fp) },
        );
        ftp_user = info.get("user").and_then(|v| v.as_str()).unwrap_or("").to_string();
        ftp_pass = info.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string();
    } else if !ftp_user.is_empty() && !req_fp.is_empty() && req_fp != ftp_pass {
        if cfg!(unix) {
            let cmd = format!("echo '{}:{}' | chpasswd", ftp_user, req_fp.replace('\'', ""));
            let _ = Command::new("sh").args(["-c", &cmd]).output();
        }
        ftp_pass = req_fp;
    }

    let req_dn = sanitize_ident(req.db_name.as_deref(), 32);
    let req_du = sanitize_ident(req.db_user.as_deref(), 24);
    let req_dp = req.db_pass.as_deref().unwrap_or("").trim().to_string();
    if (db_name.is_empty() || db_user.is_empty()) && (req.create_db.unwrap_or(false) || !req_dn.is_empty() || !req_du.is_empty()) {
        let info = provision_database(
            &site.domain,
            if req_dn.is_empty() { None } else { Some(&req_dn) },
            if req_du.is_empty() { None } else { Some(&req_du) },
            if req_dp.is_empty() { None } else { Some(&req_dp) },
        );
        if info.get("created").and_then(|v| v.as_bool()).unwrap_or(false) {
            db_name = info.get("db_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            db_user = info.get("db_user").and_then(|v| v.as_str()).unwrap_or("").to_string();
            db_pass = info.get("db_pass").and_then(|v| v.as_str()).unwrap_or("").to_string();
        } else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "success": false, "error": info.get("note").and_then(|v| v.as_str()).unwrap_or("Failed to create database") })),
            )
                .into_response();
        }
    } else if !db_user.is_empty() && !req_dp.is_empty() && req_dp != db_pass {
        if cfg!(unix) {
            let sql = format!(
                "ALTER USER '{}'@'localhost' IDENTIFIED BY '{}'; FLUSH PRIVILEGES;",
                db_user,
                req_dp.replace('\'', "")
            );
            let out = Command::new("mysql").args(["-e", &sql]).output();
            if !out.map(|o| o.status.success()).unwrap_or(false) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "success": false, "error": "Failed to change MariaDB password" })),
                )
                    .into_response();
            }
        }
        db_pass = req_dp;
    }

    let _ = state.db.update_site_credentials(id, &ftp_user, &ftp_pass, &db_name, &db_user, &db_pass);
    state.db.log_audit("admin", "UPDATE_SITE_CREDS", &site.domain, "Updated FTP/DB credentials");
    let updated = state.db.get_site(id).ok().flatten();
    Json(json!({ "success": true, "site": updated })).into_response()
}

fn dir_size_bytes(path: &str) -> u64 {
    if !cfg!(unix) || !FsPath::new(path).exists() {
        return 0;
    }
    if let Ok(o) = Command::new("du").args(["-sb", path]).output() {
        if o.status.success() {
            let s = String::from_utf8_lossy(&o.stdout);
            if let Some(tok) = s.split_whitespace().next() {
                if let Ok(n) = tok.parse::<u64>() {
                    return n;
                }
            }
        }
    }
    0
}

fn mariadb_db_size_bytes(db_name: &str) -> u64 {
    let safe = sanitize_ident(Some(db_name), 32);
    if !cfg!(unix) || safe.is_empty() {
        return 0;
    }
    let sql = format!(
        "SELECT COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) FROM information_schema.TABLES WHERE TABLE_SCHEMA='{}';",
        safe
    );
    if let Ok(o) = Command::new("mysql").args(["-N", "-B", "-e", &sql]).output() {
        if o.status.success() {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            return s.parse::<u64>().unwrap_or(0);
        }
    }
    0
}

fn active_site_conf_path(domain: &str) -> (&'static str, String) {
    let ws = detect_active_webserver();
    if ws == "apache2" {
        ("apache2", format!("/etc/apache2/sites-available/{}.conf", domain))
    } else {
        ("nginx", format!("/etc/nginx/sites-available/{}.conf", domain))
    }
}

async fn handle_get_site_conf(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let Some(site) = state.db.get_site(id).ok().flatten() else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false, "error": "Site not found" }))).into_response();
    };
    let (ws, conf_path) = active_site_conf_path(&site.domain);
    let content = fs::read_to_string(&conf_path).unwrap_or_default();
    let web_bytes = dir_size_bytes(&site.root_path);
    let db_bytes = mariadb_db_size_bytes(&site.db_name);

    // Parse aliases from server_name / ServerAlias
    let aliases = parse_site_aliases(ws, &content, &site.domain);

    let ssl_expiry = if cfg!(unix) && site.ssl_enabled {
        let cert_path = format!("/etc/letsencrypt/live/{}/fullchain.pem", site.domain);
        if FsPath::new(&cert_path).exists() {
            Command::new("openssl")
                .args(["x509", "-enddate", "-noout", "-in", &cert_path])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().replace("notAfter=", ""))
                .unwrap_or_default()
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    Json(json!({
        "success": true,
        "site": site,
        "webserver": ws,
        "conf_path": conf_path,
        "content": content,
        "aliases": aliases,
        "ssl_expiry": ssl_expiry,
        "web_size_bytes": web_bytes,
        "db_size_bytes": db_bytes
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SaveSiteConfReq {
    content: String,
}

async fn handle_save_site_conf(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<SaveSiteConfReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let Some(site) = state.db.get_site(id).ok().flatten() else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false, "error": "Site not found" }))).into_response();
    };
    let (ws, conf_path) = active_site_conf_path(&site.domain);
    let backup = fs::read_to_string(&conf_path).unwrap_or_default();
    if let Err(e) = fs::write(&conf_path, &req.content) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "success": false, "error": e.to_string() }))).into_response();
    }
    if let Err(err) = reload_active_webserver(ws) {
        let _ = fs::write(&conf_path, backup);
        return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": format!("Auto-reverted due to syntax error: {}", err) }))).into_response();
    }
    state.db.log_audit("admin", "SAVE_SITE_CONF", &site.domain, &format!("ws={}", ws));
    Json(json!({ "success": true })).into_response()
}

#[derive(Deserialize)]
struct SaveSiteDomainsReq {
    aliases: String,
}

async fn handle_save_site_domains(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<SaveSiteDomainsReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let Some(site) = state.db.get_site(id).ok().flatten() else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false, "error": "Site not found" }))).into_response();
    };
    let clean_aliases: Vec<String> = req
        .aliases
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty() && *s != site.domain && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '*'))
        .collect();
    let (ws, conf_path) = active_site_conf_path(&site.domain);
    let orig = fs::read_to_string(&conf_path).unwrap_or_default();
    let mut lines: Vec<String> = Vec::new();
    let mut replaced = false;
    for line in orig.lines() {
        let t = line.trim();
        if ws == "nginx" && t.starts_with("server_name ") {
            let joined = if clean_aliases.is_empty() {
                site.domain.clone()
            } else {
                format!("{} {}", site.domain, clean_aliases.join(" "))
            };
            lines.push(format!("    server_name {};", joined));
            replaced = true;
        } else if ws == "apache2" && t.starts_with("ServerAlias ") {
            if !clean_aliases.is_empty() {
                lines.push(format!("    ServerAlias {}", clean_aliases.join(" ")));
            }
            replaced = true;
        } else {
            lines.push(line.to_string());
            if ws == "apache2" && t.starts_with("ServerName ") && !clean_aliases.is_empty() && !orig.contains("ServerAlias ") {
                lines.push(format!("    ServerAlias {}", clean_aliases.join(" ")));
                replaced = true;
            }
        }
    }
    if !replaced {
        return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": "Could not find server_name / ServerName directive." }))).into_response();
    }
    let next = lines.join("\n") + "\n";
    let _ = fs::write(&conf_path, &next);
    if let Err(err) = reload_active_webserver(ws) {
        let _ = fs::write(&conf_path, &orig);
        return (StatusCode::BAD_REQUEST, Json(json!({ "success": false, "error": err }))).into_response();
    }
    state.db.log_audit("admin", "UPDATE_SITE_DOMAINS", &site.domain, &clean_aliases.join(","));
    Json(json!({ "success": true, "aliases": clean_aliases })).into_response()
}

#[derive(Deserialize)]
struct SiteLogQuery {
    kind: Option<String>,
    lines: Option<usize>,
}

async fn handle_get_site_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(q): Query<SiteLogQuery>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let Some(site) = state.db.get_site(id).ok().flatten() else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false, "error": "Site not found" }))).into_response();
    };
    let kind = if q.kind.as_deref() == Some("access") { "access" } else { "error" };
    let n = q.lines.unwrap_or(150).clamp(10, 1000);
    let log_path = format!("/www/wwwlogs/{}.{}.log", site.domain, kind);
    let content = if cfg!(unix) && FsPath::new(&log_path).exists() {
        Command::new("tail")
            .args(["-n", &n.to_string(), &log_path])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };
    Json(json!({
        "success": true,
        "log_path": log_path,
        "content": content
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ClearSiteLogReq {
    kind: String,
}

async fn handle_clear_site_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<ClearSiteLogReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let Some(site) = state.db.get_site(id).ok().flatten() else {
        return (StatusCode::NOT_FOUND, Json(json!({ "success": false, "error": "Site not found" }))).into_response();
    };
    let kind = if req.kind == "access" { "access" } else { "error" };
    let log_path = format!("/www/wwwlogs/{}.{}.log", site.domain, kind);
    if FsPath::new(&log_path).exists() {
        let _ = fs::OpenOptions::new().write(true).truncate(true).open(&log_path);
    }
    state.db.log_audit("admin", "CLEAR_SITE_LOG", &site.domain, kind);
    Json(json!({ "success": true })).into_response()
}

async fn handle_mariadb_databases(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !cfg!(unix) {
        return Json(json!({ "success": true, "databases": [] })).into_response();
    }
    let out = Command::new("mysql").args(["-N", "-B", "-e", "SHOW DATABASES;"]).output();
    let dbs: Vec<String> = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !matches!(s.as_str(), "information_schema" | "performance_schema" | "mysql" | "sys"))
            .collect(),
        _ => Vec::new(),
    };
    let cnt_out = Command::new("mysql")
        .args(["-N", "-B", "-e", "SELECT table_schema, COUNT(*), COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) FROM information_schema.tables GROUP BY table_schema;"])
        .output();
    let mut table_counts = serde_json::Map::new();
    let mut db_sizes = serde_json::Map::new();
    if let Ok(co) = cnt_out {
        if co.status.success() {
            for line in String::from_utf8_lossy(&co.stdout).lines() {
                let mut parts = line.split('\t');
                if let (Some(name), Some(cnt_s), Some(sz_s)) = (parts.next(), parts.next(), parts.next()) {
                    let key = name.trim().to_string();
                    if let Ok(cnt) = cnt_s.trim().parse::<u64>() {
                        table_counts.insert(key.clone(), json!(cnt));
                    }
                    if let Ok(sz) = sz_s.trim().parse::<u64>() {
                        db_sizes.insert(key, json!(sz));
                    }
                }
            }
        }
    }
    Json(json!({ "success": true, "databases": dbs, "table_counts": table_counts, "db_sizes": db_sizes })).into_response()
}

#[derive(Deserialize)]
struct MariaDbQueryParam {
    db: String,
}

async fn handle_mariadb_tables(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<MariaDbQueryParam>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let safe = sanitize_ident(Some(&q.db), 32);
    if safe.is_empty() || !cfg!(unix) {
        return Json(json!({ "success": false, "tables": [] })).into_response();
    }
    let sql = format!("SHOW TABLES FROM `{}`;", safe);
    let out = Command::new("mysql").args(["-N", "-B", "-e", &sql]).output();
    let tables: Vec<String> = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    };
    Json(json!({ "success": true, "tables": tables })).into_response()
}

#[derive(Deserialize)]
struct MariaDbExecReq {
    db: String,
    sql: String,
}

async fn handle_mariadb_query(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<MariaDbExecReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let safe = sanitize_ident(Some(&req.db), 32);
    if safe.is_empty() || req.sql.trim().is_empty() || !cfg!(unix) {
        return Json(json!({ "success": false, "error": "Database name or SQL query is empty." })).into_response();
    }
    let out = Command::new("mysql").args(["-D", &safe, "-t", "-e", req.sql.trim()]).output();
    state.db.log_audit("admin", "MARIADB_QUERY", &safe, req.sql.trim());
    match out {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout).to_string();
            let stderr = String::from_utf8_lossy(&o.stderr).to_string();
            Json(json!({
                "success": o.status.success(),
                "output": if stdout.is_empty() { stderr } else { format!("{}{}", stdout, stderr) }
            }))
            .into_response()
        }
        Err(e) => Json(json!({ "success": false, "error": e.to_string() })).into_response(),
    }
}

async fn handle_mariadb_backup(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<MariaDbQueryParam>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let safe = sanitize_ident(Some(&q.db), 32);
    if safe.is_empty() || !cfg!(unix) {
        return (StatusCode::BAD_REQUEST, "Invalid database name").into_response();
    }
    let out = Command::new("mysqldump").arg(&safe).output();
    match out {
        Ok(o) if o.status.success() => {
            state.db.log_audit("admin", "MARIADB_BACKUP", &safe, "SQL dump downloaded");
            let disp = format!("attachment; filename=\"{}.sql\"", safe);
            (
                [
                    (header::CONTENT_TYPE, "application/sql; charset=utf-8".to_string()),
                    (header::CONTENT_DISPOSITION, disp),
                ],
                o.stdout,
            )
                .into_response()
        }
        Ok(o) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            String::from_utf8_lossy(&o.stderr).to_string(),
        )
            .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_file_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<QueryPath>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let raw = q.path.unwrap_or_else(|| "/www/wwwroot".to_string());
    let dir_raw = if raw.trim().is_empty() { "/www/wwwroot" } else { raw.trim() };
    let safe_dir = match resolve_safe_panel_path(dir_raw, false) {
        Ok(c) => c,
        Err(e) => return Json(json!({ "success": false, "error": e })).into_response(),
    };
    let dir = safe_dir.to_string_lossy().to_string();
    let rd = match fs::read_dir(&safe_dir) {
        Ok(r) => r,
        Err(e) => return Json(json!({ "success": false, "error": e.to_string() })).into_response(),
    };
    let mut items: Vec<(bool, String, u64)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let meta = entry.metadata().ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        items.push((is_dir, name, size));
    }
    items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase())));
    let json_items: Vec<Value> = items
        .into_iter()
        .take(200)
        .map(|(is_dir, name, size)| json!({ "name": name, "is_dir": is_dir, "size": size }))
        .collect();
    Json(json!({ "success": true, "path": dir, "items": json_items })).into_response()
}

#[derive(Deserialize)]
struct DeleteSiteCredReq {
    target: String,
}

async fn handle_delete_site_credential(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<DeleteSiteCredReq>,
) -> impl IntoResponse {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let site = match state.db.get_site(id) {
        Ok(Some(s)) => s,
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "success": false, "error": "Site not found" })),
            )
                .into_response()
        }
    };

    match req.target.as_str() {
        "ftp" => {
            let safe_fu = sanitize_ident(Some(&site.ftp_user), 24);
            if !safe_fu.is_empty() && cfg!(unix) {
                let _ = Command::new("userdel").arg(&safe_fu).output();
            }
            let _ = state.db.update_site_credentials(
                id,
                "",
                "",
                &site.db_name,
                &site.db_user,
                &site.db_pass,
            );
            state
                .db
                .log_audit("admin", "DELETE_SITE_FTP", &site.domain, &format!("user={}", safe_fu));
        }
        "db" => {
            let safe_dn = sanitize_ident(Some(&site.db_name), 32);
            let safe_du = sanitize_ident(Some(&site.db_user), 24);
            if cfg!(unix) && (!safe_dn.is_empty() || !safe_du.is_empty()) {
                let mut sql = String::new();
                if !safe_dn.is_empty() {
                    sql.push_str(&format!("DROP DATABASE IF EXISTS `{}`; ", safe_dn));
                }
                if !safe_du.is_empty() {
                    sql.push_str(&format!("DROP USER IF EXISTS '{}'@'localhost'; ", safe_du));
                }
                sql.push_str("FLUSH PRIVILEGES;");
                let out = Command::new("mysql").args(["-e", &sql]).output();
                if !out.map(|o| o.status.success()).unwrap_or(false) {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "success": false, "error": "Failed to drop MariaDB database" })),
                    )
                        .into_response();
                }
            }
            let _ = state.db.update_site_credentials(
                id,
                &site.ftp_user,
                &site.ftp_pass,
                "",
                "",
                "",
            );
            state
                .db
                .log_audit("admin", "DELETE_SITE_DB", &site.domain, &format!("db={}", safe_dn));
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "success": false, "error": "Invalid target (expected ftp or db)" })),
            )
                .into_response();
        }
    }

    let updated = state.db.get_site(id).ok().flatten();
    Json(json!({ "success": true, "site": updated })).into_response()
}

#[derive(Deserialize)]
struct PanelResetReq {
    mode: String,
    #[serde(default)]
    password: String,
}

async fn handle_panel_reset(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PanelResetReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let stored = state.db.get_setting("admin_pw_hash", "");
    if req.password.is_empty() || !verify_password(&stored, &req.password) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "success": false, "error": "Current admin password is required to reset the panel." })),
        )
            .into_response();
    }
    let full = req.mode == "full";
    let sites = state.db.list_sites().unwrap_or_default();
    if full && cfg!(unix) {
        for s in &sites {
            let _ = fs::remove_file(format!("/etc/nginx/sites-enabled/{}.conf", s.domain));
            let _ = fs::remove_file(format!("/etc/nginx/sites-available/{}.conf", s.domain));
            let _ = Command::new("a2dissite").arg(format!("{}.conf", s.domain)).output();
            let _ = Command::new("a2dissite").arg(format!("{}-le-ssl.conf", s.domain)).output();
            let _ = fs::remove_file(format!("/etc/apache2/sites-available/{}.conf", s.domain));
            let _ = fs::remove_file(format!("/etc/apache2/sites-available/{}-le-ssl.conf", s.domain));
            let safe_fu = sanitize_ident(Some(&s.ftp_user), 24);
            if !safe_fu.is_empty() {
                let _ = Command::new("userdel").arg(&safe_fu).output();
            }
            let safe_dn = sanitize_ident(Some(&s.db_name), 32);
            let safe_du = sanitize_ident(Some(&s.db_user), 24);
            if !safe_dn.is_empty() || !safe_du.is_empty() {
                let mut sql = String::new();
                if !safe_dn.is_empty() {
                    sql.push_str(&format!("DROP DATABASE IF EXISTS `{}`; ", safe_dn));
                }
                if !safe_du.is_empty() {
                    sql.push_str(&format!("DROP USER IF EXISTS '{}'@'localhost'; ", safe_du));
                }
                sql.push_str("FLUSH PRIVILEGES;");
                let _ = Command::new("mysql").args(["-e", &sql]).output();
            }
            if s.root_path.starts_with("/www/wwwroot/") && s.root_path.len() > 14 {
                let _ = fs::remove_dir_all(&s.root_path);
            }
            let _ = fs::remove_file(format!("/www/wwwlogs/{}.access.log", s.domain));
            let _ = fs::remove_file(format!("/www/wwwlogs/{}.error.log", s.domain));
        }
        let _ = reload_active_webserver(detect_active_webserver());
    }
    for s in &sites {
        let _ = state.db.delete_site(s.id);
    }
    if let Ok(apps) = state.db.list_apps() {
        for a in apps {
            let _ = state.db.delete_app(a.id);
        }
    }
    let _ = state.db.set_setting("setup_completed", "0");
    state.db.log_audit("admin", "PANEL_RESET", "panel", &format!("mode={}", req.mode));
    Json(json!({ "success": true, "mode": req.mode })).into_response()
}

pub(crate) fn parse_ver_tuple(v: &str) -> (u32, u32, u32) {
    let clean = v.trim().trim_start_matches('v');
    let mut parts = clean.split('.').map(|s| s.parse::<u32>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

async fn handle_panel_version(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let current = env!("CARGO_PKG_VERSION").to_string();
    let mut latest = current.clone();
    let mut release_url = "https://github.com/1clickmake/CHost/releases".to_string();
    if let Ok(o) = Command::new("curl")
        .args([
            "-sSL",
            "--max-time",
            "5",
            "-H",
            "User-Agent: CHost-Panel",
            "https://api.github.com/repos/1clickmake/CHost/releases/latest",
        ])
        .output()
    {
        if o.status.success() {
            if let Ok(v) = serde_json::from_slice::<Value>(&o.stdout) {
                if let Some(tag) = v.get("tag_name").and_then(|x| x.as_str()) {
                    latest = tag.trim_start_matches('v').to_string();
                }
                if let Some(u) = v.get("html_url").and_then(|x| x.as_str()) {
                    release_url = u.to_string();
                }
            }
        }
    }
    let update_available = parse_ver_tuple(&latest) > parse_ver_tuple(&current);
    Json(json!({
        "success": true,
        "current": current,
        "latest": latest,
        "update_available": update_available,
        "release_url": release_url
    }))
    .into_response()
}

async fn handle_panel_update(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if !cfg!(unix) {
        return Json(json!({ "success": false, "error": "Linux server only" })).into_response();
    }
    state.db.log_audit("admin", "PANEL_UPDATE", "panel", "Triggered self-update from GitHub Releases");
    let script = r#"
exec > /tmp/chost_update.log 2>&1
sleep 1
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)  TAG="linux-x64" ;;
  aarch64) TAG="linux-arm64" ;;
  *) echo "Unsupported arch: $ARCH"; exit 1 ;;
esac
read -r URL SHA_URL <<EOF
$(python3 -c '
import urllib.request, json, sys
tag = sys.argv[1]
req = urllib.request.Request("https://api.github.com/repos/1clickmake/CHost/releases/latest", headers={"User-Agent": "CHost-Updater"})
with urllib.request.urlopen(req, timeout=15) as r:
    data = json.loads(r.read().decode("utf-8"))
tar_u = ""
sha_u = ""
for a in data.get("assets", []):
    n = a.get("name", "")
    u = a.get("browser_download_url", "")
    if tag in n and n.endswith(".sha256"):
        sha_u = u
    elif tag in n and not n.endswith(".sha256"):
        tar_u = u
print(tar_u, sha_u)
' "$TAG")
EOF
echo "Download URL: $URL"
[ -z "$URL" ] || [ -z "$SHA_URL" ] && { echo "Missing release binary or sha256 asset"; exit 1; }
rm -rf /tmp/chost_upd && mkdir -p /tmp/chost_upd
curl -fsSL "$URL" -o /tmp/chost_upd/chost.tar.gz || exit 1
EXPECTED_SHA=$(curl -fsSL "$SHA_URL" | awk '{print $1}')
ACTUAL_SHA=$(sha256sum /tmp/chost_upd/chost.tar.gz | awk '{print $1}')
if [ -z "$EXPECTED_SHA" ] || [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "SHA256 verification failed!"
  exit 1
fi
tar -xzf /tmp/chost_upd/chost.tar.gz -C /tmp/chost_upd || exit 1
[ -f /tmp/chost_upd/chost ] || exit 1
[ -f /opt/chost/chost ] && cp -f /opt/chost/chost /opt/chost/chost.bak
systemctl stop chost
cp -rf /tmp/chost_upd/chost /opt/chost/chost
[ -d /tmp/chost_upd/panel ] && cp -rf /tmp/chost_upd/panel /opt/chost/
[ -d /tmp/chost_upd/locales ] && cp -rf /tmp/chost_upd/locales /opt/chost/
chmod +x /opt/chost/chost
chown -R chost_ftp:chost_ftp /opt/chost 2>/dev/null || true
systemctl start chost
echo "Update completed!"
"#;
    let unit = format!("chost-upd-{}", OffsetDateTime::now_utc().unix_timestamp());
    let _ = Command::new("systemd-run")
        .args(["--unit", &unit, "--collect", "sh", "-c", script])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    Json(json!({ "success": true })).into_response()
}

#[tokio::main]
async fn main() {
    let data_dir = PathBuf::from(
        std::env::var("CHOST_DATA_DIR").unwrap_or_else(|_| {
            if FsPath::new("/var/lib/chost/chost.db").exists() { "/var/lib/chost".to_string() } else { "data".to_string() }
        }),
    );
    let _ = fs::create_dir_all(&data_dir);
    let db_path = data_dir.join("chost.db");
    let db = Database::open(&db_path.to_string_lossy()).expect("Failed to open CHost DB");

    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    if !cli_args.is_empty() && run_cli(&db, &data_dir, &cli_args) {
        return;
    }

    if db.get_setting("admin_pw_hash", "").is_empty() {
        let init_pw: String = rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(14)
            .map(char::from)
            .collect();
        let _ = db.set_setting("admin_pw_hash", &hash_password(&init_pw));
        let pw_file = data_dir.join("init_password.txt");
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let _ = fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700));
            if let Ok(mut f) = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&pw_file)
            {
                let _ = f.write_all(format!("{}\n", init_pw).as_bytes());
            }
        }
        #[cfg(not(unix))]
        {
            let _ = fs::write(&pw_file, format!("{}\n", init_pw));
        }
        println!("Initial CHost password saved to {}", pw_file.display());
    }

    let jwt_secret = {
        if let Ok(env_sec) = std::env::var("CHOST_JWT_SECRET") {
            let t = env_sec.trim().to_string();
            if t.len() >= 16 {
                t
            } else {
                db.get_setting("jwt_secret", "")
            }
        } else {
            String::new()
        }
    };
    let jwt_secret = if !jwt_secret.is_empty() {
        jwt_secret
    } else {
        let s = db.get_setting("jwt_secret", "");
        if s.is_empty() {
            let gen: String = rand::thread_rng()
                .sample_iter(&Alphanumeric)
                .take(32)
                .map(char::from)
                .collect();
            let _ = db.set_setting("jwt_secret", &gen);
            gen
        } else {
            s
        }
    };

    let jwt_ver: u64 = db
        .get_setting("jwt_token_version", "1")
        .trim()
        .parse::<u64>()
        .unwrap_or(1)
        .max(1);

    let traffic_rt = std::sync::Mutex::new(traffic::TrafficRuntime::new(&db));
    let state = Arc::new(AppState {
        db,
        jwt_secret,
        jwt_version: std::sync::atomic::AtomicU64::new(jwt_ver),
        data_dir,
        install_running: AtomicBool::new(false),
        traffic_rt,
    });

    traffic::spawn_traffic_monitor(state.clone());
    spawn_backup_scheduler(state.clone());
    spawn_log_policy_scheduler(state.clone());

    let app = Router::new()
        .route("/", get(serve_root))
        .route("/manifest.webmanifest", get(serve_pwa_manifest))
        .route("/sw.js", get(serve_pwa_sw))
        .route("/pwa-icon.svg", get(serve_pwa_icon))
        .route("/pwa-icon-192.png", get(serve_pwa_icon_192))
        .route("/pwa-icon-512.png", get(serve_pwa_icon_512))
        .route("/pwa-badge-96.png", get(serve_pwa_badge_96))
        .route("/api/auth/me", get(handle_auth_me))
        .route("/api/auth/login", post(handle_login))
        .route("/api/auth/change-password", post(handle_change_password))
        .route("/api/auth/logout", post(handle_logout))
        .route("/api/locales/{lang}", get(handle_locale))
        .route("/api/system/stats", get(handle_system_stats))
        .route("/api/runtimes/status", get(handle_runtimes_status))
        .route("/api/runtimes/install", post(handle_runtimes_install))
            .route("/api/runtimes/uninstall", post(handle_runtimes_uninstall))
        .route("/api/runtimes/log", get(handle_runtimes_log))
        .route("/api/runtimes/skip-setup", post(handle_runtimes_skip_setup))
        .route("/api/sites", get(handle_list_sites).post(handle_create_site))
        .route("/api/sites/subdomain", post(handle_create_subdomain))
        .route("/api/sites/{id}", delete(handle_delete_site))
        .route("/api/sites/{id}/credentials", post(handle_update_site_credentials))
        .route("/api/sites/{id}/credentials/delete", post(handle_delete_site_credential))
        .route("/api/sites/{id}/conf", get(handle_get_site_conf).post(handle_save_site_conf))
        .route("/api/sites/{id}/domains", post(handle_save_site_domains))
        .route("/api/sites/{id}/logs", get(handle_get_site_logs))
        .route("/api/sites/{id}/logs/clear", post(handle_clear_site_logs))
        .route("/api/sites/{id}/php", post(handle_switch_site_php))
    .route("/api/sites/{id}/health", get(handle_site_health))
    .route("/api/dashboard/sites", get(handle_dashboard_sites))
    .route("/api/traffic-light", get(traffic::handle_traffic_get))
    .route("/api/traffic-light/fix", post(traffic::handle_traffic_fix))
    .route("/api/traffic-light/snooze", post(traffic::handle_traffic_snooze))
    .route("/api/settings/panel-domain", get(handle_panel_domain_get).post(handle_panel_domain_save))
    .route("/api/settings/default-lang", get(handle_default_lang_get).post(handle_default_lang_save))
    .route("/api/mcp/settings", get(mcp::handle_mcp_settings_get).post(mcp::handle_mcp_settings_save))
    .route("/api/mcp/token/regen", post(mcp::handle_mcp_token_regen))
    .route("/api/mcp/notify/test", post(mcp::handle_mcp_notify_test))
    .route("/mcp", post(mcp::handle_mcp_rpc))
    .route("/api/alerts/settings", get(handle_alerts_get).post(handle_alerts_save))
    .route("/api/alerts/test", post(handle_alerts_test))
    .route("/api/alerts/logs", get(handle_alerts_logs))
    .route("/api/alerts/logs/purge", post(handle_alerts_logs_purge))
    .route("/api/push/vapid-key", get(handle_push_vapid_key))
    .route("/api/push/subscribe", post(handle_push_subscribe))
    .route("/api/push/unsubscribe", post(handle_push_unsubscribe))
    .route("/api/push/test", post(handle_push_test))
    .route("/api/settings/smtp", get(handle_smtp_get).post(handle_smtp_save))
    .route("/api/settings/smtp/test", post(handle_smtp_test))
    .route("/api/firewall/status", get(handle_firewall_status))
    .route("/api/firewall/apply", post(handle_firewall_apply))
    .route("/api/php/ini", get(handle_php_ini_get).post(handle_php_ini_save))
    .route("/api/security/settings", get(handle_security_get))
    .route("/api/security/2fa/setup", post(handle_totp_setup))
    .route("/api/security/2fa/enable", post(handle_totp_enable))
    .route("/api/security/2fa/disable", post(handle_totp_disable))
    .route("/api/security/whitelist", post(handle_whitelist_save))
    .route("/api/security/entry", post(handle_entry_save))
    .route("/api/security/webshell-scan", post(handle_webshell_scan))
    .route("/api/security/webshell-action", post(handle_webshell_action))
    .route("/api/db/mariadb/csv", get(handle_maria_csv))
    .route("/api/db/mariadb/users", get(handle_maria_users))
    .route("/api/db/mariadb/create", post(handle_maria_create))
    .route("/api/db/mariadb/password", post(handle_maria_password))
    .route("/api/db/sqlite/csv", get(handle_sqlite_csv))
    .route("/api/db/pg/databases", get(handle_pg_databases))
    .route("/api/db/pg/tables", get(handle_pg_tables))
    .route("/api/db/pg/query", post(handle_pg_query))
    .route("/api/db/pg/backup", get(handle_pg_backup))
    .route("/api/db/pg/csv", get(handle_pg_csv))
    .route("/api/db/pg/create", post(handle_pg_create))
    .route("/api/db/pg/password", post(handle_pg_password))
    .route("/api/backup/settings", get(handle_backup_settings_get).post(handle_backup_settings_save))
    .route("/api/backup/run", post(handle_backup_run))
    .route("/api/backup/list", get(handle_backup_list))
    .route("/api/backup/download", get(handle_backup_download))
    .route("/api/backup/delete", post(handle_backup_delete))
    .route("/api/files/upload", post(handle_file_upload).layer(axum::extract::DefaultBodyLimit::max(1024 * 1024 * 1024)))
    .route("/api/files/download", get(handle_file_download))
    .route("/api/files/extract", post(handle_file_extract))
    .route("/api/terminal/ws", get(handle_terminal_ws))
    .route("/api/storage/policy", get(handle_log_policy_get).post(handle_log_policy_save))
    .route("/api/storage/top", get(handle_disk_top))
    .route("/api/webserver/migrate", post(handle_webserver_migrate))
    .route("/api/sites/{id}/git", get(handle_site_git_info))
    .route("/api/sites/{id}/git/update", post(handle_site_git_update))
    .route("/api/sites/{id}/git/rollback", post(handle_site_git_rollback))
    .route("/api/sites/{id}/diagnose", post(handle_site_diagnose))
    .route("/api/sites/{id}/diet/analyze", post(handle_site_diet_analyze))
    .route("/api/sites/{id}/diet/clean", post(handle_site_diet_clean))
    .route("/api/pro/license", get(handle_pro_license_get).post(handle_pro_license_save))
    .route("/api/pro/ai/settings", get(handle_ai_settings_get).post(handle_ai_settings_save))
    .route("/api/pro/remote-backup", get(handle_remote_backup_get).post(handle_remote_backup_save))
    .route("/api/pro/remote-backup/test", post(handle_remote_backup_test))
    .route("/api/pro/remote-backup/sync", post(handle_remote_backup_sync))
    .route("/api/pro/nodes", get(handle_nodes_list).post(handle_nodes_add))
    .route("/api/pro/nodes/{id}", delete(handle_nodes_delete))
    .route("/api/pro/nodes/{id}/status", get(handle_node_status))
    .route("/api/detect", post(handle_detect))
        .route("/api/sites/{id}/ssl", post(handle_issue_ssl))
        .route("/api/php/versions", get(handle_php_versions))
        .route("/api/apps", get(handle_list_apps).post(handle_create_app))
        .route("/api/apps/{id}", delete(handle_delete_app))
        .route("/api/apps/{id}/action", post(handle_app_action))
        .route("/api/db/sqlite/files", get(handle_sqlite_files))
        .route("/api/db/sqlite/tables", get(handle_sqlite_tables))
        .route("/api/db/sqlite/query", post(handle_sqlite_query))
        .route("/api/db/browse", get(handle_db_browse))
        .route("/api/db/row/insert", post(handle_db_row_insert))
        .route("/api/db/row/update", post(handle_db_row_update))
        .route("/api/db/row/delete", post(handle_db_row_delete))
        .route("/api/db/hash", post(handle_db_hash))
        .route("/api/db/mariadb/databases", get(handle_mariadb_databases))
        .route("/api/db/mariadb/tables", get(handle_mariadb_tables))
        .route("/api/db/mariadb/query", post(handle_mariadb_query))
        .route("/api/db/mariadb/backup", get(handle_mariadb_backup))
        .route("/api/storage/scan", get(handle_storage_scan))
        .route("/api/storage/clean", post(handle_storage_clean))
        .route("/api/files/list", get(handle_file_list))
        .route("/api/files", get(handle_file_read).post(handle_file_save))
        .route("/api/crons", get(handle_crons_list).post(handle_crons_save))
        .route("/api/crons/toggle", post(handle_crons_toggle))
        .route("/api/crons/run", post(handle_crons_run))
        .route("/api/crons/{id}", delete(handle_crons_delete))
        .route("/api/terminal", post(handle_terminal_exec))
        .route("/api/audits", get(handle_audits))
        .route("/api/panel/reset", post(handle_panel_reset))
        .route("/api/panel/version", get(handle_panel_version))
        .route("/api/panel/update", post(handle_panel_update))
        .fallback(handle_fallback)
        .layer(axum::middleware::from_fn_with_state(state.clone(), ip_guard))
        .with_state(state);

    let port = std::env::var("CHOST_PORT").unwrap_or_else(|_| "8800".to_string());
    let addr = format!("0.0.0.0:{}", port);
    println!("CHost panel listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await
        .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panel_path_whitelist_and_domain_guards() {
        assert!(is_allowed_panel_canon(FsPath::new("/www/wwwroot/site/index.html")));
        assert!(!is_allowed_panel_canon(FsPath::new("/www/wwwroot-evil/index.html")));
        assert!(!is_allowed_panel_canon(FsPath::new("/etc/shadow")));
        assert!(!is_allowed_panel_canon(FsPath::new("/root/.ssh/id_rsa")));

        assert!(is_valid_domain("forum.cmake.work"));
        assert!(!is_valid_domain("example.com; rm -rf /"));
        assert!(!is_valid_domain("example.com."));
        assert!(!is_valid_domain("123.456"));
    }

    #[test]
    fn zip_slip_archive_validation() {
        assert!(validate_archive_entries(&["dist/index.html".into(), "css/app.css".into()]).is_ok());
        assert!(validate_archive_entries(&["../etc/cron.d/pwn".into()]).is_err());
        assert!(validate_archive_entries(&["/etc/passwd".into()]).is_err());
        assert!(validate_archive_entries(&["sub/../../evil".into()]).is_err());
        assert!(validate_archive_entries(&["bad\0file".into()]).is_err());
    }

    #[test]
    fn login_lockout_backoff_and_db_persistence() {
        let tmp = std::env::temp_dir().join(format!("chost_lock_test_{}.db", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let db = Database::open(&tmp.to_string_lossy()).unwrap();
        let ip = "203.0.113.55";
        let t0 = 1_700_000_000;

        let (f1, l1, s1) = record_login_failure(&db, ip, t0);
        assert_eq!((f1, l1, s1), (1, 2, 0));
        let (f2, l2, s2) = record_login_failure(&db, ip, t0 + 1);
        assert_eq!((f2, l2, s2), (2, 1, 0));
        let (f3, l3, s3) = record_login_failure(&db, ip, t0 + 2);
        assert_eq!((f3, l3, s3), (3, 0, 180)); // 3 min on 3rd fail

        let (f4, _, s4) = record_login_failure(&db, ip, t0 + 200);
        assert_eq!((f4, s4), (4, 180));
        let (f5, _, s5) = record_login_failure(&db, ip, t0 + 400);
        assert_eq!((f5, s5), (5, 900)); // 15 min on 5th fail

        for i in 0..3 {
            record_login_failure(&db, ip, t0 + 401 + i);
        }
        let (fails, _, locked_until) = db.get_login_guard(ip);
        assert_eq!(fails, 8);
        assert_eq!(locked_until, t0 + 403 + 3600); // 1 hour on 8th fail

        db.clear_login_guard(ip).unwrap();
        assert_eq!(db.get_login_guard(ip), (0, 0, 0));
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn cli_reset_password_and_unlock_login() {
        let dir = std::env::temp_dir().join(format!("chost_cli_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let db_path = dir.join("chost.db");
        let _ = fs::remove_file(&db_path);
        let db = Database::open(&db_path.to_string_lossy()).unwrap();

        record_login_failure(&db, "198.51.100.1", 1_700_000_000);
        record_login_failure(&db, "198.51.100.1", 1_700_000_001);
        record_login_failure(&db, "198.51.100.1", 1_700_000_002);
        assert!(db.get_login_guard("198.51.100.1").2 > 0);

        assert!(reset_admin_password_cli(&db, &dir, Some("short")).is_err());
        let new_pw = reset_admin_password_cli(&db, &dir, None).unwrap();
        assert_eq!(new_pw.len(), 16);
        assert!(verify_password(&db.get_setting("admin_pw_hash", ""), &new_pw));
        assert_eq!(db.get_setting("jwt_token_version", "1"), "2");
        assert_eq!(db.get_login_guard("198.51.100.1"), (0, 0, 0));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_sandbox_blocks_panel_db_and_traversal() {
        assert!(resolve_safe_sqlite_path("/var/lib/chost/chost.db", false).is_err());
        assert!(resolve_safe_sqlite_path("/www/wwwroot/../../../var/lib/chost/chost.db", false).is_err());
        assert!(resolve_safe_sqlite_path("/etc/passwd", false).is_err());
    }

    #[test]
    fn sqlite_authorizer_blocks_attach_and_load_extension() {
        let mut conn = Connection::open_in_memory().unwrap();
        install_sqlite_sandbox_authorizer(&mut conn, true);
        assert!(conn.execute("ATTACH DATABASE ':memory:' AS extra", []).is_err());
        assert!(conn.execute("CREATE TABLE t(x INT)", []).is_err());
        assert!(conn.query_row("SELECT 1", [], |r| r.get::<_, i64>(0)).is_ok());
    }

    #[test]
    fn client_ip_prefers_real_ip_and_last_xff_hop() {
        let loop_addr: std::net::SocketAddr = "127.0.0.1:44321".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "1.2.3.4, 198.51.100.42".parse().unwrap());
        assert_eq!(client_ip(&loop_addr, &h), "198.51.100.42");

        h.insert("x-real-ip", "203.0.113.9".parse().unwrap());
        assert_eq!(client_ip(&loop_addr, &h), "203.0.113.9");

        let pub_addr: std::net::SocketAddr = "192.0.2.55:12345".parse().unwrap();
        assert_eq!(client_ip(&pub_addr, &h), "192.0.2.55");
    }

    #[test]
    fn pwa_manifest_reflects_secure_path() {
        let root_m = build_pwa_manifest_json("");
        assert_eq!(root_m["start_url"], "/");
        assert_eq!(root_m["display"], "standalone");

        let sec_m = build_pwa_manifest_json("/2nabueidso");
        assert_eq!(sec_m["start_url"], "/2nabueidso");

        let sec_no_slash = build_pwa_manifest_json("2nabueidso");
        assert_eq!(sec_no_slash["start_url"], "/2nabueidso");
        assert!(sec_no_slash["shortcuts"].as_array().unwrap().len() >= 4);
    }

    #[test]
    fn vapid_keypair_generation_and_persistence() {
        let tmp = std::env::temp_dir().join(format!("chost_vapid_test_{}.db", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let db = Database::open(&tmp.to_string_lossy()).unwrap();
        let (priv1, pub1) = ensure_vapid_keys(&db).unwrap();
        assert!(priv1.contains("BEGIN PRIVATE KEY"));
        assert!(!pub1.is_empty());
        let (priv2, pub2) = ensure_vapid_keys(&db).unwrap();
        assert_eq!(priv1, priv2);
        assert_eq!(pub1, pub2);
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn alert_logs_retention_and_purge_before_date() {
        let tmp = std::env::temp_dir().join(format!("chost_alert_log_test_{}.db", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let db = Database::open(&tmp.to_string_lossy()).unwrap();
        assert_eq!(db.get_alert_retention_days(), 3);
        db.set_alert_retention_days(7);
        assert_eq!(db.get_alert_retention_days(), 7);

        db.log_alert("system", "Test", "Body", "webpush", "sent");
        let logs = db.list_alert_logs(10).unwrap();
        assert_eq!(logs.len(), 1);

        let cutoff = parse_yyyy_mm_dd_cutoff_ts("2099-01-01").unwrap();
        let deleted = db.purge_alert_logs_before_ts(cutoff);
        assert_eq!(deleted, 1);
        assert!(db.list_alert_logs(10).unwrap().is_empty());
        let _ = fs::remove_file(&tmp);
    }
}
