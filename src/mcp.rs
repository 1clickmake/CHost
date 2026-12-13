use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rand::{distributions::Alphanumeric, Rng};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{path::Path as FsPath, process::Command, sync::Arc};

use crate::{
    app_service_name, detect_active_webserver, engine, is_authed, reload_active_webserver,
    run_certbot_auto, unauthorized, AppState,
};

#[derive(Debug, Deserialize)]
pub struct McpSettingsReq {
    pub enabled: bool,
    pub perm_read: bool,
    pub perm_ops: bool,
    pub perm_write: bool,
    pub perm_delete: bool,
    #[serde(default)]
    pub notify_enabled: bool,
    #[serde(default)]
    pub notify_on_read: bool,
    #[serde(default)]
    pub tg_token: String,
    #[serde(default)]
    pub tg_chat_id: String,
    #[serde(default)]
    pub webhook_url: String,
}

fn ensure_mcp_token(state: &AppState) -> String {
    let cur = state.db.get_setting("mcp_token", "");
    if !cur.trim().is_empty() {
        return cur;
    }
    let tok: String = format!(
        "chost_mcp_{}",
        rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(32)
            .map(char::from)
            .collect::<String>()
    );
    let _ = state.db.set_setting("mcp_token", &tok);
    tok
}

pub async fn handle_mcp_settings_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let token = ensure_mcp_token(&state);
    Json(json!({
        "success": true,
        "enabled": state.db.get_setting("mcp_enabled", "0") == "1",
        "perm_read": state.db.get_setting("mcp_perm_read", "1") == "1",
        "perm_ops": state.db.get_setting("mcp_perm_ops", "0") == "1",
        "perm_write": state.db.get_setting("mcp_perm_write", "0") == "1",
        "perm_delete": state.db.get_setting("mcp_perm_delete", "0") == "1",
        "token": token,
        "panel_domain": state.db.get_setting("panel_domain", ""),
        "secure_path": state.db.get_setting("secure_path", ""),
        "notify_enabled": state.db.get_setting("mcp_notify_enabled", "0") == "1",
        "notify_on_read": state.db.get_setting("mcp_notify_on_read", "0") == "1",
        "tg_token": state.db.get_setting("mcp_tg_token", ""),
        "tg_chat_id": state.db.get_setting("mcp_tg_chat_id", ""),
        "webhook_url": state.db.get_setting("mcp_webhook_url", "")
    }))
    .into_response()
}

pub(crate) fn is_safe_webhook_url(raw: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Ok(());
    }
    crate::ops::is_safe_public_http_url(raw)
}

pub async fn handle_mcp_settings_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<McpSettingsReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    if let Err(e) = is_safe_webhook_url(req.webhook_url.trim()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": e })),
        )
            .into_response();
    }
    let _ = state.db.set_setting("mcp_enabled", if req.enabled { "1" } else { "0" });
    let _ = state.db.set_setting("mcp_perm_read", if req.perm_read { "1" } else { "0" });
    let _ = state.db.set_setting("mcp_perm_ops", if req.perm_ops { "1" } else { "0" });
    let _ = state.db.set_setting("mcp_perm_write", if req.perm_write { "1" } else { "0" });
    let _ = state.db.set_setting("mcp_perm_delete", if req.perm_delete { "1" } else { "0" });
    let _ = state.db.set_setting("mcp_notify_enabled", if req.notify_enabled { "1" } else { "0" });
    let _ = state.db.set_setting("mcp_notify_on_read", if req.notify_on_read { "1" } else { "0" });
    let _ = state.db.set_setting("mcp_tg_token", req.tg_token.trim());
    let _ = state.db.set_setting("mcp_tg_chat_id", req.tg_chat_id.trim());
    let _ = state.db.set_setting("mcp_webhook_url", req.webhook_url.trim());

    state.db.log_audit(
        "admin",
        "MCP_SETTINGS",
        "mcp",
        &format!(
            "enabled={}, read={}, ops={}, write={}, delete={}",
            req.enabled, req.perm_read, req.perm_ops, req.perm_write, req.perm_delete
        ),
    );
    Json(json!({ "success": true })).into_response()
}

pub async fn handle_mcp_token_regen(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let tok: String = format!(
        "chost_mcp_{}",
        rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(32)
            .map(char::from)
            .collect::<String>()
    );
    let _ = state.db.set_setting("mcp_token", &tok);
    state.db.log_audit("admin", "MCP_TOKEN_REGEN", "mcp", "Regenerated MCP bearer token");
    Json(json!({ "success": true, "token": tok })).into_response()
}

fn should_notify_tool(tool_name: &str, notify_on_read: bool) -> bool {
    let is_read = matches!(
        tool_name,
        "get_server_stats" | "list_sites" | "check_site_health" | "get_site_logs"
    );
    if is_read {
        notify_on_read
    } else {
        true
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

pub(crate) async fn send_notify_channels(
    tg_token: &str,
    tg_chat_id: &str,
    webhook_url: &str,
    message: &str,
) -> Result<Vec<&'static str>, String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .map_err(|e| e.to_string())?;
    let mut sent = Vec::new();
    let mut errs = Vec::new();

    if !tg_token.trim().is_empty() && !tg_chat_id.trim().is_empty() {
        let url = format!("https://api.telegram.org/bot{}/sendMessage", tg_token.trim());
        match client
            .post(&url)
            .json(&json!({
                "chat_id": tg_chat_id.trim(),
                "text": message,
                "disable_web_page_preview": true
            }))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => sent.push("telegram"),
            Ok(resp) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                errs.push(format!("Telegram {}: {}", status, truncate_str(&body, 120)));
            }
            Err(e) => errs.push(format!("Telegram error: {}", e)),
        }
    }

    if !webhook_url.trim().is_empty() {
        let wurl = webhook_url.trim();
        if let Err(e) = is_safe_webhook_url(wurl) {
            return Err(e);
        }
        let is_discord = wurl.contains("discord.com/api/webhooks")
            || wurl.contains("discordapp.com/api/webhooks");
        let payload = if is_discord {
            json!({ "content": message })
        } else {
            json!({ "text": message })
        };
        match client.post(wurl).json(&payload).send().await {
            Ok(resp) if resp.status().is_success() => sent.push("webhook"),
            Ok(resp) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                errs.push(format!("Webhook {}: {}", status, truncate_str(&body, 120)));
            }
            Err(e) => errs.push(format!("Webhook error: {}", e)),
        }
    }

    if sent.is_empty() && errs.is_empty() {
        return Err("No notification channel configured (Telegram or Webhook).".into());
    }
    if !errs.is_empty() && sent.is_empty() {
        return Err(errs.join(" | "));
    }
    Ok(sent)
}

fn spawn_mcp_notification(
    state: &Arc<AppState>,
    tool_name: &str,
    args: &Value,
    ok: bool,
    summary: &str,
) {
    if state.db.get_setting("mcp_notify_enabled", "0") != "1" {
        return;
    }
    let notify_on_read = state.db.get_setting("mcp_notify_on_read", "0") == "1";
    if !should_notify_tool(tool_name, notify_on_read) {
        return;
    }
    let tg_token = {
        let a = state.db.get_setting("alert_tg_token", "");
        if a.trim().is_empty() { state.db.get_setting("mcp_tg_token", "") } else { a }
    };
    let tg_chat_id = {
        let a = state.db.get_setting("alert_tg_chat", "");
        if a.trim().is_empty() { state.db.get_setting("mcp_tg_chat_id", "") } else { a }
    };
    let webhook_url = {
        let a = state.db.get_setting("alert_webhook_url", "");
        if a.trim().is_empty() { state.db.get_setting("mcp_webhook_url", "") } else { a }
    };
    if (tg_token.trim().is_empty() || tg_chat_id.trim().is_empty()) && webhook_url.trim().is_empty()
    {
        return;
    }

    let host_label = {
        let d = state.db.get_setting("panel_domain", "");
        if d.trim().is_empty() {
            "CHost".to_string()
        } else {
            d
        }
    };
    let status_icon = if ok { "✅" } else { "❌" };
    let args_str = if args.is_object() && args.as_object().map(|m| m.is_empty()).unwrap_or(true) {
        String::new()
    } else {
        format!("\nArgs: {}", truncate_str(&args.to_string(), 140))
    };
    let msg = format!(
        "{} [{} · MCP] `{}`{}\nResult: {}",
        status_icon,
        host_label,
        tool_name,
        args_str,
        truncate_str(summary.trim(), 280)
    );
    let state_clone = state.clone();
    let title_str = format!("MCP · {}", tool_name);
    let msg_clone = msg.clone();
    tokio::spawn(async move {
        let ch_res = send_notify_channels(&tg_token, &tg_chat_id, &webhook_url, &msg_clone).await;
        let (ps, _) = crate::send_web_push_all(&state_clone.db, &title_str, &msg_clone, "/#alerts").await;
        let mut ch_list: Vec<String> = ch_res.unwrap_or_default().into_iter().map(|s| s.to_string()).collect();
        if ps > 0 {
            ch_list.push(format!("webpush({})", ps));
        }
        let status = if !ch_list.is_empty() { "sent" } else { "failed" };
        let ch_str = if ch_list.is_empty() { "none".to_string() } else { ch_list.join(", ") };
        state_clone.db.log_alert("mcp", &title_str, &msg_clone, &ch_str, status);
    });
}

#[derive(Debug, Deserialize)]
pub struct McpNotifyTestReq {
    #[serde(default)]
    pub tg_token: Option<String>,
    #[serde(default)]
    pub tg_chat_id: Option<String>,
    #[serde(default)]
    pub webhook_url: Option<String>,
}

pub async fn handle_mcp_notify_test(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<McpNotifyTestReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let tg_token = req
        .tg_token
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            let a = state.db.get_setting("alert_tg_token", "");
            if a.trim().is_empty() { state.db.get_setting("mcp_tg_token", "") } else { a }
        });
    let tg_chat_id = req
        .tg_chat_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            let a = state.db.get_setting("alert_tg_chat", "");
            if a.trim().is_empty() { state.db.get_setting("mcp_tg_chat_id", "") } else { a }
        });
    let webhook_url = req
        .webhook_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            let a = state.db.get_setting("alert_webhook_url", "");
            if a.trim().is_empty() { state.db.get_setting("mcp_webhook_url", "") } else { a }
        });

    let host_label = {
        let d = state.db.get_setting("panel_domain", "");
        if d.trim().is_empty() {
            "CHost".to_string()
        } else {
            d
        }
    };
    let msg = format!(
        "🔔 [{} · MCP] Test notification from CHost! AI task completion alerts are ready.",
        host_label
    );

    let res = send_notify_channels(&tg_token, &tg_chat_id, &webhook_url, &msg).await;
    let (ps, _) = crate::send_web_push_all(&state.db, "CHost · MCP", &msg, "/#alerts").await;
    let mut channels: Vec<String> = res
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    if ps > 0 {
        channels.push(format!("webpush({})", ps));
    }
    if !channels.is_empty() {
        state.db.log_alert("mcp", "MCP 테스트 알림", &msg, &channels.join(", "), "sent");
        Json(json!({ "success": true, "channels": channels })).into_response()
    } else {
        state.db.log_alert("mcp", "MCP 테스트 알림", &msg, "none", "failed");
        Json(json!({ "success": false, "error": "알림 채널(텔레그램/웹훅/Web Push)이 설정되지 않았습니다." })).into_response()
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_mcp_bearer(state: &AppState, headers: &HeaderMap) -> bool {
    let expected = state.db.get_setting("mcp_token", "");
    if expected.is_empty() {
        return false;
    }
    let expected_bytes = expected.as_bytes();
    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            return ct_eq(tok.trim().as_bytes(), expected_bytes);
        }
    }
    if let Some(xtok) = headers.get("x-mcp-token").and_then(|v| v.to_str().ok()) {
        return ct_eq(xtok.trim().as_bytes(), expected_bytes);
    }
    false
}

#[derive(Clone, Copy)]
struct McpPerms {
    read: bool,
    ops: bool,
    write: bool,
    delete: bool,
}

fn load_perms(state: &AppState) -> McpPerms {
    McpPerms {
        read: state.db.get_setting("mcp_perm_read", "1") == "1",
        ops: state.db.get_setting("mcp_perm_ops", "0") == "1",
        write: state.db.get_setting("mcp_perm_write", "0") == "1",
        delete: state.db.get_setting("mcp_perm_delete", "0") == "1",
    }
}

fn build_tools_list(p: McpPerms) -> Vec<Value> {
    let mut tools = Vec::new();
    if p.read {
        tools.push(json!({
            "name": "get_server_stats",
            "description": "Get server CPU, memory, disk usage, and uptime.",
            "inputSchema": { "type": "object", "properties": {} }
        }));
        tools.push(json!({
            "name": "list_sites",
            "description": "List all websites configured in CHost (domain, type, port, PHP version, SSL status).",
            "inputSchema": { "type": "object", "properties": {} }
        }));
        tools.push(json!({
            "name": "check_site_health",
            "description": "Check live HTTP status and systemd service state for a given site domain.",
            "inputSchema": {
                "type": "object",
                "properties": { "domain": { "type": "string", "description": "Site domain name (e.g. app.example.com)" } },
                "required": ["domain"]
            }
        }));
        tools.push(json!({
            "name": "get_site_logs",
            "description": "Read recent error/service log lines for a site domain.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": { "type": "string", "description": "Site domain name" },
                    "lines": { "type": "integer", "description": "Number of tail lines (default 40)" }
                },
                "required": ["domain"]
            }
        }));
    }
    if p.ops {
        tools.push(json!({
            "name": "reload_webserver",
            "description": "Validate and reload the active web server (Nginx or Apache2).",
            "inputSchema": { "type": "object", "properties": {} }
        }));
        tools.push(json!({
            "name": "restart_site_service",
            "description": "Restart the systemd application service for a site domain.",
            "inputSchema": {
                "type": "object",
                "properties": { "domain": { "type": "string" } },
                "required": ["domain"]
            }
        }));
        tools.push(json!({
            "name": "issue_ssl",
            "description": "Issue or renew a Let's Encrypt SSL certificate for a site domain.",
            "inputSchema": {
                "type": "object",
                "properties": { "domain": { "type": "string" } },
                "required": ["domain"]
            }
        }));
    }
    if p.write {
        tools.push(json!({
            "name": "create_subdomain",
            "description": "Provision a new subdomain site (static, php, or proxy) via CHost.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prefix": { "type": "string", "description": "Subdomain prefix (e.g. blog)" },
                    "parent_domain": { "type": "string", "description": "Parent domain (e.g. example.com)" },
                    "language": { "type": "string", "description": "static, php, rust, python, node, or java" },
                    "framework": { "type": "string", "description": "blank, cboard, crust, gnuboard5, wordpress, laravel, etc." },
                    "php_version": { "type": "string", "description": "8.3, 8.2, 7.4, etc." },
                    "ssl": { "type": "boolean", "description": "Whether to auto-issue Let's Encrypt SSL" }
                },
                "required": ["prefix", "parent_domain"]
            }
        }));
    }
    if p.delete {
        tools.push(json!({
            "name": "delete_site",
            "description": "DANGER: Delete a site configuration and stop its service in CHost.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": { "type": "string", "description": "Exact domain to delete" },
                    "del_files": { "type": "boolean", "description": "Also delete web root files" }
                },
                "required": ["domain"]
            }
        }));
    }
    tools
}

static MCP_FAIL_LIMITER: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, Vec<i64>>>> =
    std::sync::OnceLock::new();

fn mcp_auth_rate_limited(ip: &str) -> bool {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let lock = MCP_FAIL_LIMITER.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let map = lock.lock().unwrap();
    if let Some(hits) = map.get(ip) {
        hits.iter().filter(|&&t| now - t < 60).count() >= 10
    } else {
        false
    }
}

fn mcp_record_auth_fail(ip: &str) {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let lock = MCP_FAIL_LIMITER.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut map = lock.lock().unwrap();
    if map.len() > 1024 {
        map.retain(|_, v| v.iter().any(|&t| now - t < 60));
    }
    let hits = map.entry(ip.to_string()).or_default();
    hits.retain(|&t| now - t < 60);
    hits.push(now);
}

pub async fn handle_mcp_rpc(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    if state.db.get_setting("mcp_enabled", "0") != "1" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "jsonrpc": "2.0",
                "id": req.get("id").cloned().unwrap_or(Value::Null),
                "error": { "code": -32001, "message": "MCP Server is disabled in CHost Settings." }
            })),
        )
            .into_response();
    }

    let ip = crate::client_ip(&addr, &headers);
    if mcp_auth_rate_limited(&ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "jsonrpc": "2.0",
                "id": req.get("id").cloned().unwrap_or(Value::Null),
                "error": { "code": -32003, "message": "Too many failed MCP authentication attempts." }
            })),
        )
            .into_response();
    }

    if !check_mcp_bearer(&state, &headers) {
        mcp_record_auth_fail(&ip);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "jsonrpc": "2.0",
                "id": req.get("id").cloned().unwrap_or(Value::Null),
                "error": { "code": -32002, "message": "Invalid or missing MCP Bearer token." }
            })),
        )
            .into_response();
    }

    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let perms = load_perms(&state);

    match method {
        "initialize" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "chost-mcp", "version": env!("CARGO_PKG_VERSION") }
            }
        }))
        .into_response(),
        "notifications/initialized" | "ping" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }))
        .into_response(),
        "tools/list" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": build_tools_list(perms) }
        }))
        .into_response(),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(json!({}));
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let res = dispatch_tool_call(&state, perms, tool_name, &args).await;
            state
                .db
                .log_audit("mcp_ai", "MCP_TOOL", tool_name, &args.to_string());

            match &res {
                Ok(text) => spawn_mcp_notification(&state, tool_name, &args, true, text),
                Err(err_msg) => spawn_mcp_notification(&state, tool_name, &args, false, err_msg),
            }

            match res {
                Ok(text) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    }
                }))
                .into_response(),
                Err(err_msg) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": err_msg }],
                        "isError": true
                    }
                }))
                .into_response(),
            }
        }
        _ => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {}", method) }
        }))
        .into_response(),
    }
}

async fn dispatch_tool_call(
    state: &Arc<AppState>,
    perms: McpPerms,
    name: &str,
    args: &Value,
) -> Result<String, String> {
    match name {
        "get_server_stats" => {
            if !perms.read {
                return Err("Permission denied: Read permission is disabled.".into());
            }
            if !cfg!(unix) {
                return Ok("CHost MCP running on non-Unix host.".into());
            }
            let out = Command::new("sh")
                .args(["-c", "uptime; free -h | head -n 2; df -h / | tail -n 1"])
                .output()
                .map_err(|e| e.to_string())?;
            Ok(String::from_utf8_lossy(&out.stdout).to_string())
        }
        "list_sites" => {
            if !perms.read {
                return Err("Permission denied: Read permission is disabled.".into());
            }
            let sites = state.db.list_sites().map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&sites).unwrap_or_default())
        }
        "check_site_health" => {
            if !perms.read {
                return Err("Permission denied: Read permission is disabled.".into());
            }
            let dom = args.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim();
            let sites = state.db.list_sites().map_err(|e| e.to_string())?;
            let site = sites
                .into_iter()
                .find(|s| s.domain.eq_ignore_ascii_case(dom))
                .ok_or_else(|| format!("Site '{}' not found.", dom))?;
            let svc = app_service_name(&site.domain);
            let svc_state = if cfg!(unix) {
                Command::new("systemctl")
                    .args(["is-active", &svc])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default()
            } else {
                "n/a".into()
            };
            let code = if site.site_type == "proxy" && site.proxy_port > 0 {
                let (port, host) = (site.proxy_port, site.domain.clone());
                tokio::task::spawn_blocking(move || engine::probe_http(port, &host))
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };
            Ok(json!({
                "domain": site.domain,
                "site_type": site.site_type,
                "proxy_port": site.proxy_port,
                "http_status": code,
                "service": svc,
                "service_active": svc_state,
                "ssl_enabled": site.ssl_enabled
            })
            .to_string())
        }
        "get_site_logs" => {
            if !perms.read {
                return Err("Permission denied: Read permission is disabled.".into());
            }
            let dom = args.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim();
            if dom.is_empty() || !crate::is_valid_domain(dom) {
                return Err("Invalid domain.".into());
            }
            let lines = args.get("lines").and_then(|v| v.as_i64()).unwrap_or(40).clamp(5, 200);
            if !cfg!(unix) {
                return Ok("Logs are only available on Linux servers.".into());
            }
            let log_path = format!("/var/log/nginx/{}.error.log", dom);
            let lines_str = lines.to_string();
            let out = if FsPath::new(&log_path).exists() {
                Command::new("tail").args(["-n", &lines_str, &log_path]).output().map_err(|e| e.to_string())?
            } else {
                let svc = app_service_name(dom);
                Command::new("journalctl").args(["-u", &svc, "-n", &lines_str, "--no-pager"]).output().map_err(|e| e.to_string())?
            };
            let txt = String::from_utf8_lossy(&out.stdout).to_string();
            Ok(if txt.trim().is_empty() { "No recent log entries.".into() } else { txt })
        }
        "reload_webserver" => {
            if !perms.ops {
                return Err("Permission denied: Ops permission is disabled.".into());
            }
            if !cfg!(unix) {
                return Ok("Reload simulated on non-Unix host.".into());
            }
            let ws = detect_active_webserver();
            reload_active_webserver(ws)?;
            Ok(format!("Reloaded {} successfully.", ws))
        }
        "restart_site_service" => {
            if !perms.ops {
                return Err("Permission denied: Ops permission is disabled.".into());
            }
            let dom = args.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim();
            if dom.is_empty() || dom.contains('/') || dom.contains("..") {
                return Err("Invalid domain.".into());
            }
            let svc = app_service_name(dom);
            if cfg!(unix) {
                let out = Command::new("systemctl").args(["restart", &svc]).output().map_err(|e| e.to_string())?;
                if !out.status.success() {
                    return Err(String::from_utf8_lossy(&out.stderr).to_string());
                }
            }
            Ok(format!("Service '{}' restarted.", svc))
        }
        "issue_ssl" => {
            if !perms.ops {
                return Err("Permission denied: Ops permission is disabled.".into());
            }
            let dom = args.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim();
            if dom.is_empty() {
                return Err("Domain is required.".into());
            }
            run_certbot_auto(dom)?;
            if let Ok(sites) = state.db.list_sites() {
                if let Some(s) = sites.into_iter().find(|x| x.domain.eq_ignore_ascii_case(dom)) {
                    let _ = state.db.update_site_ssl(s.id, true);
                }
            }
            Ok(format!("SSL certificate issued for '{}'.", dom))
        }
        "create_subdomain" => {
            if !perms.write {
                return Err("Permission denied: Create/Modify permission is disabled.".into());
            }
            let prefix = args.get("prefix").and_then(|v| v.as_str()).unwrap_or("").trim();
            let parent = args.get("parent_domain").and_then(|v| v.as_str()).unwrap_or("").trim();
            if prefix.is_empty() || parent.is_empty() {
                return Err("prefix and parent_domain are required.".into());
            }
            let port = state.db.get_setting("port", "36516");
            let lang = args.get("language").and_then(|v| v.as_str()).unwrap_or("static");
            let php_ver = args.get("php_version").and_then(|v| v.as_str()).unwrap_or("8.3").trim();
            if lang == "php" && !crate::ops::valid_php_version(php_ver) {
                return Err("Invalid PHP version.".into());
            }
            let payload = json!({
                "prefix": prefix,
                "parent_domain": parent,
                "language": lang,
                "framework": args.get("framework").and_then(|v| v.as_str()).unwrap_or("blank"),
                "php_version": php_ver,
                "ssl": args.get("ssl").and_then(|v| v.as_bool()).unwrap_or(false),
                "create_ftp": false,
                "create_db": false
            });
            let tok = crate::issue_internal_token(state);
            let client = reqwest::Client::new();
            let resp = client
                .post(format!("http://127.0.0.1:{}/api/sites/subdomain", port))
                .header("Origin", format!("http://127.0.0.1:{}", port))
                .header("Cookie", format!("chost_token={}", tok))
                .json(&payload)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            resp.text().await.map_err(|e| e.to_string())
        }
        "delete_site" => {
            if !perms.delete {
                return Err("Permission denied: Delete permission is disabled.".into());
            }
            let dom = args.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim();
            let del_files = args.get("del_files").and_then(|v| v.as_bool()).unwrap_or(false);
            let sites = state.db.list_sites().map_err(|e| e.to_string())?;
            let site = sites
                .into_iter()
                .find(|s| s.domain.eq_ignore_ascii_case(dom))
                .ok_or_else(|| format!("Site '{}' not found.", dom))?;
            let port = state.db.get_setting("port", "36516");
            let tok = crate::issue_internal_token(state);
            let client = reqwest::Client::new();
            let resp = client
                .delete(format!(
                    "http://127.0.0.1:{}/api/sites/{}?del_files={}",
                    port, site.id, del_files
                ))
                .header("Origin", format!("http://127.0.0.1:{}", port))
                .header("Cookie", format!("chost_token={}", tok))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let body = resp.text().await.map_err(|e| e.to_string())?;
            Ok(format!("Deleted '{}': {}", dom, body))
        }
        _ => Err(format!("Unknown or unauthorized tool: {}", name)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_tools_respect_permissions() {
        let read_only = build_tools_list(McpPerms {
            read: true,
            ops: false,
            write: false,
            delete: false,
        });
        let names: Vec<&str> = read_only.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"get_server_stats"));
        assert!(names.contains(&"list_sites"));
        assert!(!names.contains(&"delete_site"));
        assert!(!names.contains(&"create_subdomain"));

        let full = build_tools_list(McpPerms {
            read: true,
            ops: true,
            write: true,
            delete: true,
        });
        assert_eq!(full.len(), 9);
    }

    #[test]
    fn mcp_notify_filters_read_tools_by_default() {
        assert!(!should_notify_tool("get_server_stats", false));
        assert!(!should_notify_tool("list_sites", false));
        assert!(should_notify_tool("restart_site_service", false));
        assert!(should_notify_tool("issue_ssl", false));
        assert!(should_notify_tool("delete_site", false));
        assert!(should_notify_tool("get_server_stats", true));
    }

    #[test]
    fn mcp_webhook_ssrf_guard() {
        assert!(is_safe_webhook_url("").is_ok());
        assert!(is_safe_webhook_url("https://hooks.slack.com/services/T00/B00/XXX").is_ok());
        assert!(is_safe_webhook_url("http://127.0.0.1:8080/hook").is_err());
        assert!(is_safe_webhook_url("http://[::ffff:127.0.0.1]/hook").is_err());
        assert!(is_safe_webhook_url("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(is_safe_webhook_url("http://[::ffff:169.254.169.254]/latest/meta-data/").is_err());
        assert!(is_safe_webhook_url("http://10.0.0.5/admin").is_err());
        assert!(is_safe_webhook_url("http://localhost:3000/").is_err());
        assert!(is_safe_webhook_url("file:///etc/passwd").is_err());
    }
}
