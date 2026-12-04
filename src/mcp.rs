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
        "secure_path": state.db.get_setting("secure_path", "")
    }))
    .into_response()
}

pub async fn handle_mcp_settings_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<McpSettingsReq>,
) -> Response {
    if !is_authed(&state, &headers) {
        return unauthorized();
    }
    let _ = state.db.set_setting("mcp_enabled", if req.enabled { "1" } else { "0" });
    let _ = state.db.set_setting("mcp_perm_read", if req.perm_read { "1" } else { "0" });
    let _ = state.db.set_setting("mcp_perm_ops", if req.perm_ops { "1" } else { "0" });
    let _ = state.db.set_setting("mcp_perm_write", if req.perm_write { "1" } else { "0" });
    let _ = state.db.set_setting("mcp_perm_delete", if req.perm_delete { "1" } else { "0" });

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

fn check_mcp_bearer(state: &AppState, headers: &HeaderMap) -> bool {
    let expected = state.db.get_setting("mcp_token", "");
    if expected.is_empty() {
        return false;
    }
    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            return tok.trim() == expected;
        }
    }
    if let Some(xtok) = headers.get("x-mcp-token").and_then(|v| v.to_str().ok()) {
        return xtok.trim() == expected;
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

pub async fn handle_mcp_rpc(
    State(state): State<Arc<AppState>>,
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

    if !check_mcp_bearer(&state, &headers) {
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
            if dom.contains('/') || dom.contains("..") || dom.is_empty() {
                return Err("Invalid domain.".into());
            }
            let lines = args.get("lines").and_then(|v| v.as_i64()).unwrap_or(40).clamp(5, 200);
            if !cfg!(unix) {
                return Ok("Logs are only available on Linux servers.".into());
            }
            let log_path = format!("/var/log/nginx/{}.error.log", dom);
            let cmd = if FsPath::new(&log_path).exists() {
                format!("tail -n {} '{}'", lines, log_path)
            } else {
                let svc = app_service_name(dom);
                format!("journalctl -u '{}' -n {} --no-pager", svc, lines)
            };
            let out = Command::new("sh").args(["-c", &cmd]).output().map_err(|e| e.to_string())?;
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
            let payload = json!({
                "prefix": prefix,
                "parent_domain": parent,
                "language": args.get("language").and_then(|v| v.as_str()).unwrap_or("static"),
                "framework": args.get("framework").and_then(|v| v.as_str()).unwrap_or("blank"),
                "php_version": args.get("php_version").and_then(|v| v.as_str()).unwrap_or("8.3"),
                "ssl": args.get("ssl").and_then(|v| v.as_bool()).unwrap_or(false),
                "create_ftp": false,
                "create_db": false
            });
            let tok = crate::issue_internal_token(state);
            let client = reqwest::Client::new();
            let resp = client
                .post(format!("http://127.0.0.1:{}/api/sites/subdomain", port))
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
}
