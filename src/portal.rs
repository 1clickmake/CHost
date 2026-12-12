mod db;

use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use db::Database;
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tower_http::cors::{AllowOrigin, CorsLayer};

struct PortalState {
    db: Database,
    admin_pw: String,
    rate_limits: Mutex<HashMap<String, Vec<i64>>>,
}

fn portal_client_ip(addr: &SocketAddr, headers: &HeaderMap) -> String {
    let peer = addr.ip();
    if peer.is_loopback() {
        if let Some(v) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            let f = v.trim();
            if f.parse::<std::net::IpAddr>().is_ok() {
                return f.to_string();
            }
        }
        if let Some(v) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(last) = v.rsplit(',').next() {
                let f = last.trim();
                if f.parse::<std::net::IpAddr>().is_ok() {
                    return f.to_string();
                }
            }
        }
    }
    peer.to_string()
}

fn check_rate_limit(state: &PortalState, ip: &str, bucket: &str, max_hits: usize, window_secs: i64) -> bool {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let key = format!("{}:{}", bucket, ip);
    let mut map = state.rate_limits.lock().unwrap();
    if map.len() > 2048 {
        map.retain(|_, ts| ts.iter().any(|&t| now - t < window_secs));
    }
    let hits = map.entry(key).or_default();
    hits.retain(|&t| now - t < window_secs);
    if hits.len() >= max_hits {
        return false;
    }
    hits.push(now);
    true
}

#[derive(Debug, Deserialize)]
struct ForumQuery {
    category: Option<String>,
    q: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreatePostReq {
    category: String,
    title: String,
    author: String,
    password: String,
    content: String,
}

#[derive(Debug, Deserialize)]
struct DeletePostReq {
    password: String,
}

#[derive(Debug, Deserialize)]
struct CreateCommentReq {
    author: String,
    password: String,
    content: String,
}

async fn serve_doc_image(Path(file): Path<String>) -> Response {
    let clean = file.replace("..", "").replace('/', "").replace('\\', "");
    if !clean.ends_with(".png") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = format!("portal/assets/docs/{}", clean);
    match fs::read(&path) {
        Ok(bytes) => ([(axum::http::header::CONTENT_TYPE, "image/png")], bytes).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn serve_page(file: &str) -> Response {
    match fs::read_to_string(file) {
        Ok(html) => Html(html).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Page not found").into_response(),
    }
}

async fn serve_home() -> Response {
    serve_page("portal/index.html").await
}

async fn serve_docs() -> Response {
    serve_page("portal/docs.html").await
}

async fn serve_secure_97() -> Response {
    serve_page("portal/secure-97.html").await
}

async fn serve_forum() -> Response {
    serve_page("portal/forum.html").await
}

async fn handle_health() -> Response {
    Json(json!({ "ok": true, "service": "chost-portal" })).into_response()
}

async fn handle_list_posts(
    State(state): State<Arc<PortalState>>,
    Query(q): Query<ForumQuery>,
) -> Response {
    let cat = q.category.unwrap_or_else(|| "all".to_string());
    let query = q.q.unwrap_or_default();
    let posts = state.db.list_forum_posts(&cat, &query).unwrap_or_default();
    Json(json!({ "success": true, "posts": posts })).into_response()
}

async fn handle_get_post(
    State(state): State<Arc<PortalState>>,
    Path(id): Path<i64>,
) -> Response {
    match state.db.get_forum_post(id) {
        Ok(Some((post, comments))) => {
            Json(json!({ "success": true, "post": post, "comments": comments })).into_response()
        }
        _ => (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response(),
    }
}

async fn handle_create_post(
    State(state): State<Arc<PortalState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreatePostReq>,
) -> Response {
    let ip = portal_client_ip(&addr, &headers);
    if !check_rate_limit(&state, &ip, "post", 5, 60) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "success": false, "error": "요청이 너무 많습니다. 잠시 후 다시 시도해 주세요." })),
        )
            .into_response();
    }
    let title = req.title.trim();
    let author = req.author.trim();
    let content = req.content.trim();
    if title.is_empty()
        || author.is_empty()
        || content.is_empty()
        || req.password.trim().is_empty()
        || title.len() > 200
        || author.len() > 60
        || content.len() > 20_000
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "입력값을 확인해 주세요 (제목 200자, 작성자 60자, 본문 20,000자 이하)." })),
        )
            .into_response();
    }
    let cat = match req.category.as_str() {
        "notice" | "qna" | "feature" | "bug" | "tip" => req.category.as_str(),
        _ => "qna",
    };
    let is_pinned = cat == "notice" && !state.admin_pw.is_empty() && req.password.trim() == state.admin_pw;
    match state
        .db
        .create_forum_post(cat, title, author, req.password.trim(), content, is_pinned)
    {
        Ok(id) => Json(json!({ "success": true, "id": id })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_like_post(
    State(state): State<Arc<PortalState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let ip = portal_client_ip(&addr, &headers);
    if !check_rate_limit(&state, &ip, "like", 30, 60) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "success": false, "error": "Too many requests." })),
        )
            .into_response();
    }
    match state.db.like_forum_post(id) {
        Ok(likes) => Json(json!({ "success": true, "likes": likes })).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response(),
    }
}

async fn handle_delete_post(
    State(state): State<Arc<PortalState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<DeletePostReq>,
) -> Response {
    let ip = portal_client_ip(&addr, &headers);
    if !check_rate_limit(&state, &ip, "delete", 10, 60) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "success": false, "error": "요청이 너무 많습니다. 잠시 후 다시 시도해 주세요." })),
        )
            .into_response();
    }
    match state
        .db
        .delete_forum_post(id, req.password.trim(), &state.admin_pw)
    {
        Ok(true) => Json(json!({ "success": true })).into_response(),
        Ok(false) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "success": false, "error": "비밀번호가 일치하지 않습니다." })),
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, Json(json!({ "success": false }))).into_response(),
    }
}

async fn handle_create_comment(
    State(state): State<Arc<PortalState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<CreateCommentReq>,
) -> Response {
    let ip = portal_client_ip(&addr, &headers);
    if !check_rate_limit(&state, &ip, "comment", 10, 60) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "success": false, "error": "요청이 너무 많습니다. 잠시 후 다시 시도해 주세요." })),
        )
            .into_response();
    }
    let author = req.author.trim();
    let content = req.content.trim();
    if author.is_empty() || content.is_empty() || req.password.trim().is_empty() || author.len() > 60 || content.len() > 5_000 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "작성자, 비밀번호, 댓글 내용을 입력해 주세요." })),
        )
            .into_response();
    }
    match state
        .db
        .create_forum_comment(id, author, req.password.trim(), content)
    {
        Ok(cid) => Json(json!({ "success": true, "id": cid })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[tokio::main]
async fn main() {
    let data_dir = PathBuf::from(
        std::env::var("CHOST_PORTAL_DATA").unwrap_or_else(|_| "data".to_string()),
    );
    let _ = fs::create_dir_all(&data_dir);
    let db_path = data_dir.join("portal.db");
    let db = Database::open(&db_path.to_string_lossy()).expect("Failed to open portal DB");
    let _ = db.seed_forum_if_empty();

    let admin_pw = std::env::var("CHOST_ADMIN_PW")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    let state = Arc::new(PortalState {
        db,
        admin_pw,
        rate_limits: Mutex::new(HashMap::new()),
    });

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin, _| {
            let s = origin.as_bytes();
            s == b"https://chost.cmake.work"
                || s == b"https://chost.work"
                || s.starts_with(b"http://localhost:")
                || s.starts_with(b"http://127.0.0.1:")
        }))
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::DELETE,
        ])
        .allow_headers([axum::http::header::CONTENT_TYPE]);

    let app = Router::new()
        .route("/", get(serve_home))
        .route("/docs", get(serve_docs))
        .route("/blog/secure-97", get(serve_secure_97))
        .route("/assets/docs/{file}", get(serve_doc_image))
        .route("/forum", get(serve_forum))
        .route("/health", get(handle_health))
        .route("/api/forum/posts", get(handle_list_posts).post(handle_create_post))
        .route(
            "/api/forum/posts/{id}",
            get(handle_get_post).delete(handle_delete_post),
        )
        .route("/api/forum/posts/{id}/like", post(handle_like_post))
        .route("/api/forum/posts/{id}/comments", post(handle_create_comment))
        .layer(cors)
        .with_state(state);

    let port = std::env::var("CHOST_PORTAL_PORT").unwrap_or_else(|_| "8098".to_string());
    let addr = format!("0.0.0.0:{}", port);
    println!("CHost portal listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .unwrap();
}
