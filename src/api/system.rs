use super::{
    err_resp, extract_claims, require_admin, require_operator, AuditQuery, LogQuery, MetricsQuery,
    ServiceLimitsRequest,
};
use crate::modules::{monitor, systemd, terminal};
use crate::state::AppState;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Path, Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use std::net::SocketAddr;

pub(super) async fn system_snapshot(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    let state_clone = state.clone();
    match tokio::task::spawn_blocking(move || monitor::collect_snapshot(&state_clone)).await {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

fn is_valid_ws_origin(headers: &HeaderMap) -> bool {
    let Some(origin_raw) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let Some(host_raw) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(parsed) = reqwest::Url::parse(origin_raw) else {
        return false;
    };
    let Some(origin_host) = parsed.host_str() else {
        return false;
    };
    let origin_authority = match parsed.port() {
        Some(p) => format!("{}:{}", origin_host, p),
        None => origin_host.to_string(),
    };
    origin_authority.eq_ignore_ascii_case(host_raw.trim())
        || origin_host.eq_ignore_ascii_case(host_raw.trim().split(':').next().unwrap_or(""))
}

pub(super) async fn system_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    if !is_valid_ws_origin(&headers) {
        return err_resp(StatusCode::FORBIDDEN, "WebSocket Origin tidak cocok dengan Host");
    }
    ws.on_upgrade(move |socket| handle_telemetry_ws(socket, state))
}

pub(super) async fn handle_telemetry_ws(mut socket: WebSocket, state: AppState) {
    let mut rx = state.telemetry_tx.subscribe();
    state.telemetry_notify.notify_one();

    // Send latest cached snapshot immediately (if any) so UI renders without waiting for next tick
    let initial = state
        .telemetry_cache
        .lock()
        .ok()
        .and_then(|c| c.latest.clone());
    if let Some(snap) = initial {
        if let Ok(text) = serde_json::to_string(snap.as_ref()) {
            if socket.send(Message::Text(text.into())).await.is_err() {
                return;
            }
        }
    }

    loop {
        tokio::select! {
            recv = rx.recv() => {
                match recv {
                    Ok(snap) => {
                        let Ok(text) = serde_json::to_string(snap.as_ref()) else {
                            break;
                        };
                        if socket.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

pub(super) async fn system_ports(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(serde_json::json!({ "ports": monitor::list_open_ports().await })).into_response()
}

pub(super) async fn system_kill_pid(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(pid): Path<u32>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let st = state.clone();
    match tokio::task::spawn_blocking(move || monitor::kill_process(&st, pid)).await {
        Ok(Ok(msg)) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "PROCESS_KILL", &pid.to_string(), "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn list_services(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(systemd::list_services().await).into_response()
}

pub(super) async fn control_service(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path((unit, action_str)): Path<(String, String)>,
) -> impl IntoResponse {
    let claims = match require_operator(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(action) = systemd::ServiceAction::parse(&action_str) else {
        return err_resp(StatusCode::BAD_REQUEST, "Aksi tidak valid");
    };

    match systemd::control_service(&unit, action).await {
        Ok(msg) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                &format!("SERVICE_{}", action.as_str().to_uppercase()),
                &unit,
                "OK",
                &msg,
            );
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(err) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                &format!("SERVICE_{}", action.as_str().to_uppercase()),
                &unit,
                "FAILED",
                &err,
            );
            err_resp(StatusCode::BAD_REQUEST, err)
        }
    }
}

pub(super) async fn service_logs(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(unit): Path<String>,
    Query(q): Query<LogQuery>,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match systemd::get_service_logs(&unit, q.lines.unwrap_or(100)).await {
        Ok(logs) => Json(serde_json::json!({ "unit": unit, "logs": logs })).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn service_limits(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(unit): Path<String>,
    Json(payload): Json<ServiceLimitsRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match systemd::set_resource_limits(&unit, payload.memory_max_mb, payload.cpu_quota_percent).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "SERVICE_LIMITS", &unit, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "SERVICE_LIMITS", &unit, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn list_managed_apps(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    let mut apps = systemd::list_managed_apps().await;
    if claims.role != "admin" {
        for app in &mut apps {
            app.env_vars.clear();
        }
    }
    Json(serde_json::json!({ "apps": apps })).into_response()
}

pub(super) async fn create_managed_app(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<systemd::CreateAppServiceRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let slug = payload.slug.clone();
    match systemd::create_or_update_managed_app(payload).await {
        Ok((unit, msg)) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "APP_SERVICE_SAVE", &unit, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "unit": unit, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "APP_SERVICE_SAVE", &slug, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn delete_managed_app(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match systemd::delete_managed_app(&slug).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "APP_SERVICE_DELETE", &slug, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "APP_SERVICE_DELETE", &slug, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn terminal_ws(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if !is_valid_ws_origin(&headers) {
        return err_resp(StatusCode::FORBIDDEN, "WebSocket Origin tidak cocok dengan Host");
    }
    state.db.log_audit(
        &claims.sub,
        &addr.ip().to_string(),
        "TERMINAL_OPEN",
        "pty",
        "OK",
        "Membuka sesi Web Terminal",
    );
    ws.on_upgrade(terminal::handle_terminal_ws)
}

pub(super) async fn audit_logs(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<AuditQuery>,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    match state.db.list_audit_logs(limit) {
        Ok(entries) => Json(serde_json::json!({ "entries": entries })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn system_metrics(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<MetricsQuery>,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    let range = q.range.unwrap_or_else(|| "24h".to_string());
    let db = state.db.clone();
    match tokio::task::spawn_blocking(move || monitor::query_metrics_history(&db, &range)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn system_metrics_clear(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let db = state.db.clone();
    match tokio::task::spawn_blocking(move || monitor::clear_metrics_history(&db)).await {
        Ok(Ok(deleted)) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "METRICS_CLEAR",
                "metric_samples",
                "OK",
                &format!("{} sampel historis dihapus", deleted),
            );
            Json(serde_json::json!({ "ok": true, "deleted": deleted })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
