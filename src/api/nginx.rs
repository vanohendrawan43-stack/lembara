use super::{
    err_resp, extract_claims, require_admin, DeleteVhostRequest, IssueSslRequest, SaveVhostRequest,
    SiteLogQuery, VhostFileQuery,
};
use crate::modules::nginx;
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use std::net::SocketAddr;

pub(super) async fn nginx_overview(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(nginx::get_overview().await).into_response()
}

pub(super) async fn nginx_create_proxy(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<nginx::CreateProxyRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let domain = payload.domain.clone();
    match nginx::create_reverse_proxy(payload).await {
        Ok(msg) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "NGINX_PROXY_CREATE",
                &domain,
                "OK",
                &msg,
            );
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(err) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "NGINX_PROXY_CREATE",
                &domain,
                "FAILED",
                &err,
            );
            err_resp(StatusCode::BAD_REQUEST, err)
        }
    }
}

pub(super) async fn nginx_issue_ssl(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<IssueSslRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match nginx::issue_ssl(&payload.domain, &payload.email).await {
        Ok(msg) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "NGINX_SSL_ISSUE",
                &payload.domain,
                "OK",
                &msg,
            );
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(err) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "NGINX_SSL_ISSUE",
                &payload.domain,
                "FAILED",
                &err,
            );
            err_resp(StatusCode::BAD_REQUEST, err)
        }
    }
}

pub(super) async fn nginx_vhost_read(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<VhostFileQuery>,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match nginx::read_vhost_raw(&q.file) {
        Ok(content) => Json(serde_json::json!({ "file": q.file, "content": content })).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn nginx_vhost_save(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<SaveVhostRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let file = payload.file.clone();
    match nginx::save_vhost_raw(&payload.file, &payload.content).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "NGINX_VHOST_EDIT", &file, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "NGINX_VHOST_EDIT", &file, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn nginx_vhost_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<DeleteVhostRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match nginx::delete_vhost(&payload.file).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "NGINX_VHOST_DELETE", &payload.file, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn nginx_traffic(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match tokio::task::spawn_blocking(nginx::analyze_traffic).await {
        Ok(report) => Json(report).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn nginx_ssl_certs(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(serde_json::json!({ "certs": nginx::list_ssl_certs().await })).into_response()
}

pub(super) async fn nginx_ssl_renew(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match nginx::renew_all_ssl().await {
        Ok(out) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "NGINX_SSL_RENEW", "certbot", "OK", "Certbot renew selesai");
            Json(serde_json::json!({ "ok": true, "output": out })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "NGINX_SSL_RENEW", "certbot", "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn nginx_php_versions(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(serde_json::json!({ "versions": nginx::list_php_fpm_sockets() })).into_response()
}

pub(super) async fn nginx_create_site(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<nginx::CreateSiteRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let domain = payload.domain.clone();
    match nginx::create_site(&state.db, payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "NGINX_SITE_CREATE", &domain, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "NGINX_SITE_CREATE", &domain, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn nginx_get_site_settings(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(file): Path<String>,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match nginx::get_site_settings(&state.db, &file) {
        Ok(settings) => Json(settings).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn nginx_update_site_settings(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(file): Path<String>,
    Json(payload): Json<nginx::UpdateSiteSettingsRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match nginx::update_site_settings(&state.db, &state.config.data_dir, &file, payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "NGINX_SITE_SETTINGS", &file, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "NGINX_SITE_SETTINGS", &file, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn nginx_site_logs(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(file): Path<String>,
    Query(q): Query<SiteLogQuery>,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    let kind = q.kind.unwrap_or_else(|| "access".to_string());
    let lines = q.lines.unwrap_or(200);
    match tokio::task::spawn_blocking(move || nginx::read_site_logs(&file, &kind, lines)).await {
        Ok(Ok((path, content))) => {
            Json(serde_json::json!({ "path": path, "content": content })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
