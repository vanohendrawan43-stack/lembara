use super::{
    err_resp, extract_claims, require_admin, require_operator, WebhookTokenQuery,
};
use crate::auth::constant_time_eq;
use crate::modules::deploy;
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use std::net::SocketAddr;

pub(super) async fn deploy_list(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    match deploy::list_projects(&state.db) {
        Ok(mut projects) => {
            if claims.role != "admin" {
                for p in &mut projects {
                    p.webhook_token = String::new();
                }
            }
            Json(serde_json::json!({ "projects": projects })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn deploy_create(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<deploy::CreateProjectRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match deploy::create_project(&state.db, payload) {
        Ok(proj) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DEPLOY_PROJECT_CREATE", &proj.name, "OK", &proj.repo_path);
            Json(serde_json::json!({ "ok": true, "project": proj })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn deploy_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match deploy::delete_project(&state.db, id) {
        Ok(()) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DEPLOY_PROJECT_DELETE", &id.to_string(), "OK", "Project dihapus");
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn deploy_run(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let claims = match require_operator(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(proj) = deploy::get_project(&state.db, id).ok().flatten() else {
        return err_resp(StatusCode::NOT_FOUND, "Project tidak ditemukan");
    };
    match deploy::trigger_deploy(&state.db, &proj, &claims.sub, false).await {
        Ok(run) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DEPLOY_RUN", &proj.name, &run.status, &run.commit_hash);
            Json(serde_json::json!({ "ok": run.status == "OK", "run": run })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn deploy_rollback(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let claims = match require_operator(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(proj) = deploy::get_project(&state.db, id).ok().flatten() else {
        return err_resp(StatusCode::NOT_FOUND, "Project tidak ditemukan");
    };
    match deploy::trigger_deploy(&state.db, &proj, &format!("{}:rollback", claims.sub), true).await {
        Ok(run) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DEPLOY_ROLLBACK", &proj.name, &run.status, &run.commit_hash);
            Json(serde_json::json!({ "ok": run.status == "OK", "run": run })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn deploy_runs(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match deploy::list_runs(&state.db, id, 20) {
        Ok(runs) => Json(serde_json::json!({ "runs": runs })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn deploy_webhook(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(q): Query<WebhookTokenQuery>,
) -> impl IntoResponse {
    let Some(proj) = deploy::get_project(&state.db, id).ok().flatten() else {
        return err_resp(StatusCode::NOT_FOUND, "Project tidak ditemukan");
    };
    let (provided, used_query_token) = if let Some(h) = headers
        .get("X-Webhook-Token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (h.to_string(), false)
    } else if let Some(bearer) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (bearer.to_string(), false)
    } else if let Some(qt) = q.token.filter(|s| !s.trim().is_empty()) {
        (qt, true)
    } else {
        (String::new(), false)
    };

    if !constant_time_eq(&provided, &proj.webhook_token) {
        state.db.log_audit("webhook", &addr.ip().to_string(), "DEPLOY_WEBHOOK", &proj.name, "FAILED", "Token tidak valid");
        return err_resp(StatusCode::UNAUTHORIZED, "Token webhook tidak valid");
    }
    match deploy::trigger_deploy(&state.db, &proj, "webhook", false).await {
        Ok(run) => {
            let detail = if used_query_token {
                format!("{} [WARN: token dikirim via query string, gunakan header X-Webhook-Token]", run.commit_hash)
            } else {
                run.commit_hash.clone()
            };
            state.db.log_audit("webhook", &addr.ip().to_string(), "DEPLOY_WEBHOOK", &proj.name, &run.status, &detail);
            Json(serde_json::json!({ "ok": run.status == "OK", "run": run })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}
