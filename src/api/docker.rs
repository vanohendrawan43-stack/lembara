use super::{err_resp, extract_claims, require_admin, require_operator, LogQuery};
use crate::modules::docker;
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use std::net::SocketAddr;

pub(super) async fn docker_containers(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(docker::list_containers().await).into_response()
}

pub(super) async fn docker_control(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path((id, action)): Path<(String, String)>,
) -> impl IntoResponse {
    let claims = match require_operator(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match docker::control_container(&id, &action).await {
        Ok(msg) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                &format!("DOCKER_{}", action.to_uppercase()),
                &id,
                "OK",
                &msg,
            );
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                &format!("DOCKER_{}", action.to_uppercase()),
                &id,
                "FAILED",
                &e,
            );
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn docker_logs(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<String>,
    Query(q): Query<LogQuery>,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match docker::container_logs(&id, q.lines.unwrap_or(150)).await {
        Ok(logs) => Json(serde_json::json!({ "id": id, "logs": logs })).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn docker_images(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match docker::list_images().await {
        Ok(images) => Json(serde_json::json!({ "supported": true, "images": images })).into_response(),
        Err(e) => Json(serde_json::json!({ "supported": false, "images": [], "message": e })).into_response(),
    }
}

pub(super) async fn docker_prune(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match docker::prune_system().await {
        Ok(out) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DOCKER_PRUNE", "system", "OK", "Prune unused images/containers");
            Json(serde_json::json!({ "ok": true, "output": out })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn docker_catalog(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(serde_json::json!({ "apps": docker::list_catalog_apps() })).into_response()
}

pub(super) async fn docker_stacks(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(serde_json::json!({ "stacks": docker::list_stacks(&state.config.data_dir) })).into_response()
}

pub(super) async fn docker_stack_deploy(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<docker::DeployStackRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let name = payload.name.clone();
    match docker::deploy_stack(&state.config.data_dir, payload).await {
        Ok(out) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DOCKER_STACK_DEPLOY", &name, "OK", "Compose stack deployed");
            Json(serde_json::json!({ "ok": true, "output": out })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DOCKER_STACK_DEPLOY", &name, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn docker_stack_down(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match docker::down_stack(&state.config.data_dir, &name).await {
        Ok(out) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DOCKER_STACK_DOWN", &name, "OK", "Compose stack down");
            Json(serde_json::json!({ "ok": true, "output": out })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn docker_stack_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match docker::delete_stack(&state.config.data_dir, &name).await {
        Ok(()) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DOCKER_STACK_DELETE", &name, "OK", "Compose stack deleted");
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}
