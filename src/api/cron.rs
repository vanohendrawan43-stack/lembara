use super::{
    err_resp, extract_claims, require_admin, require_operator, ToggleCronRequest,
};
use crate::modules::cron;
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use std::net::SocketAddr;

pub(super) async fn cron_list(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    match cron::list_jobs(&state.db) {
        Ok(mut jobs) => {
            if claims.role != "admin" {
                for j in &mut jobs {
                    if j.job_type == "shell" || j.job_type == "http_ping" {
                        j.command = "[REDACTED]".to_string();
                        j.preset_config = "{}".to_string();
                    }
                }
            }
            Json(serde_json::json!({ "jobs": jobs })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn cron_create(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<cron::CreateCronRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match cron::create_job(&state.db, payload) {
        Ok(job) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CRON_CREATE", &job.name, "OK", &job.schedule);
            Json(serde_json::json!({ "ok": true, "job": job })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn cron_update(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
    Json(payload): Json<cron::CreateCronRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match cron::update_job(&state.db, id, payload) {
        Ok(job) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "CRON_UPDATE",
                &job.name,
                "OK",
                &format!("{} ({})", job.schedule, job.job_type),
            );
            Json(serde_json::json!({ "ok": true, "job": job })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn cron_targets(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(cron::list_targets(&state.db, &state.config.data_dir).await).into_response()
}

pub(super) async fn cron_toggle(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
    Json(payload): Json<ToggleCronRequest>,
) -> impl IntoResponse {
    let claims = match require_operator(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match cron::toggle_job(&state.db, id, payload.enabled) {
        Ok(()) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CRON_TOGGLE", &id.to_string(), "OK", &format!("enabled={}", payload.enabled));
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn cron_run(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let claims = match require_operator(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(job) = cron::get_job(&state.db, id).ok().flatten() else {
        return err_resp(StatusCode::NOT_FOUND, "Cron job tidak ditemukan");
    };
    match cron::execute_job(&state.db, &state.config, &job).await {
        Ok(updated) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CRON_RUN", &updated.name, &updated.last_status, "Manual run");
            Json(serde_json::json!({ "ok": updated.last_status == "OK", "job": updated })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn cron_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match cron::delete_job(&state.db, id) {
        Ok(()) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CRON_DELETE", &id.to_string(), "OK", "Cron dihapus");
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}
