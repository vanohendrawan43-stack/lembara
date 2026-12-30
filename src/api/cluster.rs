use super::{
    err_resp, extract_claims, require_admin, require_operator, PanelExportQuery,
    PanelImportPayload, SystemLogsQuery,
};
use crate::auth::constant_time_eq;
use crate::modules::{audit, cron, deploy, logs, monitor, nodes, notify, store};
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use std::net::SocketAddr;

pub(super) async fn node_telemetry(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let provided = headers
        .get("X-Lembara-Node-Token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !constant_time_eq(provided, &state.config.node_token) {
        return err_resp(StatusCode::UNAUTHORIZED, "Node token tidak valid");
    }
    let st = state.clone();
    match tokio::task::spawn_blocking(move || monitor::collect_light_snapshot(&st)).await {
        Ok(snap) => {
            let max_disk = snap
                .disks
                .iter()
                .map(|d| d.usage_percent)
                .fold(0.0_f32, f32::max);
            Json(nodes::NodeTelemetry {
                hostname: snap.hostname,
                os_name: snap.os_name,
                uptime_secs: snap.uptime_secs,
                cpu_cores: snap.cpu_cores,
                cpu_usage_percent: snap.cpu_usage_percent,
                mem_used_bytes: snap.mem_used_bytes,
                mem_total_bytes: snap.mem_total_bytes,
                max_disk_percent: max_disk,
                load_1m: snap.load_avg[0],
                version: env!("CARGO_PKG_VERSION").to_string(),
            })
            .into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn cluster_list(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    let records = match nodes::list_nodes(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
    ) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let mut handles = Vec::new();
    for rec in records {
        handles.push(tokio::spawn(nodes::probe_node(rec)));
    }
    let mut statuses = Vec::new();
    for h in handles {
        if let Ok(s) = h.await {
            statuses.push(s);
        }
    }
    Json(serde_json::json!({ "nodes": statuses })).into_response()
}

pub(super) async fn cluster_add(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<nodes::AddNodeRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match nodes::add_node(&state.db, state.config.effective_vault_key(), payload) {
        Ok(node) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CLUSTER_NODE_ADD", &node.name, "OK", &node.endpoint);
            Json(serde_json::json!({ "ok": true, "node": node })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn cluster_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match nodes::delete_node(&state.db, id) {
        Ok(()) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CLUSTER_NODE_DELETE", &id.to_string(), "OK", "Node dihapus");
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn store_overview(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(store::get_overview().await).into_response()
}

pub(super) async fn store_install(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match store::start_job(&id, false) {
        Ok(job) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "STORE_INSTALL", &id, "OK", &job.id);
            Json(serde_json::json!({ "ok": true, "job": job })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "STORE_INSTALL", &id, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn store_uninstall(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match store::start_job(&id, true) {
        Ok(job) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "STORE_UNINSTALL", &id, "OK", &job.id);
            Json(serde_json::json!({ "ok": true, "job": job })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "STORE_UNINSTALL", &id, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn store_job(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match store::get_job(&id) {
        Some(job) => Json(job).into_response(),
        None => err_resp(StatusCode::NOT_FOUND, "Job tidak ditemukan"),
    }
}

pub(super) async fn store_cleanup(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match store::run_disk_cleanup().await {
        Ok(out) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "SYSTEM_CLEANUP", "disk", "OK", "APT & journal cleanup");
            Json(serde_json::json!({ "ok": true, "output": out })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn system_logs(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<SystemLogsQuery>,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match logs::fetch_logs(&q.source, q.lines.unwrap_or(150), q.filter.as_deref().unwrap_or("")).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn panel_export(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Query(q): Query<PanelExportQuery>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let mut alerts = notify::load_config(&state.db);
    let mut deploy_projects = deploy::list_projects(&state.db).unwrap_or_default();
    let mut cluster_nodes = nodes::list_nodes(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
    )
    .unwrap_or_default();

    if !q.include_secrets {
        alerts.bearer_token = String::new();
        for p in &mut deploy_projects {
            p.webhook_token = String::new();
        }
        for n in &mut cluster_nodes {
            n.node_token = String::new();
        }
    }

    state.db.log_audit(
        &claims.sub,
        &addr.ip().to_string(),
        "PANEL_EXPORT",
        "lembara-backup.json",
        "OK",
        if q.include_secrets {
            "Export dengan secret (include_secrets=true)"
        } else {
            "Export teredaksi (secret dikosongkan)"
        },
    );

    let payload = serde_json::json!({
        "exported_at": chrono::Utc::now().to_rfc3339(),
        "version": env!("CARGO_PKG_VERSION"),
        "secrets_included": q.include_secrets,
        "alerts": alerts,
        "cron_jobs": cron::list_jobs(&state.db).unwrap_or_default(),
        "deploy_projects": deploy_projects,
        "cluster_nodes": cluster_nodes,
    });
    let pretty = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"lembara-backup.json\"".to_string(),
            ),
        ],
        pretty,
    )
        .into_response()
}

pub(super) async fn panel_import(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<PanelImportPayload>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let mut imported = 0usize;
    if let Some(alert_cfg) = payload.alerts {
        if notify::save_config(&state.db, &alert_cfg).is_ok() {
            imported += 1;
        }
    }
    if let Some(jobs) = payload.cron_jobs {
        let existing = cron::list_jobs(&state.db).unwrap_or_default();
        for j in jobs {
            let dup = existing.iter().any(|e| {
                e.name == j.name.trim()
                    && e.schedule == j.schedule.trim()
                    && e.command == j.command.trim()
            });
            if !dup && cron::create_job(&state.db, j).is_ok() {
                imported += 1;
            }
        }
    }
    if let Some(projs) = payload.deploy_projects {
        for p in projs {
            if deploy::create_project(&state.db, p).is_ok() {
                imported += 1;
            }
        }
    }
    if let Some(ns) = payload.cluster_nodes {
        for n in ns {
            if nodes::add_node(&state.db, state.config.effective_vault_key(), n).is_ok() {
                imported += 1;
            }
        }
    }
    state.db.log_audit(
        &claims.sub,
        &addr.ip().to_string(),
        "PANEL_IMPORT",
        "backup.json",
        "OK",
        &format!("{} item diimpor", imported),
    );
    Json(serde_json::json!({ "ok": true, "imported": imported })).into_response()
}

pub(super) async fn security_audit(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(audit::run_security_audit(&state).await).into_response()
}

pub(super) async fn alerts_get_config(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    let mut cfg = notify::load_config(&state.db);
    if claims.role != "admin" {
        cfg.bearer_token = String::new();
        cfg.webhook_url = String::new();
    }
    Json(cfg).into_response()
}

pub(super) async fn alerts_save_config(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<notify::AlertConfig>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match notify::save_config(&state.db, &payload) {
        Ok(()) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "ALERT_CONFIG_SAVE", &payload.provider, "OK", "Konfigurasi alert disimpan");
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn alerts_test(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
) -> impl IntoResponse {
    let claims = match require_operator(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let cfg = notify::load_config(&state.db);
    let host = sysinfo::System::host_name().unwrap_or_else(|| "server".to_string());
    let msg = format!(
        "[LEMBARA] Test alert dari {} berhasil pada {}.",
        host,
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
    );
    match notify::send_message(&cfg, &msg).await {
        Ok(res) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "ALERT_TEST", &cfg.provider, "OK", &res);
            Json(serde_json::json!({ "ok": true, "message": res })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "ALERT_TEST", &cfg.provider, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}
