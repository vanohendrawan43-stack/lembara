use super::{
    err_resp, extract_claims, require_admin, require_operator, CloudDeleteObjectRequest,
    CloudUploadRequest, PanelExportQuery, PanelImportPayload, SystemLogsQuery,
};
use crate::auth::constant_time_eq;
use crate::modules::{audit, cloud_backup, cron, deploy, docker, logs, monitor, nodes, notify, php, store, systemd, tasks, tuner, updater};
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

fn verify_node_token(headers: &HeaderMap, state: &AppState) -> bool {
    let provided = headers
        .get("X-Lembara-Node-Token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    constant_time_eq(provided, &state.config.node_token)
}

pub(super) async fn node_services(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if !verify_node_token(&headers, &state) {
        return err_resp(StatusCode::UNAUTHORIZED, "Node token tidak valid");
    }
    let services = systemd::list_services().await;
    let apps = systemd::list_managed_apps().await;
    Json(serde_json::json!({
        "supported": services.supported,
        "services": services.services,
        "apps": apps,
        "message": services.message,
    }))
    .into_response()
}

pub(super) async fn node_service_control(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((unit, action_str)): Path<(String, String)>,
) -> impl IntoResponse {
    if !verify_node_token(&headers, &state) {
        return err_resp(StatusCode::UNAUTHORIZED, "Node token tidak valid");
    }
    let Some(action) = systemd::ServiceAction::parse(&action_str) else {
        return err_resp(StatusCode::BAD_REQUEST, "Aksi service tidak valid");
    };
    match systemd::control_service(&unit, action).await {
        Ok(msg) => {
            state.db.log_audit(
                "cluster-master",
                &addr.ip().to_string(),
                "CLUSTER_REMOTE_SERVICE",
                &format!("{}:{}", unit, action.as_str()),
                "OK",
                &msg,
            );
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(
                "cluster-master",
                &addr.ip().to_string(),
                "CLUSTER_REMOTE_SERVICE",
                &format!("{}:{}", unit, action.as_str()),
                "FAILED",
                &e,
            );
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn node_containers(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if !verify_node_token(&headers, &state) {
        return err_resp(StatusCode::UNAUTHORIZED, "Node token tidak valid");
    }
    Json(docker::list_containers().await).into_response()
}

pub(super) async fn node_container_control(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((cid, action)): Path<(String, String)>,
) -> impl IntoResponse {
    if !verify_node_token(&headers, &state) {
        return err_resp(StatusCode::UNAUTHORIZED, "Node token tidak valid");
    }
    if !matches!(action.as_str(), "start" | "stop" | "restart") {
        return err_resp(StatusCode::BAD_REQUEST, "Aksi container tidak valid");
    }
    match docker::control_container(&cid, &action).await {
        Ok(msg) => {
            state.db.log_audit(
                "cluster-master",
                &addr.ip().to_string(),
                "CLUSTER_REMOTE_DOCKER",
                &format!("{}:{}", cid, action),
                "OK",
                &msg,
            );
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(
                "cluster-master",
                &addr.ip().to_string(),
                "CLUSTER_REMOTE_DOCKER",
                &format!("{}:{}", cid, action),
                "FAILED",
                &e,
            );
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn cluster_node_services(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    let Some(node) = nodes::get_node(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
        id,
    )
    .ok()
    .flatten() else {
        return err_resp(StatusCode::NOT_FOUND, "Node tidak ditemukan");
    };
    match nodes::fetch_node_services(&node).await {
        Ok(val) => Json(val).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e),
    }
}

pub(super) async fn cluster_node_service_control(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path((id, unit, action)): Path<(i64, String, String)>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(node) = nodes::get_node(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
        id,
    )
    .ok()
    .flatten() else {
        return err_resp(StatusCode::NOT_FOUND, "Node tidak ditemukan");
    };
    let target = format!("{}:{}:{}", node.name, unit, action);
    match nodes::control_node_service(&node, &unit, &action).await {
        Ok(val) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CLUSTER_PROXY_SERVICE", &target, "OK", "Remote service action");
            Json(val).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CLUSTER_PROXY_SERVICE", &target, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn cluster_node_containers(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    let Some(node) = nodes::get_node(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
        id,
    )
    .ok()
    .flatten() else {
        return err_resp(StatusCode::NOT_FOUND, "Node tidak ditemukan");
    };
    match nodes::fetch_node_containers(&node).await {
        Ok(val) => Json(val).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e),
    }
}

pub(super) async fn cluster_node_container_control(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path((id, cid, action)): Path<(i64, String, String)>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(node) = nodes::get_node(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
        id,
    )
    .ok()
    .flatten() else {
        return err_resp(StatusCode::NOT_FOUND, "Node tidak ditemukan");
    };
    let target = format!("{}:{}:{}", node.name, cid, action);
    match nodes::control_node_container(&node, &cid, &action).await {
        Ok(val) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CLUSTER_PROXY_DOCKER", &target, "OK", "Remote docker action");
            Json(val).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CLUSTER_PROXY_DOCKER", &target, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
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
    let mut alerts = notify::load_config_vault(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
    );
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
    if let Some(mut alert_cfg) = payload.alerts {
        if alert_cfg.bearer_token.trim().is_empty() {
            let existing_alert = notify::load_config_vault(
                &state.db,
                state.config.effective_vault_key(),
                &state.config.jwt_secret,
            );
            alert_cfg.bearer_token = existing_alert.bearer_token;
        }
        if notify::save_config_vault(&state.db, state.config.effective_vault_key(), &alert_cfg).is_ok() {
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
    let mut cfg = notify::load_config_vault(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
    );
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
    match notify::save_config_vault(&state.db, state.config.effective_vault_key(), &payload) {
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
    let cfg = notify::load_config_vault(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
    );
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

pub(super) async fn tasks_list(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match tasks::list_tasks(&state.db, 30) {
        Ok(list) => {
            let running_count = list.iter().filter(|t| t.status == "running").count();
            Json(serde_json::json!({ "tasks": list, "running_count": running_count })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn tasks_get(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match tasks::get_task(&state.db, &id) {
        Ok(Some(task)) => Json(task).into_response(),
        Ok(None) => err_resp(StatusCode::NOT_FOUND, "Task tidak ditemukan"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn tasks_clear(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match tasks::clear_finished_tasks(&state.db) {
        Ok(deleted) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "TASKS_CLEAR",
                "background_tasks",
                "OK",
                &format!("{} riwayat task dibersihkan", deleted),
            );
            Json(serde_json::json!({ "ok": true, "deleted": deleted })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn cloud_get_config(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    Json(cloud_backup::load_config_view(&state.db)).into_response()
}

pub(super) async fn cloud_save_config(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<cloud_backup::SaveCloudS3Request>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match cloud_backup::save_config(&state.db, state.config.effective_vault_key(), payload) {
        Ok(view) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "CLOUD_CONFIG_SAVE",
                &view.bucket,
                "OK",
                "Konfigurasi Cloud Backup S3/R2 disimpan",
            );
            Json(serde_json::json!({ "ok": true, "config": view })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn cloud_test(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match cloud_backup::test_connection(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
    )
    .await
    {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CLOUD_TEST", "s3", "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "CLOUD_TEST", "s3", "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn cloud_objects(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    match cloud_backup::list_remote_objects(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
    )
    .await
    {
        Ok(objects) => Json(serde_json::json!({ "objects": objects })).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn cloud_upload(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<CloudUploadRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let local_path = match cloud_backup::resolve_local_backup_path(
        &state.config.data_dir,
        payload.source.trim(),
        payload.filename.trim(),
    ) {
        Ok(p) => p,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let title = format!("Upload Cloud: {}", payload.filename.trim());
    let task_id = match tasks::create_task(&state.db, "cloud_upload", &title, &claims.sub) {
        Ok(id) => id,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    state.db.log_audit(
        &claims.sub,
        &addr.ip().to_string(),
        "CLOUD_UPLOAD",
        payload.filename.trim(),
        "OK",
        &format!("Task {} dimulai", task_id),
    );

    let db = state.db.clone();
    let primary_key = state.config.effective_vault_key().to_string();
    let fallback_key = state.config.jwt_secret.clone();
    let remote_name = format!("{}/{}", payload.source.trim(), payload.filename.trim());
    let tid = task_id.clone();

    tokio::spawn(async move {
        tasks::update_progress(&db, &tid, 15, &format!("Menyiapkan streaming upload '{}'...", remote_name));
        match cloud_backup::upload_file_to_s3(&db, &primary_key, &fallback_key, &local_path, &remote_name).await {
            Ok(msg) => tasks::finish_task(&db, &tid, true, &msg),
            Err(e) => tasks::finish_task(&db, &tid, false, &format!("ERROR: {}", e)),
        }
    });

    Json(serde_json::json!({ "ok": true, "task_id": task_id })).into_response()
}

pub(super) async fn cloud_delete_object(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<CloudDeleteObjectRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match cloud_backup::delete_remote_object(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
        &payload.key,
    )
    .await
    {
        Ok(msg) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "CLOUD_OBJECT_DELETE",
                payload.key.trim(),
                "OK",
                &msg,
            );
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "CLOUD_OBJECT_DELETE",
                payload.key.trim(),
                "FAILED",
                &e,
            );
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn tuner_overview(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(tuner::get_overview()).into_response()
}

pub(super) async fn tuner_apply(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(app): Path<String>,
    Json(payload): Json<serde_json::Value>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let res = match app.trim().to_ascii_lowercase().as_str() {
        "nginx" => match serde_json::from_value::<tuner::NginxTuning>(payload) {
            Ok(cfg) => tuner::apply_nginx_tuning(cfg).await,
            Err(e) => Err(format!("Payload Nginx tidak valid: {}", e)),
        },
        "mariadb" => match serde_json::from_value::<tuner::MariaDbTuning>(payload) {
            Ok(cfg) => tuner::apply_mariadb_tuning(cfg).await,
            Err(e) => Err(format!("Payload MariaDB tidak valid: {}", e)),
        },
        "redis" => match serde_json::from_value::<tuner::RedisTuning>(payload) {
            Ok(cfg) => tuner::apply_redis_tuning(cfg).await,
            Err(e) => Err(format!("Payload Redis tidak valid: {}", e)),
        },
        _ => Err("Target tuner harus 'nginx', 'mariadb', atau 'redis'".to_string()),
    };
    match res {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "APP_TUNE", &app, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "APP_TUNE", &app, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn php_overview(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(php::get_php_overview().await).into_response()
}

pub(super) async fn php_install_extension(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<php::InstallPhpExtRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("php{}-{}", payload.version.trim(), payload.extension.trim());
    match php::start_install_php_extension(&state.db, &payload.version, &payload.extension, &claims.sub) {
        Ok(task_id) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "PHP_EXT_INSTALL", &target, "OK", &task_id);
            Json(serde_json::json!({ "ok": true, "task_id": task_id })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn php_update_ini(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<php::PhpIniUpdateRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let ver = payload.version.clone();
    match php::update_php_ini(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "PHP_INI_SAVE", &ver, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn php_control_fpm(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path((version, action)): Path<(String, String)>,
) -> impl IntoResponse {
    let claims = match require_operator(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("php{}-fpm:{}", version, action);
    match php::control_php_fpm(&version, &action).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "PHP_FPM_CTRL", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

// --- Self-Updater Endpoints ---

pub(super) async fn update_get_config(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    Json(updater::load_config_view(&state.db)).into_response()
}

pub(super) async fn update_save_config(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<updater::SaveUpdaterConfigRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match updater::save_config(&state.db, state.config.effective_vault_key(), payload) {
        Ok(view) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "UPDATER_CONFIG_SAVE",
                &view.repo,
                "OK",
                if view.has_token { "Repo + token terenkripsi disimpan" } else { "Repo disimpan (public)" },
            );
            Json(serde_json::json!({ "ok": true, "config": view })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn update_check(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match updater::check_for_update(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
        None,
        None,
    )
    .await
    {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn update_apply(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let task_id = tasks::create_task(
        &state.db,
        "self_update",
        "Self-Update Panel LEMBARA",
        &claims.sub,
    )
    .ok();
    if let Some(ref tid) = task_id {
        tasks::update_progress(&state.db, tid, 20, "Mengunduh rilis terbaru & verifikasi SHA-256...");
    }

    match updater::apply_self_update(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
        None,
        None,
        None,
    )
    .await
    {
        Ok(res) => {
            let detail = format!("{} -> {} (sha256: {})", res.from_version, res.to_version, &res.sha256[..16]);
            if let Some(ref tid) = task_id {
                tasks::finish_task(&state.db, tid, true, &format!("Update selesai: {}. Restarting service...", detail));
            }
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "PANEL_SELF_UPDATE",
                &res.to_version,
                "OK",
                &detail,
            );
            updater::schedule_service_restart();
            Json(res).into_response()
        }
        Err(e) => {
            if let Some(ref tid) = task_id {
                tasks::finish_task(&state.db, tid, false, &format!("ERROR: {}", e));
            }
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "PANEL_SELF_UPDATE",
                "lembara",
                "FAILED",
                &e,
            );
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}
