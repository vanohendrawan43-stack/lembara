mod auth;
mod cluster;
mod cron;
mod database;
mod deploy;
mod docker;
mod files;
mod network;
mod nginx;
mod system;

use crate::auth::{verify_jwt, Claims, SESSION_COOKIE_NAME};
use crate::modules::{cron as cron_mod, deploy as deploy_mod, nodes, notify};
use crate::state::AppState;
use axum::{
    extract::DefaultBodyLimit,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub(super) struct LoginRequest {
    pub(super) username: String,
    pub(super) password: String,
    #[serde(default)]
    pub(super) totp_code: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct TotpVerifyRequest {
    pub(super) code: String,
}

#[derive(Deserialize)]
pub(super) struct TotpDisableRequest {
    pub(super) password: String,
}

#[derive(Deserialize)]
pub(super) struct CreateUserRequest {
    pub(super) username: String,
    pub(super) password: String,
    pub(super) role: String,
}

#[derive(Deserialize)]
pub(super) struct ChangePasswordRequest {
    pub(super) current_password: String,
    pub(super) new_password: String,
}

#[derive(Deserialize)]
pub(super) struct LogQuery {
    pub(super) lines: Option<usize>,
}

#[derive(Deserialize)]
pub(super) struct AuditQuery {
    pub(super) limit: Option<usize>,
}

#[derive(Deserialize)]
pub(super) struct MetricsQuery {
    pub(super) range: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct PathQuery {
    pub(super) path: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct ReadPathQuery {
    pub(super) path: String,
}

#[derive(Deserialize)]
pub(super) struct WriteFileRequest {
    pub(super) path: String,
    pub(super) content: String,
}

#[derive(Deserialize)]
pub(super) struct SinglePathRequest {
    pub(super) path: String,
}

#[derive(Deserialize)]
pub(super) struct DeleteFileRequest {
    pub(super) path: String,
    #[serde(default)]
    pub(super) permanent: bool,
}

#[derive(Deserialize)]
pub(super) struct TrashIdRequest {
    pub(super) id: i64,
}

#[derive(Deserialize)]
pub(super) struct RenameFileRequest {
    pub(super) path: String,
    pub(super) new_name: String,
}

#[derive(Deserialize)]
pub(super) struct CopyMoveRequest {
    pub(super) paths: Vec<String>,
    pub(super) dest_dir: String,
}

#[derive(Deserialize)]
pub(super) struct BatchDeleteRequest {
    pub(super) paths: Vec<String>,
    #[serde(default)]
    pub(super) permanent: bool,
}

#[derive(Deserialize)]
pub(super) struct BatchCompressRequest {
    pub(super) paths: Vec<String>,
    #[serde(default)]
    pub(super) archive_name: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct FileSearchQuery {
    pub(super) dir: String,
    pub(super) q: String,
    #[serde(default)]
    pub(super) content: bool,
}

#[derive(Deserialize)]
pub(super) struct RemoteDownloadRequest {
    pub(super) dir: String,
    pub(super) url: String,
    #[serde(default)]
    pub(super) filename: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct IssueSslRequest {
    pub(super) domain: String,
    pub(super) email: String,
}

#[derive(Deserialize)]
pub(super) struct DeleteBackupRequest {
    pub(super) filename: String,
}

#[derive(Deserialize)]
pub(super) struct ServiceLimitsRequest {
    pub(super) memory_max_mb: Option<u32>,
    pub(super) cpu_quota_percent: Option<u32>,
}

#[derive(Deserialize)]
pub(super) struct WebhookTokenQuery {
    pub(super) token: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct PanelExportQuery {
    #[serde(default)]
    pub(super) include_secrets: bool,
}

#[derive(Deserialize)]
pub(super) struct UploadDirQuery {
    pub(super) dir: String,
}

#[derive(Deserialize)]
pub(super) struct ChmodRequest {
    pub(super) path: String,
    pub(super) mode: String,
}

#[derive(Deserialize)]
pub(super) struct ToggleCronRequest {
    pub(super) enabled: bool,
}

#[derive(Deserialize)]
pub(super) struct VhostFileQuery {
    pub(super) file: String,
}

#[derive(Deserialize)]
pub(super) struct SiteLogQuery {
    pub(super) kind: Option<String>,
    pub(super) lines: Option<usize>,
}

#[derive(Deserialize)]
pub(super) struct SaveVhostRequest {
    pub(super) file: String,
    pub(super) content: String,
}

#[derive(Deserialize)]
pub(super) struct DeleteVhostRequest {
    pub(super) file: String,
}

#[derive(Deserialize)]
pub(super) struct BanIpRequest {
    pub(super) ip: String,
    #[serde(default)]
    pub(super) reason: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct RestoreBackupRequest {
    pub(super) filename: String,
    pub(super) target_db: String,
}

#[derive(Deserialize)]
pub(super) struct SqlQueryRequest {
    pub(super) database: String,
    pub(super) sql: String,
}

#[derive(Deserialize)]
pub(super) struct BackupDownloadQuery {
    pub(super) filename: String,
}

#[derive(Deserialize)]
pub(super) struct RootPasswordChangeRequest {
    pub(super) new_password: String,
}

#[derive(Deserialize)]
pub(super) struct BrowseTableQuery {
    pub(super) page: Option<usize>,
    pub(super) limit: Option<usize>,
    pub(super) sort_col: Option<String>,
    pub(super) sort_dir: Option<String>,
    pub(super) search: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct RemovePeerRequest {
    pub(super) interface: String,
    pub(super) public_key: String,
}

#[derive(Deserialize)]
pub(super) struct SystemLogsQuery {
    pub(super) source: String,
    pub(super) lines: Option<usize>,
    pub(super) filter: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct PanelImportPayload {
    pub(super) alerts: Option<notify::AlertConfig>,
    pub(super) cron_jobs: Option<Vec<cron_mod::CreateCronRequest>>,
    pub(super) deploy_projects: Option<Vec<deploy_mod::CreateProjectRequest>>,
    pub(super) cluster_nodes: Option<Vec<nodes::AddNodeRequest>>,
}

#[derive(Deserialize)]
pub(super) struct CloudUploadRequest {
    pub(super) source: String,
    pub(super) filename: String,
}

#[derive(Deserialize)]
pub(super) struct CloudDeleteObjectRequest {
    pub(super) key: String,
}

#[derive(Deserialize)]
pub(super) struct Fail2BanUnbanRequest {
    pub(super) jail: String,
    pub(super) ip: String,
}

#[derive(Deserialize)]
pub(super) struct Fail2BanPresetRequest {
    #[serde(default)]
    pub(super) preset: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct TamperToggleRequest {
    pub(super) lock: bool,
}

#[derive(Deserialize)]
pub(super) struct RedisConnQuery {
    pub(super) port: Option<u16>,
    pub(super) password: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct RedisKeysQuery {
    pub(super) port: Option<u16>,
    pub(super) password: Option<String>,
    pub(super) db: Option<u8>,
    pub(super) pattern: Option<String>,
    pub(super) count: Option<usize>,
}

#[derive(Deserialize)]
pub(super) struct RedisKeyQuery {
    pub(super) port: Option<u16>,
    pub(super) password: Option<String>,
    pub(super) db: Option<u8>,
    pub(super) key: String,
}

#[derive(Deserialize)]
pub(super) struct RedisDeleteKeyRequest {
    pub(super) port: Option<u16>,
    pub(super) password: Option<String>,
    pub(super) db: Option<u8>,
    pub(super) key: String,
}

#[derive(Deserialize)]
pub(super) struct RedisFlushRequest {
    pub(super) port: Option<u16>,
    pub(super) password: Option<String>,
    pub(super) db: Option<u8>,
}

#[derive(Serialize)]
pub(super) struct ApiError {
    pub(super) error: String,
}

pub(super) fn err_resp(status: StatusCode, msg: impl Into<String>) -> axum::response::Response {
    (status, Json(ApiError { error: msg.into() })).into_response()
}

pub(super) fn extract_claims(jar: &CookieJar, state: &AppState) -> Option<Claims> {
    let cookie = jar.get(SESSION_COOKIE_NAME)?;
    let claims = verify_jwt(cookie.value(), &state.config.jwt_secret)?;
    let user = state.db.find_user(&claims.sub).ok().flatten()?;
    if user.role != claims.role {
        return None;
    }
    Some(claims)
}

pub(super) fn require_admin(jar: &CookieJar, state: &AppState) -> Result<Claims, axum::response::Response> {
    let Some(claims) = extract_claims(jar, state) else {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "Unauthorized"));
    };
    if claims.role != "admin" {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "Aksi ini membutuhkan role admin",
        ));
    }
    Ok(claims)
}

pub(super) fn require_operator(jar: &CookieJar, state: &AppState) -> Result<Claims, axum::response::Response> {
    let Some(claims) = extract_claims(jar, state) else {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "Unauthorized"));
    };
    if !matches!(claims.role.as_str(), "admin" | "operator") {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "Role viewer hanya memiliki akses baca (read-only)",
        ));
    }
    Ok(claims)
}

pub fn api_router() -> Router<AppState> {
    Router::new()
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/auth/password", post(auth::change_password))
        .route("/auth/totp/setup", post(auth::totp_setup))
        .route("/auth/totp/verify", post(auth::totp_verify))
        .route("/auth/totp/disable", post(auth::totp_disable))
        .route("/users", get(auth::users_list).post(auth::users_create))
        .route("/users/{id}/delete", post(auth::users_delete))
        .route("/sftp/accounts", get(auth::sftp_list).post(auth::sftp_create))
        .route("/sftp/accounts/{id}/password", post(auth::sftp_update_password))
        .route("/sftp/accounts/{id}/delete", post(auth::sftp_delete))
        .route("/system/snapshot", get(system::system_snapshot))
        .route("/system/ws", get(system::system_ws))
        .route("/system/ports", get(system::system_ports))
        .route("/system/kill/{pid}", post(system::system_kill_pid))
        .route("/system/metrics", get(system::system_metrics))
        .route("/system/metrics/clear", post(system::system_metrics_clear))
        .route(
            "/system/update/config",
            get(cluster::update_get_config).post(cluster::update_save_config),
        )
        .route("/system/update/check", get(cluster::update_check))
        .route("/system/update/apply", post(cluster::update_apply))
        .route("/services", get(system::list_services))
        .route("/services/apps", get(system::list_managed_apps).post(system::create_managed_app))
        .route("/services/apps/{slug}/delete", post(system::delete_managed_app))
        .route("/services/{unit}/{action}", post(system::control_service))
        .route("/services/{unit}/logs", get(system::service_logs))
        .route("/services/{unit}/limits", post(system::service_limits))
        .route("/deploy/projects", get(deploy::deploy_list).post(deploy::deploy_create))
        .route("/deploy/projects/{id}/delete", post(deploy::deploy_delete))
        .route("/deploy/projects/{id}/run", post(deploy::deploy_run))
        .route("/deploy/projects/{id}/rollback", post(deploy::deploy_rollback))
        .route("/deploy/projects/{id}/runs", get(deploy::deploy_runs))
        .route("/webhooks/deploy/{id}", post(deploy::deploy_webhook))
        .route("/node/telemetry", get(cluster::node_telemetry))
        .route("/node/services", get(cluster::node_services))
        .route("/node/services/{unit}/{action}", post(cluster::node_service_control))
        .route("/node/containers", get(cluster::node_containers))
        .route("/node/containers/{id}/{action}", post(cluster::node_container_control))
        .route("/cluster/nodes", get(cluster::cluster_list).post(cluster::cluster_add))
        .route("/cluster/nodes/{id}/delete", post(cluster::cluster_delete))
        .route("/cluster/nodes/{id}/services", get(cluster::cluster_node_services))
        .route("/cluster/nodes/{id}/services/{unit}/{action}", post(cluster::cluster_node_service_control))
        .route("/cluster/nodes/{id}/containers", get(cluster::cluster_node_containers))
        .route("/cluster/nodes/{id}/containers/{cid}/{action}", post(cluster::cluster_node_container_control))
        .route("/store/apps", get(cluster::store_overview))
        .route("/store/install/{id}", post(cluster::store_install))
        .route("/store/uninstall/{id}", post(cluster::store_uninstall))
        .route("/store/jobs/{id}", get(cluster::store_job))
        .route("/store/cleanup", post(cluster::store_cleanup))
        .route("/tuner/overview", get(cluster::tuner_overview))
        .route("/tuner/{app}", post(cluster::tuner_apply))
        .route("/php/overview", get(cluster::php_overview))
        .route("/php/extension/install", post(cluster::php_install_extension))
        .route("/php/ini", post(cluster::php_update_ini))
        .route("/php/{version}/{action}", post(cluster::php_control_fpm))
        .route("/logs/system", get(cluster::system_logs))
        .route("/nginx/overview", get(nginx::nginx_overview))
        .route("/nginx/proxy", post(nginx::nginx_create_proxy))
        .route("/nginx/ssl", post(nginx::nginx_issue_ssl))
        .route("/nginx/vhost/read", get(nginx::nginx_vhost_read))
        .route("/nginx/vhost/save", post(nginx::nginx_vhost_save))
        .route("/nginx/vhost/delete", post(nginx::nginx_vhost_delete))
        .route("/nginx/traffic", get(nginx::nginx_traffic))
        .route("/nginx/ssl/certs", get(nginx::nginx_ssl_certs))
        .route("/nginx/ssl/renew", post(nginx::nginx_ssl_renew))
        .route("/nginx/php-versions", get(nginx::nginx_php_versions))
        .route("/nginx/sites/create", post(nginx::nginx_create_site))
        .route(
            "/nginx/sites/{file}/settings",
            get(nginx::nginx_get_site_settings).post(nginx::nginx_update_site_settings),
        )
        .route("/nginx/sites/{file}/logs", get(nginx::nginx_site_logs))
        .route("/files/list", get(files::files_list))
        .route("/files/read", get(files::files_read))
        .route("/files/write", post(files::files_write))
        .route("/files/mkdir", post(files::files_mkdir))
        .route("/files/delete", post(files::files_delete))
        .route("/files/download", get(files::files_download))
        .route(
            "/files/upload",
            post(files::files_upload).layer(DefaultBodyLimit::max(100 * 1024 * 1024)),
        )
        .route("/files/chmod", post(files::files_chmod))
        .route("/files/compress", post(files::files_compress))
        .route("/files/extract", post(files::files_extract))
        .route("/files/rename", post(files::files_rename))
        .route("/files/copy", post(files::files_copy))
        .route("/files/move", post(files::files_move))
        .route("/files/batch-delete", post(files::files_batch_delete))
        .route("/files/batch-compress", post(files::files_batch_compress))
        .route("/files/dir-size", get(files::files_dir_size))
        .route("/files/search", get(files::files_search))
        .route("/files/remote-download", post(files::files_remote_download))
        .route("/files/preview", get(files::files_preview))
        .route("/files/trash", get(files::files_trash_list))
        .route("/files/trash/restore", post(files::files_trash_restore))
        .route("/files/trash/delete", post(files::files_trash_delete))
        .route("/files/trash/empty", post(files::files_trash_empty))
        .route("/cron/jobs", get(cron::cron_list).post(cron::cron_create))
        .route("/cron/targets", get(cron::cron_targets))
        .route("/cron/jobs/{id}/update", post(cron::cron_update))
        .route("/cron/jobs/{id}/toggle", post(cron::cron_toggle))
        .route("/cron/jobs/{id}/run", post(cron::cron_run))
        .route("/cron/jobs/{id}/delete", post(cron::cron_delete))
        .route("/docker/containers", get(docker::docker_containers))
        .route("/docker/containers/{id}/{action}", post(docker::docker_control))
        .route("/docker/containers/{id}/logs", get(docker::docker_logs))
        .route("/docker/images", get(docker::docker_images))
        .route("/docker/prune", post(docker::docker_prune))
        .route("/docker/catalog", get(docker::docker_catalog))
        .route("/docker/stacks", get(docker::docker_stacks))
        .route("/docker/stacks/deploy", post(docker::docker_stack_deploy))
        .route("/docker/stacks/{name}/down", post(docker::docker_stack_down))
        .route("/docker/stacks/{name}/delete", post(docker::docker_stack_delete))
        .route("/databases/overview", get(database::db_overview))
        .route("/databases/create", post(database::db_create))
        .route(
            "/databases/root-password",
            get(database::db_get_root_password).post(database::db_set_root_password),
        )
        .route("/databases/{name}/credential", get(database::db_get_credential))
        .route("/databases/credential", post(database::db_update_credential))
        .route("/databases/{name}/drop", post(database::db_drop))
        .route("/databases/{name}/tables", get(database::db_list_tables))
        .route(
            "/databases/{name}/tables/{table}/structure",
            get(database::db_table_structure),
        )
        .route(
            "/databases/{name}/tables/{table}/browse",
            get(database::db_browse_table),
        )
        .route(
            "/databases/{name}/tables/{table}/export",
            get(database::db_export_table),
        )
        .route(
            "/databases/{name}/import",
            post(database::db_import_sql).layer(DefaultBodyLimit::max(100 * 1024 * 1024)),
        )
        .route("/databases/rows/insert", post(database::db_insert_row))
        .route("/databases/rows/update", post(database::db_update_row))
        .route("/databases/rows/delete", post(database::db_delete_row))
        .route("/databases/tables/create", post(database::db_create_table))
        .route("/databases/tables/column/add", post(database::db_add_column))
        .route("/databases/tables/column/drop", post(database::db_drop_column))
        .route("/databases/tables/index/add", post(database::db_add_index))
        .route("/databases/tables/index/drop", post(database::db_drop_index))
        .route("/databases/tables/op", post(database::db_table_op))
        .route("/databases/processlist", get(database::db_processlist))
        .route("/databases/processlist/{id}/kill", post(database::db_kill_query))
        .route("/databases/{name}/backup", post(database::db_backup))
        .route("/databases/backups/delete", post(database::db_delete_backup))
        .route("/databases/backups/download", get(database::db_download_backup))
        .route("/databases/backups/restore", post(database::db_restore_backup))
        .route("/databases/query", post(database::db_run_query))
        .route("/databases/pg/overview", get(database::pg_overview))
        .route("/databases/pg/create", post(database::pg_create))
        .route("/databases/pg/{name}/drop", post(database::pg_drop))
        .route("/databases/pg/{name}/backup", post(database::pg_backup))
        .route("/databases/pg/query", post(database::pg_query))
        .route("/databases/redis/overview", get(database::redis_overview))
        .route("/databases/redis/keys", get(database::redis_keys))
        .route("/databases/redis/key", get(database::redis_get_key))
        .route("/databases/redis/key/delete", post(database::redis_delete_key))
        .route("/databases/redis/flush", post(database::redis_flush))
        .route("/firewall/overview", get(network::fw_overview))
        .route("/firewall/rules", post(network::fw_add_rule))
        .route("/firewall/rules/{number}/delete", post(network::fw_delete_rule))
        .route("/firewall/ban", post(network::fw_ban_ip))
        .route("/wireguard/overview", get(network::wg_overview))
        .route("/wireguard/init", post(network::wg_init))
        .route("/wireguard/peers/add", post(network::wg_add_peer))
        .route("/wireguard/peers/remove", post(network::wg_remove_peer))
        .route("/panel/export", get(cluster::panel_export))
        .route("/panel/import", post(cluster::panel_import))
        .route("/security/audit", get(cluster::security_audit))
        .route("/security/waf", get(network::waf_get).post(network::waf_save))
        .route("/security/fail2ban", get(network::fail2ban_overview))
        .route("/security/fail2ban/unban", post(network::fail2ban_unban))
        .route("/security/fail2ban/preset", post(network::fail2ban_preset))
        .route("/security/tamper", get(network::tamper_list).post(network::tamper_upsert))
        .route("/security/tamper/{id}/toggle", post(network::tamper_toggle))
        .route("/security/tamper/{id}/delete", post(network::tamper_delete))
        .route("/alerts/config", get(cluster::alerts_get_config).post(cluster::alerts_save_config))
        .route("/alerts/test", post(cluster::alerts_test))
        .route("/tasks", get(cluster::tasks_list))
        .route("/tasks/{id}", get(cluster::tasks_get))
        .route("/tasks/clear", post(cluster::tasks_clear))
        .route("/cloud/config", get(cluster::cloud_get_config).post(cluster::cloud_save_config))
        .route("/cloud/test", post(cluster::cloud_test))
        .route("/cloud/objects", get(cluster::cloud_objects))
        .route("/cloud/objects/delete", post(cluster::cloud_delete_object))
        .route("/cloud/upload", post(cluster::cloud_upload))
        .route("/terminal/ws", get(system::terminal_ws))
        .route("/audit", get(system::audit_logs))
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{hash_password, issue_jwt};
    use crate::config::LembaraConfig;
    use crate::db::Database;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{header, Method, Request};
    use std::net::SocketAddr;
    use tower::ServiceExt;

    fn test_state() -> AppState {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lembara_api_test_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let cfg = LembaraConfig::default_with_dir(tmp_dir.clone());
        let db = Database::open(&cfg.db_path()).expect("open temp sqlite db");
        let hash = hash_password("AdminPass1234!").expect("hash");
        db.create_user("admin", &hash, "admin").expect("create admin");
        db.create_user("ops", &hash, "operator").expect("create ops");
        db.create_user("view", &hash, "viewer").expect("create viewer");
        AppState::new(cfg, db)
    }

    fn cookie_for(state: &AppState, user: &str, role: &str) -> String {
        let jwt = issue_jwt(user, role, &state.config.jwt_secret, 1).expect("jwt");
        format!("{}={}", SESSION_COOKIE_NAME, jwt)
    }

    fn req_with_addr(method: Method, uri: &str, cookie: Option<&str>, body: &str) -> Request<Body> {
        let mut b = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        if !body.is_empty() {
            b = b.header(header::CONTENT_TYPE, "application/json");
        }
        let mut req = b.body(Body::from(body.to_string())).expect("request");
        let addr: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        req
    }

    #[tokio::test]
    async fn test_unauthenticated_returns_401() {
        let state = test_state();
        let app = api_router().with_state(state);

        for uri in ["/auth/me", "/users", "/files/list?path=/", "/databases/overview", "/cron/jobs"] {
            let resp = app
                .clone()
                .oneshot(req_with_addr(Method::GET, uri, None, ""))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "URI {} should return 401", uri);
        }
    }

    #[tokio::test]
    async fn test_viewer_rbac_read_ok_and_write_403() {
        let state = test_state();
        let cookie = cookie_for(&state, "view", "viewer");
        let app = api_router().with_state(state);

        // Read-only endpoints allowed
        for uri in ["/auth/me", "/cron/jobs", "/deploy/projects", "/alerts/config"] {
            let resp = app
                .clone()
                .oneshot(req_with_addr(Method::GET, uri, Some(&cookie), ""))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "viewer GET {} should be 200", uri);
        }

        // Operator action -> 403
        let resp = app
            .clone()
            .oneshot(req_with_addr(
                Method::POST,
                "/cron/jobs/1/toggle",
                Some(&cookie),
                r#"{"enabled":true}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Admin endpoints -> 403
        for uri in ["/users", "/files/list?path=/", "/databases/root-password", "/databases/processlist"] {
            let resp = app
                .clone()
                .oneshot(req_with_addr(Method::GET, uri, Some(&cookie), ""))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "viewer GET {} should be 403", uri);
        }
    }

    #[tokio::test]
    async fn test_operator_cannot_access_admin_endpoints() {
        let state = test_state();
        let cookie = cookie_for(&state, "ops", "operator");
        let app = api_router().with_state(state);

        for uri in [
            "/files/list?path=/",
            "/users",
            "/databases/root-password",
            "/databases/processlist",
            "/databases/testdb/tables",
        ] {
            let resp = app
                .clone()
                .oneshot(req_with_addr(Method::GET, uri, Some(&cookie), ""))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "operator GET {} should be 403", uri);
        }

        let resp = app
            .clone()
            .oneshot(req_with_addr(
                Method::POST,
                "/docker/stacks/deploy",
                Some(&cookie),
                r#"{"name":"pwn","yaml":"services:{}"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_login_rate_limiter_blocks_after_5_failures() {
        let state = test_state();
        let app = api_router().with_state(state);

        for attempt in 1..=5 {
            let resp = app
                .clone()
                .oneshot(req_with_addr(
                    Method::POST,
                    "/auth/login",
                    None,
                    r#"{"username":"admin","password":"wrong-password"}"#,
                ))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "attempt {}", attempt);
        }

        let blocked = app
            .oneshot(req_with_addr(
                Method::POST,
                "/auth/login",
                None,
                r#"{"username":"admin","password":"AdminPass1234!"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn test_files_preview_pdf_headers_preserved_under_if_not_present() {
        use axum::http::HeaderValue;
        use tower_http::set_header::SetResponseHeaderLayer;

        let state = test_state();
        let pdf_path = state.config.data_dir.join("sample.pdf");
        std::fs::write(&pdf_path, b"%PDF-1.4\n%%EOF\n").unwrap();
        let cookie = cookie_for(&state, "admin", "admin");

        let app = api_router()
            .layer(SetResponseHeaderLayer::if_not_present(
                header::X_FRAME_OPTIONS,
                HeaderValue::from_static("DENY"),
            ))
            .layer(SetResponseHeaderLayer::if_not_present(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'"),
            ))
            .with_state(state);

        let uri = format!(
            "/files/preview?path={}",
            pdf_path.to_string_lossy().replace('\\', "%5C")
        );
        let resp = app
            .oneshot(req_with_addr(Method::GET, &uri, Some(&cookie), ""))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
            "SAMEORIGIN"
        );
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("object-src 'self'"));
        assert!(!csp.contains("sandbox"));
    }

    #[tokio::test]
    async fn test_viewer_rbac_hardening_paket1() {
        use axum::body::to_bytes;

        let state = test_state();
        let _ = cron_mod::create_job(
            &state.db,
            cron_mod::CreateCronRequest {
                name: "secret-job".to_string(),
                schedule: "0 2 * * *".to_string(),
                command: "curl -H 'Authorization: Bearer SUPERSECRET' https://example.com".to_string(),
                job_type: "shell".to_string(),
                preset_config: "{}".to_string(),
                retention_count: 7,
            },
        );
        let cookie = cookie_for(&state, "view", "viewer");
        let app = api_router().with_state(state);

        // Sensitive endpoints must return 403 for viewer (SEC-02)
        for uri in ["/sftp/accounts", "/nginx/vhost/read?file=default.conf", "/docker/stacks"] {
            let resp = app
                .clone()
                .oneshot(req_with_addr(Method::GET, uri, Some(&cookie), ""))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "viewer GET {} must be 403", uri);
        }

        // Cron job shell command must be redacted for viewer
        let resp = app
            .clone()
            .oneshot(req_with_addr(Method::GET, "/cron/jobs", Some(&cookie), ""))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains("SUPERSECRET"), "shell secret leaked to viewer: {}", text);
        assert!(text.contains("[REDACTED]"));
    }
}
