use super::{
    err_resp, extract_claims, require_admin, require_operator, BackupDownloadQuery,
    BrowseTableQuery, DeleteBackupRequest, RestoreBackupRequest, RootPasswordChangeRequest,
    SqlQueryRequest,
};
use crate::modules::{database, files};
use crate::state::AppState;
use axum::{
    body::Body,
    extract::{ConnectInfo, Multipart, Path, Query, State},
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use std::net::SocketAddr;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

pub(super) async fn db_overview(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(database::get_overview(&state.config.data_dir, &state.db).await).into_response()
}

pub(super) async fn db_create(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<database::CreateDbRequest>,
) -> impl IntoResponse {
    let claims = match require_operator(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let name = payload.name.clone();
    match database::create_database(&state.db, state.config.effective_vault_key(), payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_CREATE", &name, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_CREATE", &name, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn db_backup(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let claims = match require_operator(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match database::backup_database(&state.config.data_dir, &name).await {
        Ok(bk) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "DB_BACKUP",
                &name,
                "OK",
                &format!("Backup {} ({} bytes)", bk.name, bk.size_bytes),
            );
            Json(serde_json::json!({ "ok": true, "backup": bk })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_BACKUP", &name, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn db_delete_backup(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<DeleteBackupRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match database::delete_backup(&state.config.data_dir, &payload.filename) {
        Ok(()) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_BACKUP_DELETE", &payload.filename, "OK", "Backup dihapus");
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_download_backup(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<BackupDownloadQuery>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    let (target, safe, size) = match database::prepare_backup_file(&state.config.data_dir, &q.filename) {
        Ok(meta) => meta,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let file = match tokio::fs::File::open(&target).await {
        Ok(f) => f,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("Gagal membuka backup: {}", e)),
    };
    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/gzip".to_string()),
            (header::CONTENT_LENGTH, size.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", safe)),
        ],
        body,
    )
        .into_response()
}

pub(super) async fn db_restore_backup(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<RestoreBackupRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match database::restore_backup(&state.config.data_dir, &payload.filename, &payload.target_db).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_RESTORE", &payload.target_db, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_RESTORE", &payload.target_db, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn db_run_query(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<SqlQueryRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match database::run_sql_query(&payload.database, &payload.sql).await {
        Ok(res) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_QUERY", &payload.database, "OK", &format!("{} rows", res.row_count));
            Json(res).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_get_root_password(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    state.db.log_audit(
        &claims.sub,
        &addr.ip().to_string(),
        "DB_ROOT_PASSWORD_VIEW",
        "root",
        "OK",
        "Melihat password global MariaDB root",
    );
    match database::read_root_password() {
        Some(password) => Json(serde_json::json!({ "password": password })).into_response(),
        None => err_resp(StatusCode::NOT_FOUND, "/root/.my.cnf tidak ditemukan atau belum berisi password"),
    }
}

pub(super) async fn db_set_root_password(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<RootPasswordChangeRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match database::change_root_password(&payload.new_password).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_ROOT_PASSWORD_CHANGE", "root", "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_ROOT_PASSWORD_CHANGE", "root", "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn db_get_credential(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match database::get_db_credential(
        &state.db,
        state.config.effective_vault_key(),
        &state.config.jwt_secret,
        &name,
    ) {
        Ok(Some((username, password, host))) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_CRED_VIEW", &name, "OK", "Melihat password database");
            Json(serde_json::json!({ "found": true, "db_name": name, "username": username, "password": password, "host": host })).into_response()
        }
        Ok(None) => Json(serde_json::json!({ "found": false, "db_name": name })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn db_update_credential(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<database::UpdateDbCredRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let name = payload.db_name.clone();
    match database::update_db_credential(&state.db, state.config.effective_vault_key(), payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_CRED_UPDATE", &name, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_CRED_UPDATE", &name, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn db_drop(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match database::drop_database(&state.db, &name).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_DROP", &name, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_DROP", &name, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn db_list_tables(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    match database::list_tables(&name).await {
        Ok(tables) => Json(serde_json::json!({ "tables": tables })).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_table_structure(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((name, table)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    match database::get_table_structure(&name, &table).await {
        Ok(structure) => Json(structure).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_browse_table(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((name, table)): Path<(String, String)>,
    Query(q): Query<BrowseTableQuery>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    match database::browse_table(
        &name,
        &table,
        q.page.unwrap_or(1),
        q.limit.unwrap_or(50),
        q.sort_col.as_deref(),
        q.sort_dir.as_deref(),
        q.search.as_deref(),
    )
    .await
    {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_insert_row(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<database::RowMutationRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("{}.{}", payload.db, payload.table);
    match database::insert_row(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_ROW_INSERT", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_update_row(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<database::RowMutationRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("{}.{}", payload.db, payload.table);
    match database::update_row(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_ROW_UPDATE", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_delete_row(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<database::DeleteRowRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("{}.{}", payload.db, payload.table);
    match database::delete_row(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_ROW_DELETE", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_create_table(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<database::CreateTableRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("{}.{}", payload.db, payload.table);
    match database::create_table(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_TABLE_CREATE", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_add_column(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<database::AddColumnRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("{}.{}.{}", payload.db, payload.table, payload.name);
    match database::add_column(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_COL_ADD", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_drop_column(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<database::DropColumnRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("{}.{}.{}", payload.db, payload.table, payload.column);
    match database::drop_column(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_COL_DROP", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_add_index(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<database::IndexActionRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("{}.{}.{}", payload.db, payload.table, payload.index_name);
    match database::add_index(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_INDEX_ADD", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_drop_index(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<database::IndexActionRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("{}.{}.{}", payload.db, payload.table, payload.index_name);
    match database::drop_index(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_INDEX_DROP", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_table_op(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<database::TableOpRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("{}.{}", payload.db, payload.table);
    let op = payload.op.to_uppercase();
    match database::table_operation(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), &format!("DB_TABLE_{}", op), &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_export_table(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((name, table)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    match database::export_table_sql(&name, &table).await {
        Ok(bytes) => {
            let fname = format!("{}_{}.sql", name, table).replace('"', "");
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/sql".to_string()),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{}\"", fname),
                    ),
                ],
                bytes,
            )
                .into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_import_sql(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(name): Path<String>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let tmp_dir = state.config.data_dir.join("tmp");
    if let Err(e) = tokio::fs::create_dir_all(&tmp_dir).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Gagal membuat folder tmp: {}", e));
    }

    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    format!("Stream multipart import SQL terputus: {}", e),
                );
            }
        };
        let fname = field
            .file_name()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "import.sql".to_string());
        let temp_path = tmp_dir.join(format!(
            "sql_import_{}_{}.tmp",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            rand::random::<u32>()
        ));
        let mut out_file = match tokio::fs::File::create(&temp_path).await {
            Ok(f) => f,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Gagal membuat tmp file: {}", e)),
        };

        let mut total: u64 = 0;
        let mut stream_err: Option<String> = None;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    total += chunk.len() as u64;
                    if total > files::MAX_DOWNLOAD_BYTES {
                        stream_err = Some("File import SQL melebihi batas 100 MB".to_string());
                        break;
                    }
                    if let Err(e) = out_file.write_all(&chunk).await {
                        stream_err = Some(format!("Gagal menulis file sementara: {}", e));
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    stream_err = Some(format!("Transfer file SQL terputus: {}", e));
                    break;
                }
            }
        }
        let _ = out_file.flush().await;
        drop(out_file);

        if let Some(e) = stream_err {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return err_resp(StatusCode::BAD_REQUEST, e);
        }
        if total == 0 {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return err_resp(StatusCode::BAD_REQUEST, "File SQL kosong");
        }

        let res = database::import_sql_file(&name, &fname, &temp_path).await;
        let _ = tokio::fs::remove_file(&temp_path).await;

        return match res {
            Ok(msg) => {
                state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_IMPORT_SQL", &name, "OK", &msg);
                Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
            }
            Err(e) => {
                state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_IMPORT_SQL", &name, "FAILED", &e);
                err_resp(StatusCode::BAD_REQUEST, e)
            }
        };
    }
    err_resp(StatusCode::BAD_REQUEST, "Tidak ada file yang diunggah")
}

pub(super) async fn db_processlist(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    match database::get_processlist().await {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn db_kill_query(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match database::kill_query(id).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "DB_KILL_QUERY", &id.to_string(), "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

// --- PostgreSQL Endpoints ---

pub(super) async fn pg_overview(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(crate::modules::pg_redis::pg_overview(&state.config.data_dir).await).into_response()
}

pub(super) async fn pg_create(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<crate::modules::pg_redis::PgCreateDbRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let name = payload.name.clone();
    match crate::modules::pg_redis::pg_create_database(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "PG_CREATE_DB", &name, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn pg_drop(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match crate::modules::pg_redis::pg_drop_database(&name).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "PG_DROP_DB", &name, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn pg_backup(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match crate::modules::pg_redis::pg_backup_database(&state.config.data_dir, &name).await {
        Ok(bk) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "PG_BACKUP", &name, "OK", &bk.name);
            Json(serde_json::json!({ "ok": true, "backup": bk })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn pg_query(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<crate::modules::pg_redis::PgQueryRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let db_name = payload.database.clone();
    match crate::modules::pg_redis::pg_run_query(payload).await {
        Ok(res) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "PG_QUERY", &db_name, "OK", &format!("{} rows", res.rows.len()));
            Json(res).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

// --- Redis Explorer Endpoints ---

fn extract_redis_password(headers: &axum::http::HeaderMap, query_pw: Option<&str>) -> Option<String> {
    if let Some(h) = headers
        .get("X-Redis-Password")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(h.to_string());
    }
    query_pw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

pub(super) async fn redis_overview(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    Query(q): Query<super::RedisConnQuery>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    let port = q.port.unwrap_or(6379);
    let pw = extract_redis_password(&headers, q.password.as_deref());
    Json(crate::modules::pg_redis::redis_overview(port, pw.as_deref()).await).into_response()
}

pub(super) async fn redis_keys(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    Query(q): Query<super::RedisKeysQuery>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    let port = q.port.unwrap_or(6379);
    let db = q.db.unwrap_or(0);
    let pat = q.pattern.unwrap_or_else(|| "*".to_string());
    let count = q.count.unwrap_or(100);
    let pw = extract_redis_password(&headers, q.password.as_deref());
    match crate::modules::pg_redis::redis_scan_keys(port, pw.as_deref(), db, &pat, count).await {
        Ok(keys) => Json(serde_json::json!({ "keys": keys })).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn redis_get_key(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    Query(q): Query<super::RedisKeyQuery>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    let port = q.port.unwrap_or(6379);
    let db = q.db.unwrap_or(0);
    let pw = extract_redis_password(&headers, q.password.as_deref());
    match crate::modules::pg_redis::redis_get_key(port, pw.as_deref(), db, &q.key).await {
        Ok(val) => Json(val).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn redis_delete_key(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<super::RedisDeleteKeyRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let port = payload.port.unwrap_or(6379);
    let db = payload.db.unwrap_or(0);
    match crate::modules::pg_redis::redis_delete_key(port, payload.password.as_deref(), db, &payload.key).await {
        Ok(deleted) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "REDIS_DEL_KEY", &payload.key, "OK", &format!("db={} deleted={}", db, deleted));
            Json(serde_json::json!({ "ok": true, "deleted": deleted })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn redis_flush(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<super::RedisFlushRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let port = payload.port.unwrap_or(6379);
    let db = payload.db.unwrap_or(0);
    match crate::modules::pg_redis::redis_flush_db(port, payload.password.as_deref(), db).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "REDIS_FLUSHDB", &format!("port={} db={}", port, db), "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}
