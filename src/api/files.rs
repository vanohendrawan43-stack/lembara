use super::{
    err_resp, require_admin, BatchCompressRequest, BatchDeleteRequest, ChmodRequest,
    CopyMoveRequest, DeleteFileRequest, FileSearchQuery, PathQuery, ReadPathQuery,
    RemoteDownloadRequest, RenameFileRequest, SinglePathRequest, TrashIdRequest, UploadDirQuery,
    WriteFileRequest,
};
use crate::modules::files;
use crate::state::AppState;
use axum::{
    body::Body,
    extract::{ConnectInfo, Multipart, Query, State},
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use std::net::SocketAddr;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

pub(super) async fn files_list(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<PathQuery>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    match tokio::task::spawn_blocking(move || files::list_dir(q.path.as_deref())).await {
        Ok(Ok(listing)) => Json(listing).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_read(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<ReadPathQuery>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    match tokio::task::spawn_blocking(move || files::read_text_file(&q.path)).await {
        Ok(Ok((path, content))) => Json(serde_json::json!({ "path": path, "content": content })).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_write(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<WriteFileRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = payload.path.clone();
    match tokio::task::spawn_blocking(move || files::write_text_file(&payload.path, &payload.content)).await {
        Ok(Ok(saved)) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "FILE_WRITE",
                &saved,
                "OK",
                "File disimpan",
            );
            Json(serde_json::json!({ "ok": true, "path": saved })).into_response()
        }
        Ok(Err(e)) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FILE_WRITE", &target, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_mkdir(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<SinglePathRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = payload.path.clone();
    match tokio::task::spawn_blocking(move || files::create_directory(&payload.path)).await {
        Ok(Ok(created)) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FILE_MKDIR", &created, "OK", "Folder dibuat");
            Json(serde_json::json!({ "ok": true, "path": created })).into_response()
        }
        Ok(Err(e)) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FILE_MKDIR", &target, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<DeleteFileRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = payload.path.clone();
    let permanent = payload.permanent;
    if permanent {
        match tokio::task::spawn_blocking(move || files::delete_entry(&payload.path)).await {
            Ok(Ok(removed)) => {
                state.db.log_audit(
                    &claims.sub,
                    &addr.ip().to_string(),
                    "FILE_DELETE_PERMANENT",
                    &removed,
                    "OK",
                    "Dihapus permanen",
                );
                Json(serde_json::json!({ "ok": true, "path": removed, "trashed": false }))
                    .into_response()
            }
            Ok(Err(e)) => {
                state.db.log_audit(
                    &claims.sub,
                    &addr.ip().to_string(),
                    "FILE_DELETE_PERMANENT",
                    &target,
                    "FAILED",
                    &e,
                );
                err_resp(StatusCode::BAD_REQUEST, e)
            }
            Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    } else {
        let db = state.db.clone();
        let data_dir = state.config.data_dir.clone();
        let user = claims.sub.clone();
        match tokio::task::spawn_blocking(move || {
            files::move_to_trash(&db, &data_dir, &payload.path, &user)
        })
        .await
        {
            Ok(Ok(item)) => {
                state.db.log_audit(
                    &claims.sub,
                    &addr.ip().to_string(),
                    "FILE_TRASH",
                    &item.original_path,
                    "OK",
                    "Dipindahkan ke Recycle Bin",
                );
                Json(serde_json::json!({
                    "ok": true,
                    "path": item.original_path,
                    "trashed": true,
                    "item": item
                }))
                .into_response()
            }
            Ok(Err(e)) => {
                state.db.log_audit(
                    &claims.sub,
                    &addr.ip().to_string(),
                    "FILE_TRASH",
                    &target,
                    "FAILED",
                    &e,
                );
                err_resp(StatusCode::BAD_REQUEST, e)
            }
            Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }
}

pub(super) async fn files_download(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<ReadPathQuery>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    let (canonical, safe_name, size) =
        match tokio::task::spawn_blocking(move || files::prepare_download_file(&q.path)).await {
            Ok(Ok(meta)) => meta,
            Ok(Err(e)) => return err_resp(StatusCode::BAD_REQUEST, e),
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };

    let file = match tokio::fs::File::open(&canonical).await {
        Ok(f) => f,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("Gagal membuka file: {}", e)),
    };
    let mime = mime_guess::from_path(&safe_name).first_or_octet_stream();
    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, mime.as_ref().to_string()),
            (header::CONTENT_LENGTH, size.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", safe_name),
            ),
        ],
        body,
    )
        .into_response()
}

pub(super) async fn files_upload(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Query(q): Query<UploadDirQuery>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let mut uploaded = Vec::new();
    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    format!("Stream multipart upload terputus: {}", e),
                );
            }
        };
        let filename = field.file_name().unwrap_or("upload.bin").to_string();
        let dir = q.dir.clone();
        let fname = filename.clone();
        let (temp_path, dest_path) =
            match tokio::task::spawn_blocking(move || files::prepare_upload_paths(&dir, &fname)).await
            {
                Ok(Ok(paths)) => paths,
                Ok(Err(e)) => return err_resp(StatusCode::BAD_REQUEST, e),
                Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            };

        let mut out_file = match tokio::fs::File::create(&temp_path).await {
            Ok(f) => f,
            Err(e) => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    format!("Gagal membuat file sementara upload: {}", e),
                )
            }
        };

        let mut written: u64 = 0;
        let mut write_err: Option<String> = None;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    written += chunk.len() as u64;
                    if written > files::MAX_DOWNLOAD_BYTES {
                        write_err = Some("File upload melebihi batas 100 MB".to_string());
                        break;
                    }
                    if let Err(e) = out_file.write_all(&chunk).await {
                        write_err = Some(format!("Gagal menulis chunk upload: {}", e));
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    write_err = Some(format!("Transfer file upload terputus: {}", e));
                    break;
                }
            }
        }

        if let Some(e) = write_err {
            drop(out_file);
            let _ = tokio::fs::remove_file(&temp_path).await;
            return err_resp(StatusCode::BAD_REQUEST, e);
        }

        if let Err(e) = out_file.flush().await {
            drop(out_file);
            let _ = tokio::fs::remove_file(&temp_path).await;
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Gagal flush upload: {}", e));
        }
        drop(out_file);

        if let Err(e) = tokio::fs::rename(&temp_path, &dest_path).await {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return err_resp(StatusCode::BAD_REQUEST, format!("Gagal menyimpan file upload: {}", e));
        }

        let saved = dest_path.to_string_lossy().to_string();
        state.db.log_audit(
            &claims.sub,
            &addr.ip().to_string(),
            "FILE_UPLOAD",
            &saved,
            "OK",
            &format!("File diunggah ({} bytes)", written),
        );
        uploaded.push(saved);
    }

    if uploaded.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "Tidak ada file yang diunggah");
    }
    Json(serde_json::json!({ "ok": true, "files": uploaded })).into_response()
}

pub(super) async fn files_chmod(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<ChmodRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = payload.path.clone();
    match tokio::task::spawn_blocking(move || files::chmod_entry(&payload.path, &payload.mode)).await {
        Ok(Ok(msg)) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FILE_CHMOD", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_compress(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<SinglePathRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match files::compress_entry(&payload.path).await {
        Ok(archive) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FILE_COMPRESS", &archive, "OK", "Arsip .tar.gz dibuat");
            Json(serde_json::json!({ "ok": true, "archive": archive })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn files_extract(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<SinglePathRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match files::extract_archive(&payload.path).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FILE_EXTRACT", &payload.path, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn files_rename(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<RenameFileRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = payload.path.clone();
    match tokio::task::spawn_blocking(move || files::rename_entry(&payload.path, &payload.new_name))
        .await
    {
        Ok(Ok(new_path)) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "FILE_RENAME",
                &target,
                "OK",
                &format!("-> {}", new_path),
            );
            Json(serde_json::json!({ "ok": true, "path": new_path })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_copy(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<CopyMoveRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let dest = payload.dest_dir.clone();
    match tokio::task::spawn_blocking(move || files::copy_entries(&payload.paths, &payload.dest_dir))
        .await
    {
        Ok(Ok(copied)) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "FILE_COPY",
                &dest,
                "OK",
                &format!("{} item disalin", copied.len()),
            );
            Json(serde_json::json!({ "ok": true, "paths": copied })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_move(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<CopyMoveRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let dest = payload.dest_dir.clone();
    match tokio::task::spawn_blocking(move || files::move_entries(&payload.paths, &payload.dest_dir))
        .await
    {
        Ok(Ok(moved)) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "FILE_MOVE",
                &dest,
                "OK",
                &format!("{} item dipindahkan", moved.len()),
            );
            Json(serde_json::json!({ "ok": true, "paths": moved })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_batch_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<BatchDeleteRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if payload.paths.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "Daftar item kosong");
    }
    let db = state.db.clone();
    let data_dir = state.config.data_dir.clone();
    let user = claims.sub.clone();
    let permanent = payload.permanent;
    let paths = payload.paths;

    match tokio::task::spawn_blocking(move || {
        let mut deleted = Vec::new();
        for p in &paths {
            if permanent {
                let rem = files::delete_entry(p)?;
                deleted.push(rem);
            } else {
                let it = files::move_to_trash(&db, &data_dir, p, &user)?;
                deleted.push(it.original_path);
            }
        }
        Ok::<Vec<String>, String>(deleted)
    })
    .await
    {
        Ok(Ok(deleted)) => {
            let action = if permanent {
                "FILE_BATCH_DELETE_PERMANENT"
            } else {
                "FILE_BATCH_TRASH"
            };
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                action,
                "batch",
                "OK",
                &format!("{} item dihapus", deleted.len()),
            );
            Json(serde_json::json!({ "ok": true, "count": deleted.len(), "paths": deleted }))
                .into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_batch_compress(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<BatchCompressRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match files::batch_compress(&payload.paths, payload.archive_name.as_deref()).await {
        Ok(archive) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "FILE_BATCH_COMPRESS",
                &archive,
                "OK",
                &format!("{} item dikompres", payload.paths.len()),
            );
            Json(serde_json::json!({ "ok": true, "archive": archive })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn files_dir_size(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<ReadPathQuery>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    match tokio::task::spawn_blocking(move || files::calc_dir_size(&q.path)).await {
        Ok(Ok(info)) => Json(info).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_search(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<FileSearchQuery>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    match tokio::task::spawn_blocking(move || files::search_files(&q.dir, &q.q, q.content)).await {
        Ok(Ok(results)) => Json(serde_json::json!({ "results": results })).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_remote_download(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<RemoteDownloadRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let url = payload.url.clone();
    match files::remote_download_file(&payload.dir, &payload.url, payload.filename.as_deref()).await {
        Ok((saved_path, size)) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "FILE_REMOTE_DOWNLOAD",
                &saved_path,
                "OK",
                &format!("{} ({} bytes)", url, size),
            );
            Json(serde_json::json!({ "ok": true, "path": saved_path, "size_bytes": size }))
                .into_response()
        }
        Err(e) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "FILE_REMOTE_DOWNLOAD",
                &url,
                "FAILED",
                &e,
            );
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn files_preview(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<ReadPathQuery>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    let (canonical, mime, size) =
        match tokio::task::spawn_blocking(move || files::prepare_preview_file(&q.path)).await {
            Ok(Ok(meta)) => meta,
            Ok(Err(e)) => return err_resp(StatusCode::BAD_REQUEST, e),
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };

    let file = match tokio::fs::File::open(&canonical).await {
        Ok(f) => f,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("Gagal membuka file: {}", e)),
    };
    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);
    let csp = if mime == "application/pdf" {
        "default-src 'none'; frame-ancestors 'self'; object-src 'self'"
    } else {
        "default-src 'none'; frame-ancestors 'self'; sandbox"
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, mime.to_string()),
            (header::CONTENT_LENGTH, size.to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::X_FRAME_OPTIONS, "SAMEORIGIN".to_string()),
            (header::CONTENT_SECURITY_POLICY, csp.to_string()),
            (header::CONTENT_DISPOSITION, "inline".to_string()),
        ],
        body,
    )
        .into_response()
}

pub(super) async fn files_trash_list(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if let Err(resp) = require_admin(&jar, &state) {
        return resp;
    }
    match files::list_trash(&state.db) {
        Ok(items) => Json(serde_json::json!({ "items": items })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn files_trash_restore(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<TrashIdRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let db = state.db.clone();
    match tokio::task::spawn_blocking(move || files::restore_trash_item(&db, payload.id)).await {
        Ok(Ok(restored_path)) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "FILE_TRASH_RESTORE",
                &restored_path,
                "OK",
                &format!("Item #{} dipulihkan", payload.id),
            );
            Json(serde_json::json!({ "ok": true, "path": restored_path })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_trash_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<TrashIdRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let db = state.db.clone();
    match tokio::task::spawn_blocking(move || files::delete_trash_item(&db, payload.id)).await {
        Ok(Ok(removed)) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "FILE_TRASH_DELETE",
                &removed,
                "OK",
                &format!("Item #{} dihapus permanen", payload.id),
            );
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn files_trash_empty(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let db = state.db.clone();
    let data_dir = state.config.data_dir.clone();
    match tokio::task::spawn_blocking(move || files::empty_trash(&db, &data_dir)).await {
        Ok(Ok(count)) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "FILE_TRASH_EMPTY",
                "trash",
                "OK",
                &format!("{} item dikosongkan permanen", count),
            );
            Json(serde_json::json!({ "ok": true, "deleted": count })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
