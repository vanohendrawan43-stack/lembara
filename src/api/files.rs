use super::{
    err_resp, require_admin, ChmodRequest, PathQuery, ReadPathQuery, SinglePathRequest,
    UploadDirQuery, WriteFileRequest,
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
    Json(payload): Json<SinglePathRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = payload.path.clone();
    match tokio::task::spawn_blocking(move || files::delete_entry(&payload.path)).await {
        Ok(Ok(removed)) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FILE_DELETE", &removed, "OK", "Dihapus");
            Json(serde_json::json!({ "ok": true, "path": removed })).into_response()
        }
        Ok(Err(e)) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FILE_DELETE", &target, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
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
    while let Ok(Some(mut field)) = multipart.next_field().await {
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
        while let Ok(Some(chunk)) = field.chunk().await {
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
