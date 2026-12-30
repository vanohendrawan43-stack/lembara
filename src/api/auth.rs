use super::{
    err_resp, extract_claims, ChangePasswordRequest, CreateUserRequest, LoginRequest,
    TotpDisableRequest, TotpVerifyRequest,
};
use crate::auth::{
    generate_totp_secret, hash_password, issue_jwt, verify_password, verify_totp,
    SESSION_COOKIE_NAME,
};
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use std::net::SocketAddr;

pub(super) async fn login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<LoginRequest>,
) -> impl IntoResponse {
    let ip = addr.ip();
    if let Some(secs) = state.rate_limiter.check_locked(ip) {
        return err_resp(
            StatusCode::TOO_MANY_REQUESTS,
            format!("Terlalu banyak percobaan gagal. Coba lagi dalam {} detik.", secs),
        );
    }

    let username = payload.username.trim();
    let user_opt = match state.db.find_user(username) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let valid = user_opt
        .as_ref()
        .map(|u| verify_password(&payload.password, &u.password_hash))
        .unwrap_or(false);

    if !valid {
        let (attempts, locked) = state.rate_limiter.record_failure(ip);
        state.db.log_audit(
            username,
            &ip.to_string(),
            "AUTH_LOGIN",
            "panel",
            "FAILED",
            &format!("Percobaan gagal ke-{} (locked={})", attempts, locked),
        );
        return err_resp(StatusCode::UNAUTHORIZED, "Username atau password salah");
    }

    let user = user_opt.unwrap();

    if user.totp_enabled {
        let code = payload.totp_code.as_deref().unwrap_or("").trim();
        if code.is_empty() {
            return Json(serde_json::json!({ "requires_totp": true })).into_response();
        }
        if !verify_totp(&user.totp_secret, code) {
            let (attempts, locked) = state.rate_limiter.record_failure(ip);
            state.db.log_audit(
                &user.username,
                &ip.to_string(),
                "AUTH_TOTP",
                "panel",
                "FAILED",
                &format!("Kode 2FA salah ke-{} (locked={})", attempts, locked),
            );
            return err_resp(StatusCode::UNAUTHORIZED, "Kode 2FA Authenticator salah");
        }
    }

    state.rate_limiter.record_success(ip);

    let token = match issue_jwt(
        &user.username,
        &user.role,
        &state.config.jwt_secret,
        state.config.session_ttl_hours,
    ) {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    state.db.log_audit(
        &user.username,
        &ip.to_string(),
        "AUTH_LOGIN",
        "panel",
        "OK",
        "Login berhasil",
    );

    let mut cookie = Cookie::new(SESSION_COOKIE_NAME, token);
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Strict);
    cookie.set_path("/");
    if state.config.tls_enabled {
        cookie.set_secure(true);
    }

    (
        jar.add(cookie),
        Json(serde_json::json!({
            "username": user.username,
            "role": user.role,
        })),
    )
        .into_response()
}

pub(super) async fn logout(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
) -> impl IntoResponse {
    if let Some(claims) = extract_claims(&jar, &state) {
        state.db.log_audit(
            &claims.sub,
            &addr.ip().to_string(),
            "AUTH_LOGOUT",
            "panel",
            "OK",
            "Logout",
        );
    }
    let mut removal = Cookie::from(SESSION_COOKIE_NAME);
    removal.set_path("/");
    (jar.remove(removal), Json(serde_json::json!({ "ok": true }))).into_response()
}

pub(super) async fn me(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Belum login");
    };
    let totp_enabled = state
        .db
        .find_user(&claims.sub)
        .ok()
        .flatten()
        .map(|u| u.totp_enabled)
        .unwrap_or(false);
    Json(serde_json::json!({
        "username": claims.sub,
        "role": claims.role,
        "totp_enabled": totp_enabled,
        "version": env!("CARGO_PKG_VERSION"),
        "tls": state.config.tls_enabled,
        "entrance": state.config.normalized_entrance(),
        "node_token": if claims.role == "admin" { state.config.node_token.as_str() } else { "" },
    }))
    .into_response()
}

pub(super) async fn change_password(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<ChangePasswordRequest>,
) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    };

    if payload.new_password.len() < 10 {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "Password baru minimal 10 karakter",
        );
    }

    let Some(user) = state.db.find_user(&claims.sub).ok().flatten() else {
        return err_resp(StatusCode::NOT_FOUND, "User tidak ditemukan");
    };

    if !verify_password(&payload.current_password, &user.password_hash) {
        return err_resp(StatusCode::BAD_REQUEST, "Password saat ini salah");
    }

    let new_hash = match hash_password(&payload.new_password) {
        Ok(h) => h,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if let Err(e) = state.db.update_password(&claims.sub, &new_hash) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    state.db.log_audit(
        &claims.sub,
        &addr.ip().to_string(),
        "AUTH_CHANGE_PASSWORD",
        &claims.sub,
        "OK",
        "Password diperbarui",
    );

    Json(serde_json::json!({ "ok": true })).into_response()
}

pub(super) async fn totp_setup(
    State(state): State<AppState>,
    jar: CookieJar,
) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    if let Some(u) = state.db.find_user(&claims.sub).ok().flatten() {
        if u.totp_enabled {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "2FA sudah aktif. Nonaktifkan dulu dengan password sebelum setup ulang.",
            );
        }
    }
    let secret = generate_totp_secret();
    if let Err(e) = state.db.set_totp(&claims.sub, &secret, false) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    let otpauth_uri = format!(
        "otpauth://totp/LEMBARA:{}?secret={}&issuer=LEMBARA",
        claims.sub, secret
    );
    Json(serde_json::json!({
        "secret": secret,
        "otpauth_uri": otpauth_uri,
    }))
    .into_response()
}

pub(super) async fn totp_verify(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<TotpVerifyRequest>,
) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    let Some(user) = state.db.find_user(&claims.sub).ok().flatten() else {
        return err_resp(StatusCode::NOT_FOUND, "User tidak ditemukan");
    };
    if user.totp_secret.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "Jalankan setup 2FA terlebih dahulu");
    }
    if !verify_totp(&user.totp_secret, &payload.code) {
        return err_resp(StatusCode::BAD_REQUEST, "Kode 6 digit tidak cocok. Pastikan jam perangkat sinkron.");
    }
    if let Err(e) = state.db.set_totp(&claims.sub, &user.totp_secret, true) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    state.db.log_audit(&claims.sub, &addr.ip().to_string(), "AUTH_TOTP_ENABLE", &claims.sub, "OK", "2FA TOTP diaktifkan");
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub(super) async fn totp_disable(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<TotpDisableRequest>,
) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    let Some(user) = state.db.find_user(&claims.sub).ok().flatten() else {
        return err_resp(StatusCode::NOT_FOUND, "User tidak ditemukan");
    };
    if !verify_password(&payload.password, &user.password_hash) {
        return err_resp(StatusCode::BAD_REQUEST, "Password salah");
    }
    if let Err(e) = state.db.set_totp(&claims.sub, "", false) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    state.db.log_audit(&claims.sub, &addr.ip().to_string(), "AUTH_TOTP_DISABLE", &claims.sub, "OK", "2FA TOTP dinonaktifkan");
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub(super) async fn users_list(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    if claims.role != "admin" {
        return err_resp(StatusCode::FORBIDDEN, "Hanya role admin yang dapat mengelola user");
    }
    match state.db.list_users() {
        Ok(users) => Json(serde_json::json!({ "users": users })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn users_create(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<CreateUserRequest>,
) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    if claims.role != "admin" {
        return err_resp(StatusCode::FORBIDDEN, "Hanya role admin yang dapat menambah user");
    }
    let uname = payload.username.trim();
    if uname.len() < 3 || uname.len() > 32 || !uname.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')) {
        return err_resp(StatusCode::BAD_REQUEST, "Username 3-32 karakter (huruf, angka, _, -)");
    }
    if payload.password.len() < 10 {
        return err_resp(StatusCode::BAD_REQUEST, "Password minimal 10 karakter");
    }
    let role = match payload.role.trim() {
        "admin" | "operator" | "viewer" => payload.role.trim(),
        _ => return err_resp(StatusCode::BAD_REQUEST, "Role harus admin, operator, atau viewer"),
    };
    let hash = match hash_password(&payload.password) {
        Ok(h) => h,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    match state.db.create_user(uname, &hash, role) {
        Ok(()) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "USER_CREATE", uname, "OK", &format!("role={}", role));
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn users_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let Some(claims) = extract_claims(&jar, &state) else {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    if claims.role != "admin" {
        return err_resp(StatusCode::FORBIDDEN, "Hanya role admin yang dapat menghapus user");
    }
    let users = state.db.list_users().unwrap_or_default();
    let Some(target) = users.iter().find(|u| u.id == id) else {
        return err_resp(StatusCode::NOT_FOUND, "User tidak ditemukan");
    };
    if target.username == claims.sub {
        return err_resp(StatusCode::BAD_REQUEST, "Tidak dapat menghapus akun sendiri yang sedang login");
    }
    let admin_count = users.iter().filter(|u| u.role == "admin").count();
    if target.role == "admin" && admin_count <= 1 {
        return err_resp(StatusCode::BAD_REQUEST, "Minimal harus ada 1 akun admin aktif");
    }
    match state.db.delete_user(id) {
        Ok(()) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "USER_DELETE", &target.username, "OK", "User dihapus");
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn sftp_list(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match crate::modules::sftp::list_accounts(&state.db) {
        Ok(accounts) => Json(serde_json::json!({ "accounts": accounts })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn sftp_create(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<crate::modules::sftp::CreateSftpRequest>,
) -> impl IntoResponse {
    let claims = match super::require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let uname = payload.username.clone();
    match crate::modules::sftp::create_account(&state.db, payload).await {
        Ok(acc) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "SFTP_CREATE",
                &acc.username,
                "OK",
                &acc.root_dir,
            );
            Json(serde_json::json!({ "ok": true, "account": acc })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "SFTP_CREATE", &uname, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn sftp_update_password(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
    Json(payload): Json<crate::modules::sftp::UpdateSftpPasswordRequest>,
) -> impl IntoResponse {
    let claims = match super::require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match crate::modules::sftp::update_password(&state.db, id, &payload.password).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "SFTP_PASSWD", &id.to_string(), "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn sftp_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let claims = match super::require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match crate::modules::sftp::delete_account(&state.db, id).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "SFTP_DELETE", &id.to_string(), "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}
