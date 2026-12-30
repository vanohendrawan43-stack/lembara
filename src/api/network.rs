use super::{err_resp, extract_claims, require_admin, BanIpRequest, RemovePeerRequest};
use crate::modules::{firewall, wireguard};
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use std::net::SocketAddr;

pub(super) async fn fw_overview(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(firewall::get_overview().await).into_response()
}

pub(super) async fn fw_add_rule(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<firewall::AddRuleRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("{} {}", payload.action, payload.port);
    match firewall::add_rule(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FIREWALL_ADD", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FIREWALL_ADD", &target, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn fw_delete_rule(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(number): Path<u32>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match firewall::delete_rule(number).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FIREWALL_DELETE", &format!("#{}", number), "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FIREWALL_DELETE", &format!("#{}", number), "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn fw_ban_ip(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<BanIpRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match firewall::ban_ip(&payload.ip, payload.reason.as_deref()).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FIREWALL_BAN_IP", &payload.ip, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FIREWALL_BAN_IP", &payload.ip, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn wg_overview(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(wireguard::get_overview().await).into_response()
}

pub(super) async fn wg_init(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<wireguard::InitWgRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let iface = payload.interface.clone();
    match wireguard::init_interface(payload).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "WG_INIT", &iface, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn wg_add_peer(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<wireguard::AddPeerRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let peer_name = payload.peer_name.clone();
    match wireguard::add_peer(payload).await {
        Ok(client_conf) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "WG_PEER_ADD", &peer_name, "OK", "Peer ditambahkan");
            Json(serde_json::json!({ "ok": true, "client_config": client_conf })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn wg_remove_peer(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<RemovePeerRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match wireguard::remove_peer(&payload.interface, &payload.public_key).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "WG_PEER_REMOVE", &payload.interface, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}
