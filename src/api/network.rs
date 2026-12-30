use super::{
    err_resp, extract_claims, require_admin, require_operator, BanIpRequest, Fail2BanPresetRequest,
    Fail2BanUnbanRequest, RemovePeerRequest, TamperToggleRequest,
};
use crate::modules::{firewall, security_pro, wireguard};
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

pub(super) async fn waf_get(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(security_pro::get_waf_view(&state.db)).into_response()
}

pub(super) async fn waf_save(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<security_pro::NginxWafConfig>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let enabled = payload.enabled;
    match security_pro::apply_waf_config(&state.db, payload).await {
        Ok(view) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "WAF_CONFIG_SAVE",
                "nginx_waf",
                "OK",
                &format!("enabled={}", enabled),
            );
            Json(serde_json::json!({ "ok": true, "waf": view })).into_response()
        }
        Err(e) => {
            state.db.log_audit(
                &claims.sub,
                &addr.ip().to_string(),
                "WAF_CONFIG_SAVE",
                "nginx_waf",
                "FAILED",
                &e,
            );
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn fail2ban_overview(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    Json(security_pro::get_fail2ban_overview().await).into_response()
}

pub(super) async fn fail2ban_unban(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<Fail2BanUnbanRequest>,
) -> impl IntoResponse {
    let claims = match require_operator(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = format!("{}:{}", payload.jail, payload.ip);
    match security_pro::fail2ban_unban_ip(&payload.jail, &payload.ip).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FAIL2BAN_UNBAN", &target, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FAIL2BAN_UNBAN", &target, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn fail2ban_preset(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<Fail2BanPresetRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let preset = payload.preset.unwrap_or_else(|| "ssh_nginx".to_string());
    match security_pro::fail2ban_apply_preset(&preset).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FAIL2BAN_PRESET", &preset, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "FAIL2BAN_PRESET", &preset, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn tamper_list(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if extract_claims(&jar, &state).is_none() {
        return err_resp(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    match security_pro::list_tamper_rules(&state.db) {
        Ok(rules) => Json(serde_json::json!({ "rules": rules })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) async fn tamper_upsert(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(payload): Json<security_pro::UpsertTamperRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = payload.root_path.clone();
    match security_pro::upsert_tamper_rule(&state.db, payload).await {
        Ok((rule, msg)) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "TAMPER_UPSERT", &rule.root_path, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "rule": rule, "message": msg })).into_response()
        }
        Err(e) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "TAMPER_UPSERT", &target, "FAILED", &e);
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

pub(super) async fn tamper_toggle(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
    Json(payload): Json<TamperToggleRequest>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match security_pro::toggle_tamper_rule(&state.db, id, payload.lock).await {
        Ok((rule, msg)) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "TAMPER_TOGGLE", &rule.root_path, "OK", &msg);
            Json(serde_json::json!({ "ok": true, "rule": rule, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub(super) async fn tamper_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let claims = match require_admin(&jar, &state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match security_pro::delete_tamper_rule(&state.db, id).await {
        Ok(msg) => {
            state.db.log_audit(&claims.sub, &addr.ip().to_string(), "TAMPER_DELETE", &id.to_string(), "OK", &msg);
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}
