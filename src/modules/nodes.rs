use crate::db::Database;
use chrono::Utc;
use ring::digest;
use rusqlite::params;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
pub struct ClusterNodeRecord {
    pub id: i64,
    pub name: String,
    pub endpoint: String,
    pub node_token: String,
    pub tls_fingerprint: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeTelemetry {
    pub hostname: String,
    pub os_name: String,
    pub uptime_secs: u64,
    pub cpu_cores: usize,
    pub cpu_usage_percent: f32,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub max_disk_percent: f32,
    pub load_1m: f64,
    pub version: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterNodeStatus {
    pub id: i64,
    pub name: String,
    pub endpoint: String,
    pub online: bool,
    pub tls_verified: bool,
    pub tls_fingerprint: String,
    pub latency_ms: u128,
    pub telemetry: Option<NodeTelemetry>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AddNodeRequest {
    pub name: String,
    pub endpoint: String,
    pub node_token: String,
    #[serde(default)]
    pub tls_fingerprint: String,
}

pub fn normalize_tls_fingerprint(raw: &str) -> Result<String, String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '\t' | '-'))
        .collect::<String>()
        .to_ascii_lowercase();
    if cleaned.is_empty() {
        return Ok(String::new());
    }
    if cleaned.len() != 64 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(
            "TLS fingerprint harus berupa 64 karakter hex SHA-256 (boleh dipisahkan ':')".to_string(),
        );
    }
    Ok(cleaned)
}

#[derive(Debug)]
struct FingerprintCertVerifier {
    expected_hex: String,
    supported_algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl FingerprintCertVerifier {
    #[allow(deprecated)]
    fn new(expected_hex: String) -> Self {
        Self {
            expected_hex,
            supported_algs: rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for FingerprintCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let hash = digest::digest(&digest::SHA256, end_entity.as_ref());
        let mut actual_hex = String::with_capacity(64);
        for b in hash.as_ref() {
            actual_hex.push_str(&format!("{:02x}", b));
        }
        if crate::auth::constant_time_eq(&actual_hex, &self.expected_hex) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "TLS certificate SHA-256 fingerprint mismatch (expected {}, got {})",
                &self.expected_hex[..16],
                &actual_hex[..16]
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

pub fn list_nodes(
    db: &Database,
    primary_vault_key: &str,
    fallback_jwt_secret: &str,
) -> Result<Vec<ClusterNodeRecord>, String> {
    let raw_records: Vec<ClusterNodeRecord> = db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, name, endpoint, node_token, tls_fingerprint, created_at FROM cluster_nodes ORDER BY id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ClusterNodeRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    endpoint: r.get(2)?,
                    node_token: r.get(3)?,
                    tls_fingerprint: r.get::<_, String>(4).unwrap_or_default(),
                    created_at: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    })?;

    let mut out = Vec::with_capacity(raw_records.len());
    let mut migrations: Vec<(i64, String)> = Vec::new();
    for mut rec in raw_records {
        if crate::crypto::is_encrypted_vault_value(&rec.node_token) {
            if let Some((plain, needs_mig)) = crate::crypto::decrypt_secret_with_fallback(
                &rec.node_token,
                primary_vault_key,
                fallback_jwt_secret,
            ) {
                if needs_mig {
                    migrations.push((
                        rec.id,
                        crate::crypto::encrypt_secret(&plain, primary_vault_key),
                    ));
                }
                rec.node_token = plain;
            }
        } else if !rec.node_token.is_empty() {
            migrations.push((
                rec.id,
                crate::crypto::encrypt_secret(&rec.node_token, primary_vault_key),
            ));
        }
        out.push(rec);
    }

    if !migrations.is_empty() {
        let _ = db.with_conn(|conn| {
            for (id, enc) in migrations {
                let _ = conn.execute(
                    "UPDATE cluster_nodes SET node_token = ?1 WHERE id = ?2",
                    params![enc, id],
                );
            }
            Ok(())
        });
    }

    Ok(out)
}

pub fn add_node(
    db: &Database,
    vault_key: &str,
    req: AddNodeRequest,
) -> Result<ClusterNodeRecord, String> {
    let name = req.name.trim();
    let endpoint = req.endpoint.trim().trim_end_matches('/');
    let token = req.node_token.trim();

    if name.is_empty() || name.len() > 64 {
        return Err("Nama node tidak valid".to_string());
    }
    if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
        return Err("Endpoint node harus diawali http:// atau https:// (contoh: https://10.201.0.2:8443/lmb-xxxx)".to_string());
    }
    if token.len() < 8 {
        return Err("Node token minimal 8 karakter".to_string());
    }
    let fp = normalize_tls_fingerprint(&req.tls_fingerprint)?;

    let encrypted_token = crate::crypto::encrypt_secret(token, vault_key);
    let now = Utc::now().to_rfc3339();
    let id = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO cluster_nodes (name, endpoint, node_token, tls_fingerprint, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![name, endpoint, encrypted_token, fp, now],
        )
        .map_err(|e| format!("Gagal menambahkan node: {}", e))?;
        Ok(conn.last_insert_rowid())
    })?;

    Ok(ClusterNodeRecord {
        id,
        name: name.to_string(),
        endpoint: endpoint.to_string(),
        node_token: token.to_string(),
        tls_fingerprint: fp,
        created_at: now,
    })
}

pub fn delete_node(db: &Database, id: i64) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute("DELETE FROM cluster_nodes WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })
}

pub fn get_node(
    db: &Database,
    primary_vault_key: &str,
    fallback_jwt_secret: &str,
    id: i64,
) -> Result<Option<ClusterNodeRecord>, String> {
    Ok(list_nodes(db, primary_vault_key, fallback_jwt_secret)?
        .into_iter()
        .find(|n| n.id == id))
}

pub fn build_node_http_client(
    node: &ClusterNodeRecord,
    timeout_secs: u64,
) -> Result<(reqwest::Client, bool), String> {
    let pinned_fp = node.tls_fingerprint.trim().to_ascii_lowercase();
    let tls_verified = !pinned_fp.is_empty() && node.endpoint.starts_with("https://");

    let builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();

    let client = if tls_verified {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(FingerprintCertVerifier::new(pinned_fp)))
            .with_no_client_auth();
        builder
            .use_preconfigured_tls(tls_cfg)
            .build()
            .map_err(|e| e.to_string())?
    } else {
        builder
            .danger_accept_invalid_certs(true)
            .build()
            .map_err(|e| e.to_string())?
    };

    Ok((client, tls_verified))
}

pub fn validate_remote_service_action(unit: &str, action: &str) -> Result<(), String> {
    if !crate::modules::systemd::is_valid_unit_name(unit) {
        return Err(format!("Nama unit systemd tidak valid: '{}'", unit));
    }
    if crate::modules::systemd::ServiceAction::parse(action).is_none() {
        return Err(format!("Aksi service tidak valid: '{}'", action));
    }
    Ok(())
}

pub fn validate_remote_container_action(cid: &str, action: &str) -> Result<(), String> {
    let c = cid.trim();
    if c.is_empty()
        || c.starts_with('-')
        || c.len() > 128
        || !c
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        return Err(format!("Container ID tidak valid: '{}'", cid));
    }
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(format!("Aksi container tidak valid: '{}'", action));
    }
    Ok(())
}

pub async fn fetch_node_services(node: &ClusterNodeRecord) -> Result<serde_json::Value, String> {
    let (client, _) = build_node_http_client(node, 10)?;
    let url = format!("{}/api/node/services", node.endpoint.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .header("X-Lembara-Node-Token", &node.node_token)
        .send()
        .await
        .map_err(|e| format!("Gagal menghubungi node: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("Node merespons HTTP {}", resp.status().as_u16()));
    }
    resp.json::<serde_json::Value>()
        .await
        .map_err(|e| format!("Respon JSON node tidak valid: {}", e))
}

pub async fn control_node_service(
    node: &ClusterNodeRecord,
    unit: &str,
    action: &str,
) -> Result<serde_json::Value, String> {
    validate_remote_service_action(unit, action)?;
    let (client, _) = build_node_http_client(node, 20)?;
    let url = format!(
        "{}/api/node/services/{}/{}",
        node.endpoint.trim_end_matches('/'),
        unit,
        action
    );
    let resp = client
        .post(&url)
        .header("X-Lembara-Node-Token", &node.node_token)
        .send()
        .await
        .map_err(|e| format!("Gagal menghubungi node: {}", e))?;
    let status = resp.status();
    let val = resp
        .json::<serde_json::Value>()
        .await
        .unwrap_or_else(|_| serde_json::json!({ "error": format!("HTTP {}", status.as_u16()) }));
    if status.is_success() {
        Ok(val)
    } else {
        Err(val
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Aksi remote service gagal")
            .to_string())
    }
}

pub async fn fetch_node_containers(node: &ClusterNodeRecord) -> Result<serde_json::Value, String> {
    let (client, _) = build_node_http_client(node, 10)?;
    let url = format!("{}/api/node/containers", node.endpoint.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .header("X-Lembara-Node-Token", &node.node_token)
        .send()
        .await
        .map_err(|e| format!("Gagal menghubungi node: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("Node merespons HTTP {}", resp.status().as_u16()));
    }
    resp.json::<serde_json::Value>()
        .await
        .map_err(|e| format!("Respon JSON node tidak valid: {}", e))
}

pub async fn control_node_container(
    node: &ClusterNodeRecord,
    cid: &str,
    action: &str,
) -> Result<serde_json::Value, String> {
    validate_remote_container_action(cid, action)?;
    let (client, _) = build_node_http_client(node, 20)?;
    let url = format!(
        "{}/api/node/containers/{}/{}",
        node.endpoint.trim_end_matches('/'),
        cid,
        action
    );
    let resp = client
        .post(&url)
        .header("X-Lembara-Node-Token", &node.node_token)
        .send()
        .await
        .map_err(|e| format!("Gagal menghubungi node: {}", e))?;
    let status = resp.status();
    let val = resp
        .json::<serde_json::Value>()
        .await
        .unwrap_or_else(|_| serde_json::json!({ "error": format!("HTTP {}", status.as_u16()) }));
    if status.is_success() {
        Ok(val)
    } else {
        Err(val
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Aksi remote container gagal")
            .to_string())
    }
}

pub async fn probe_node(node: ClusterNodeRecord) -> ClusterNodeStatus {
    let start = Instant::now();
    let url = format!("{}/api/node/telemetry", node.endpoint.trim_end_matches('/'));
    let pinned_fp = node.tls_fingerprint.trim().to_ascii_lowercase();

    let (client, tls_verified) = match build_node_http_client(&node, 5) {
        Ok(res) => res,
        Err(e) => {
            return ClusterNodeStatus {
                id: node.id,
                name: node.name,
                endpoint: node.endpoint,
                online: false,
                tls_verified: false,
                tls_fingerprint: pinned_fp,
                latency_ms: start.elapsed().as_millis(),
                telemetry: None,
                error: Some(e),
            };
        }
    };

    match client
        .get(&url)
        .header("X-Lembara-Node-Token", &node.node_token)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match resp.json::<NodeTelemetry>().await {
            Ok(tele) => ClusterNodeStatus {
                id: node.id,
                name: node.name,
                endpoint: node.endpoint,
                online: true,
                tls_verified,
                tls_fingerprint: pinned_fp,
                latency_ms: start.elapsed().as_millis(),
                telemetry: Some(tele),
                error: None,
            },
            Err(e) => ClusterNodeStatus {
                id: node.id,
                name: node.name,
                endpoint: node.endpoint,
                online: false,
                tls_verified,
                tls_fingerprint: pinned_fp,
                latency_ms: start.elapsed().as_millis(),
                telemetry: None,
                error: Some(format!("Respon JSON tidak valid: {}", e)),
            },
        },
        Ok(resp) => ClusterNodeStatus {
            id: node.id,
            name: node.name,
            endpoint: node.endpoint,
            online: false,
            tls_verified,
            tls_fingerprint: pinned_fp,
            latency_ms: start.elapsed().as_millis(),
            telemetry: None,
            error: Some(format!("HTTP {}", resp.status().as_u16())),
        },
        Err(e) => ClusterNodeStatus {
            id: node.id,
            name: node.name,
            endpoint: node.endpoint,
            online: false,
            tls_verified,
            tls_fingerprint: pinned_fp,
            latency_ms: start.elapsed().as_millis(),
            telemetry: None,
            error: Some(e.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_tls_fingerprint() {
        assert_eq!(normalize_tls_fingerprint("").unwrap(), "");
        let sample = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
        let norm = normalize_tls_fingerprint(sample).unwrap();
        assert_eq!(norm.len(), 64);
        assert!(norm.starts_with("aabbccddeeff0011"));
        assert!(normalize_tls_fingerprint("short").is_err());
        assert!(normalize_tls_fingerprint("zzzz").is_err());
    }

    #[test]
    fn test_remote_action_validation_guards() {
        assert!(validate_remote_service_action("nginx.service", "restart").is_ok());
        assert!(validate_remote_service_action("../evil.service", "restart").is_err());
        assert!(validate_remote_service_action("nginx.service", "rm -rf").is_err());

        assert!(validate_remote_container_action("web_app-1", "restart").is_ok());
        assert!(validate_remote_container_action("-f", "stop").is_err());
        assert!(validate_remote_container_action("--all", "stop").is_err());
        assert!(validate_remote_container_action("bad;id", "start").is_err());
        assert!(validate_remote_container_action("web_app-1", "exec").is_err());
    }
}
