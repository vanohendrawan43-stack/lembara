use crate::db::Database;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const ALERT_SETTINGS_KEY: &str = "alert_config";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertConfig {
    pub enabled: bool,
    /// generic | telegram | whatsapp
    pub provider: String,
    pub webhook_url: String,
    #[serde(default)]
    pub target: String, // chat_id (Telegram) or phone/group (WhatsApp)
    #[serde(default)]
    pub bearer_token: String,
    #[serde(default = "default_cpu")]
    pub cpu_threshold: f32,
    #[serde(default = "default_ram")]
    pub ram_threshold: f32,
    #[serde(default = "default_disk")]
    pub disk_threshold: f32,
}

fn default_cpu() -> f32 {
    90.0
}
fn default_ram() -> f32 {
    90.0
}
fn default_disk() -> f32 {
    85.0
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: "whatsapp".to_string(),
            webhook_url: String::new(),
            target: String::new(),
            bearer_token: String::new(),
            cpu_threshold: 90.0,
            ram_threshold: 90.0,
            disk_threshold: 85.0,
        }
    }
}

pub fn load_config(db: &Database) -> AlertConfig {
    db.get_setting(ALERT_SETTINGS_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<AlertConfig>(&raw).ok())
        .unwrap_or_default()
}

/// Loads `AlertConfig` with automatic decryption & plaintext-to-v3 vault migration for `bearer_token` (SEC-07).
pub fn load_config_vault(db: &Database, primary_key: &str, fallback_key: &str) -> AlertConfig {
    let mut cfg = load_config(db);
    if cfg.bearer_token.trim().is_empty() {
        return cfg;
    }
    if crate::crypto::is_encrypted_vault_value(&cfg.bearer_token) {
        if let Some((plain, needs_mig)) = crate::crypto::decrypt_secret_with_fallback(
            &cfg.bearer_token,
            primary_key,
            fallback_key,
        ) {
            cfg.bearer_token = plain;
            if needs_mig {
                let _ = save_config_vault(db, primary_key, &cfg);
            }
        }
    } else {
        // Legacy plaintext bearer_token: auto-migrate to v3 encrypted format
        let _ = save_config_vault(db, primary_key, &cfg);
    }
    cfg
}

pub fn save_config_vault(db: &Database, vault_key: &str, cfg: &AlertConfig) -> Result<(), String> {
    if !cfg.webhook_url.is_empty()
        && !cfg.webhook_url.starts_with("http://")
        && !cfg.webhook_url.starts_with("https://")
    {
        return Err("Webhook URL harus diawali http:// atau https://".to_string());
    }
    let mut to_store = cfg.clone();
    if !to_store.bearer_token.trim().is_empty()
        && !crate::crypto::is_encrypted_vault_value(&to_store.bearer_token)
    {
        to_store.bearer_token = crate::crypto::encrypt_secret(to_store.bearer_token.trim(), vault_key);
    }
    let raw = serde_json::to_string(&to_store).map_err(|e| e.to_string())?;
    db.set_setting(ALERT_SETTINGS_KEY, &raw)
}

pub async fn send_message(cfg: &AlertConfig, text: &str) -> Result<String, String> {
    if cfg.webhook_url.trim().is_empty() {
        return Err("Webhook URL belum diisi".to_string());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("Gagal inisialisasi HTTP client: {}", e))?;

    let payload = match cfg.provider.as_str() {
        "telegram" => serde_json::json!({
            "chat_id": cfg.target,
            "text": text,
            "parse_mode": "Markdown"
        }),
        "whatsapp" => serde_json::json!({
            "to": cfg.target,
            "phone": cfg.target,
            "message": text,
            "text": text
        }),
        _ => serde_json::json!({
            "source": "lembara",
            "target": cfg.target,
            "message": text,
            "timestamp": chrono::Utc::now().to_rfc3339()
        }),
    };

    let mut req = client.post(cfg.webhook_url.trim()).json(&payload);
    if !cfg.bearer_token.trim().is_empty() {
        req = req.bearer_auth(cfg.bearer_token.trim());
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("Gagal mengirim webhook: {}", e))?;

    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if status.is_success() {
        Ok(format!("Alert terkirim (HTTP {})", status.as_u16()))
    } else {
        Err(format!(
            "Webhook menolak request (HTTP {}): {}",
            status.as_u16(),
            body.chars().take(200).collect::<String>()
        ))
    }
}

pub fn spawn_alert_monitor(state: crate::state::AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        let mut last_sent: Option<std::time::Instant> = None;
        let cooldown = Duration::from_secs(15 * 60);

        // Skip immediate tick at startup
        interval.tick().await;

        loop {
            interval.tick().await;
            let cfg = load_config_vault(
                &state.db,
                state.config.effective_vault_key(),
                &state.config.jwt_secret,
            );
            if !cfg.enabled || cfg.webhook_url.trim().is_empty() {
                continue;
            }
            if let Some(prev) = last_sent {
                if prev.elapsed() < cooldown {
                    continue;
                }
            }

            let st = state.clone();
            let Ok(snap) = tokio::task::spawn_blocking(move || {
                crate::modules::monitor::collect_light_snapshot(&st)
            })
            .await
            else {
                continue;
            };

            let ram_pct = if snap.mem_total_bytes > 0 {
                (snap.mem_used_bytes as f64 / snap.mem_total_bytes as f64 * 100.0) as f32
            } else {
                0.0
            };
            let max_disk = snap
                .disks
                .iter()
                .map(|d| d.usage_percent)
                .fold(0.0_f32, f32::max);

            let mut alerts = Vec::new();
            if snap.cpu_usage_percent >= cfg.cpu_threshold {
                alerts.push(format!(
                    "CPU {:.1}% (>= {:.0}%)",
                    snap.cpu_usage_percent, cfg.cpu_threshold
                ));
            }
            if ram_pct >= cfg.ram_threshold {
                alerts.push(format!("RAM {:.1}% (>= {:.0}%)", ram_pct, cfg.ram_threshold));
            }
            if max_disk >= cfg.disk_threshold {
                alerts.push(format!(
                    "Disk {:.1}% (>= {:.0}%)",
                    max_disk, cfg.disk_threshold
                ));
            }

            if !alerts.is_empty() {
                let msg = format!(
                    "[LEMBARA ALERT] {}\nHost: {}\nPeringatan: {}",
                    chrono::Utc::now().format("%Y-%m-%d %H:%M UTC"),
                    snap.hostname,
                    alerts.join(", ")
                );
                match send_message(&cfg, &msg).await {
                    Ok(ok_msg) => {
                        last_sent = Some(std::time::Instant::now());
                        state.db.log_audit(
                            "system",
                            "local",
                            "ALERT_AUTO",
                            &cfg.provider,
                            "OK",
                            &format!("{} | {}", alerts.join(", "), ok_msg),
                        );
                    }
                    Err(err) => {
                        tracing::warn!("Gagal kirim alert otomatis: {}", err);
                    }
                }
            }
        }
    });
}
