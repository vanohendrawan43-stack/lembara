use crate::config::LembaraConfig;
use crate::db::Database;
use chrono::{DateTime, Datelike, Timelike, Utc};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct CronJob {
    pub id: i64,
    pub name: String,
    pub schedule: String,
    pub command: String,
    pub job_type: String,
    pub preset_config: String,
    pub retention_count: i64,
    pub enabled: bool,
    pub last_run: String,
    pub last_status: String,
    pub last_output: String,
    pub created_at: String,
}

fn default_job_type() -> String {
    "shell".to_string()
}
fn default_preset_config() -> String {
    "{}".to_string()
}
fn default_retention() -> i64 {
    7
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateCronRequest {
    pub name: String,
    pub schedule: String,
    #[serde(default)]
    pub command: String,
    #[serde(default = "default_job_type")]
    pub job_type: String,
    #[serde(default = "default_preset_config")]
    pub preset_config: String,
    #[serde(default = "default_retention")]
    pub retention_count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CronTargets {
    pub databases: Vec<String>,
    pub site_dirs: Vec<String>,
}

pub fn validate_cron_expr(expr: &str) -> bool {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return false;
    }
    let bounds = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)];
    parts
        .iter()
        .zip(bounds.iter())
        .all(|(p, &(min, max))| validate_field(p, min, max))
}

fn validate_field(field: &str, min: u32, max: u32) -> bool {
    for part in field.split(',') {
        let (range_part, step_opt) = match part.split_once('/') {
            Some((r, s)) => (r, Some(s)),
            None => (part, None),
        };
        if let Some(s) = step_opt {
            let Ok(step) = s.parse::<u32>() else { return false };
            if step == 0 || step > max {
                return false;
            }
        }
        if range_part == "*" {
            continue;
        }
        if let Some((a, b)) = range_part.split_once('-') {
            let (Ok(va), Ok(vb)) = (a.parse::<u32>(), b.parse::<u32>()) else {
                return false;
            };
            if va < min || vb > max || va > vb {
                return false;
            }
        } else {
            let Ok(v) = range_part.parse::<u32>() else {
                return false;
            };
            if v < min || v > max {
                return false;
            }
        }
    }
    true
}

fn field_matches(field: &str, value: u32) -> bool {
    for part in field.split(',') {
        let (range_part, step) = match part.split_once('/') {
            Some((r, s)) => (r, s.parse::<u32>().unwrap_or(1).max(1)),
            None => (part, 1),
        };
        if range_part == "*" {
            if value % step == 0 {
                return true;
            }
            continue;
        }
        if let Some((a, b)) = range_part.split_once('-') {
            if let (Ok(va), Ok(vb)) = (a.parse::<u32>(), b.parse::<u32>()) {
                if value >= va && value <= vb && (value - va) % step == 0 {
                    return true;
                }
            }
        } else if let Ok(v) = range_part.parse::<u32>() {
            if v == value {
                return true;
            }
        }
    }
    false
}

pub fn cron_matches(expr: &str, dt: DateTime<Utc>) -> bool {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return false;
    }
    let dow = dt.weekday().num_days_from_sunday(); // 0=Sun..6=Sat
    let dow_match = field_matches(parts[4], dow) || (dow == 0 && field_matches(parts[4], 7));
    field_matches(parts[0], dt.minute())
        && field_matches(parts[1], dt.hour())
        && field_matches(parts[2], dt.day())
        && field_matches(parts[3], dt.month())
        && dow_match
}

pub fn is_safe_log_dir(dir: &str) -> bool {
    let t = dir.trim().trim_end_matches('/');
    if t.is_empty() || t.contains("..") || t.contains('\0') {
        return false;
    }
    t == "/var/log"
        || t.starts_with("/var/log/")
        || t == "/www/wwwlogs"
        || t.starts_with("/www/wwwlogs/")
}

fn is_protected_site_backup_path(p: &str) -> bool {
    let t = p.trim().trim_end_matches('/');
    matches!(
        t,
        "" | "/" | "/bin" | "/boot" | "/dev" | "/etc" | "/lib" | "/lib64" | "/proc" | "/root"
            | "/run" | "/sbin" | "/sys" | "/usr" | "/var"
    ) || t.contains("..")
        || t.contains('\0')
}

pub fn validate_preset(job_type: &str, command: &str, preset_config: &str) -> Result<String, String> {
    let jtype = job_type.trim().to_ascii_lowercase();
    let cfg: serde_json::Value = serde_json::from_str(if preset_config.trim().is_empty() {
        "{}"
    } else {
        preset_config
    })
    .map_err(|e| format!("Format preset_config JSON tidak valid: {}", e))?;

    match jtype.as_str() {
        "shell" => {
            let cmd = command.trim();
            if cmd.is_empty() || cmd.len() > 1024 {
                return Err("Perintah shell wajib diisi (maks 1024 karakter)".to_string());
            }
            Ok(cmd.to_string())
        }
        "backup_db" => {
            let db_target = cfg
                .get("database")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("all");
            if db_target != "all" && !crate::modules::database::is_valid_db_ident(db_target) {
                return Err(format!("Nama database preset tidak valid: '{}'", db_target));
            }
            Ok(format!("preset:backup_db({})", db_target))
        }
        "backup_site" => {
            let target_path = cfg
                .get("target_path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if !target_path.starts_with('/') || is_protected_site_backup_path(target_path) {
                return Err(format!(
                    "Path backup website tidak valid atau dilindungi: '{}'",
                    target_path
                ));
            }
            Ok(format!("preset:backup_site({})", target_path))
        }
        "http_ping" => {
            let url = cfg
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let method = cfg
                .get("method")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_uppercase())
                .unwrap_or_else(|| "GET".to_string());
            if !matches!(method.as_str(), "GET" | "POST") {
                return Err("Method HTTP ping harus GET atau POST".to_string());
            }
            let _ = crate::modules::files::validate_remote_url_host(url)?;
            Ok(format!("preset:http_ping({} {})", method, url))
        }
        "log_rotate" => {
            let target_dir = cfg
                .get("target_dir")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("/var/log/nginx");
            if !is_safe_log_dir(target_dir) {
                return Err(format!(
                    "Direktori log harus di bawah /var/log atau /www/wwwlogs (ditolak: '{}')",
                    target_dir
                ));
            }
            let max_mb = cfg.get("max_mb").and_then(|v| v.as_u64()).unwrap_or(100);
            if max_mb == 0 || max_mb > 10_000 {
                return Err("Batas max_mb harus antara 1..10000 MB".to_string());
            }
            Ok(format!("preset:log_rotate({} >{}MB)", target_dir, max_mb))
        }
        "free_cache" => Ok("preset:free_cache(drop_caches=3)".to_string()),
        _ => Err(format!("Tipe cron job tidak dikenali: '{}'", jtype)),
    }
}

pub fn list_jobs(db: &Database) -> Result<Vec<CronJob>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, name, schedule, command, job_type, preset_config, retention_count, \
                 enabled, last_run, last_status, last_output, created_at \
                 FROM cron_jobs ORDER BY id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(CronJob {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    schedule: r.get(2)?,
                    command: r.get(3)?,
                    job_type: r.get::<_, String>(4).unwrap_or_else(|_| "shell".to_string()),
                    preset_config: r.get::<_, String>(5).unwrap_or_else(|_| "{}".to_string()),
                    retention_count: r.get::<_, i64>(6).unwrap_or(7),
                    enabled: r.get::<_, i64>(7)? != 0,
                    last_run: r.get(8)?,
                    last_status: r.get(9)?,
                    last_output: r.get(10)?,
                    created_at: r.get(11)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    })
}

pub fn get_job(db: &Database, id: i64) -> Result<Option<CronJob>, String> {
    Ok(list_jobs(db)?.into_iter().find(|j| j.id == id))
}

pub fn create_job(db: &Database, req: CreateCronRequest) -> Result<CronJob, String> {
    let name = req.name.trim();
    let schedule = req.schedule.trim();
    let jtype = req.job_type.trim().to_ascii_lowercase();
    let pcfg = if req.preset_config.trim().is_empty() {
        "{}".to_string()
    } else {
        req.preset_config.trim().to_string()
    };
    let retention = req.retention_count.clamp(1, 100);

    if name.is_empty() || name.len() > 80 {
        return Err("Nama cron job tidak valid".to_string());
    }
    if !validate_cron_expr(schedule) {
        return Err("Format cron harus 5 field valid (contoh: '0 2 * * *' atau '*/15 * * * *')".to_string());
    }
    let effective_cmd = validate_preset(&jtype, &req.command, &pcfg)?;

    let now = Utc::now().to_rfc3339();
    let id = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO cron_jobs (name, schedule, command, job_type, preset_config, retention_count, enabled, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)",
            params![name, schedule, effective_cmd, jtype, pcfg, retention, now],
        )
        .map_err(|e| format!("Gagal membuat cron job: {}", e))?;
        Ok(conn.last_insert_rowid())
    })?;
    get_job(db, id)?.ok_or_else(|| "Cron job tidak ditemukan".to_string())
}

pub fn update_job(db: &Database, id: i64, req: CreateCronRequest) -> Result<CronJob, String> {
    let name = req.name.trim();
    let schedule = req.schedule.trim();
    let jtype = req.job_type.trim().to_ascii_lowercase();
    let pcfg = if req.preset_config.trim().is_empty() {
        "{}".to_string()
    } else {
        req.preset_config.trim().to_string()
    };
    let retention = req.retention_count.clamp(1, 100);

    if name.is_empty() || name.len() > 80 {
        return Err("Nama cron job tidak valid".to_string());
    }
    if !validate_cron_expr(schedule) {
        return Err("Format cron harus 5 field valid".to_string());
    }
    let effective_cmd = validate_preset(&jtype, &req.command, &pcfg)?;

    db.with_conn(|conn| {
        let changed = conn
            .execute(
                "UPDATE cron_jobs SET name = ?1, schedule = ?2, command = ?3, job_type = ?4, \
                 preset_config = ?5, retention_count = ?6 WHERE id = ?7",
                params![name, schedule, effective_cmd, jtype, pcfg, retention, id],
            )
            .map_err(|e| format!("Gagal memperbarui cron job: {}", e))?;
        if changed == 0 {
            return Err("Cron job tidak ditemukan".to_string());
        }
        Ok(())
    })?;
    get_job(db, id)?.ok_or_else(|| "Cron job tidak ditemukan".to_string())
}

pub fn toggle_job(db: &Database, id: i64, enabled: bool) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE cron_jobs SET enabled = ?1 WHERE id = ?2",
            params![if enabled { 1 } else { 0 }, id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })
}

pub fn delete_job(db: &Database, id: i64) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute("DELETE FROM cron_jobs WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })
}

/// Keeps only the newest `keep` files matching `prefix` & `suffix` in `dir`, deleting older ones.
pub fn rotate_backup_files(dir: &Path, prefix: &str, suffix: &str, keep: usize) -> usize {
    let Ok(rd) = fs::read_dir(dir) else { return 0 };
    let mut matching: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with(prefix) && name.ends_with(suffix) && e.path().is_file() {
                Some((name, e.path()))
            } else {
                None
            }
        })
        .collect();

    // Filenames contain YYYYMMDD_HHMMSS so reverse lexicographical sort puts newest first
    matching.sort_by(|a, b| b.0.cmp(&a.0));
    let mut removed = 0usize;
    for (_, path) in matching.into_iter().skip(keep.max(1)) {
        if fs::remove_file(path).is_ok() {
            removed += 1;
        }
    }
    removed
}

pub async fn list_targets(db: &Database, data_dir: &Path) -> CronTargets {
    let ov = crate::modules::database::get_overview(data_dir, db).await;
    let databases: Vec<String> = ov.databases.into_iter().map(|d| d.name).collect();

    let mut site_dirs = Vec::new();
    for base in ["/www/wwwroot", "/var/www"] {
        if let Ok(rd) = fs::read_dir(base) {
            for e in rd.flatten() {
                if e.path().is_dir() {
                    site_dirs.push(e.path().to_string_lossy().to_string());
                }
            }
        }
    }
    site_dirs.sort();
    CronTargets {
        databases,
        site_dirs,
    }
}

async fn run_preset_backup_db(
    db: &Database,
    app_cfg: &LembaraConfig,
    cfg: &serde_json::Value,
    keep: usize,
) -> (String, String) {
    let data_dir = &app_cfg.data_dir;
    let target = cfg
        .get("database")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("all");
    let upload_cloud = cfg
        .get("upload_to_cloud")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && crate::modules::cloud_backup::load_config(db).enabled;
    let dbs: Vec<String> = if target == "all" {
        crate::modules::database::get_overview(data_dir, db)
            .await
            .databases
            .into_iter()
            .map(|d| d.name)
            .collect()
    } else {
        vec![target.to_string()]
    };

    if dbs.is_empty() {
        return ("OK".to_string(), "Tidak ada database user untuk di-backup.".to_string());
    }

    let bk_dir = data_dir.join("backups").join("db");
    let mut logs = Vec::new();
    let mut had_err = false;
    for d in dbs {
        match crate::modules::database::backup_database(data_dir, &d).await {
            Ok(bk) => {
                let pruned = rotate_backup_files(&bk_dir, &format!("{}_", d), ".sql.gz", keep);
                let mut line = format!(
                    "[OK] {} -> {} ({} bytes, rotasi lokal hapus {} lama)",
                    d, bk.name, bk.size_bytes, pruned
                );
                if upload_cloud {
                    let local_file = bk_dir.join(&bk.name);
                    let remote_name = format!("db/{}", bk.name);
                    match crate::modules::cloud_backup::upload_file_to_s3(
                        db,
                        app_cfg.effective_vault_key(),
                        &app_cfg.jwt_secret,
                        &local_file,
                        &remote_name,
                    )
                    .await
                    {
                        Ok(dest) => {
                            let cloud_pruned = crate::modules::cloud_backup::rotate_cloud_objects(
                                db,
                                app_cfg.effective_vault_key(),
                                &app_cfg.jwt_secret,
                                &format!("db/{}_", d),
                                keep,
                            )
                            .await;
                            line.push_str(&format!(
                                " | Cloud OK: {} (rotasi cloud hapus {})",
                                dest, cloud_pruned
                            ));
                        }
                        Err(ce) => {
                            had_err = true;
                            line.push_str(&format!(" | Cloud FAILED: {}", ce));
                        }
                    }
                }
                logs.push(line);
            }
            Err(e) => {
                had_err = true;
                logs.push(format!("[FAILED] {}: {}", d, e));
            }
        }
    }
    (
        if had_err { "FAILED" } else { "OK" }.to_string(),
        logs.join("\n"),
    )
}

async fn run_preset_backup_site(
    db: &Database,
    app_cfg: &LembaraConfig,
    cfg: &serde_json::Value,
    keep: usize,
) -> (String, String) {
    let data_dir = &app_cfg.data_dir;
    let target = cfg
        .get("target_path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let upload_cloud = cfg
        .get("upload_to_cloud")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && crate::modules::cloud_backup::load_config(db).enabled;
    if !target.starts_with('/') || is_protected_site_backup_path(target) {
        return ("FAILED".to_string(), format!("Path tidak valid: {}", target));
    }
    let canon = match fs::canonicalize(target) {
        Ok(p) => p,
        Err(e) => return ("FAILED".to_string(), format!("Target tidak ditemukan: {}", e)),
    };
    let Some(parent) = canon.parent() else {
        return ("FAILED".to_string(), "Direktori induk tidak ditemukan".to_string());
    };
    let name = canon
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "site".to_string());
    let slug: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();

    let out_dir = data_dir.join("backups").join("sites");
    if let Err(e) = fs::create_dir_all(&out_dir) {
        return ("FAILED".to_string(), format!("Gagal membuat folder backup sites: {}", e));
    }
    let ts = Utc::now().format("%Y%m%d_%H%M%S");
    let archive_name = format!("{}_{}.tar.gz", slug, ts);
    let archive_path = out_dir.join(&archive_name);

    let out = match Command::new("tar")
        .args(["-czf", &archive_path.to_string_lossy(), "--", &name])
        .current_dir(parent)
        .output()
        .await
    {
        Ok(o) => o,
        Err(e) => return ("FAILED".to_string(), format!("Gagal menjalankan tar: {}", e)),
    };

    if !out.status.success() {
        return (
            "FAILED".to_string(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        );
    }
    let size = fs::metadata(&archive_path).map(|m| m.len()).unwrap_or(0);
    let pruned = rotate_backup_files(&out_dir, &format!("{}_", slug), ".tar.gz", keep);
    let mut msg = format!(
        "Backup '{}' -> {} ({} bytes, rotasi lokal hapus {} lama)",
        target, archive_name, size, pruned
    );
    let mut status = "OK";
    if upload_cloud {
        let remote_name = format!("site/{}", archive_name);
        match crate::modules::cloud_backup::upload_file_to_s3(
            db,
            app_cfg.effective_vault_key(),
            &app_cfg.jwt_secret,
            &archive_path,
            &remote_name,
        )
        .await
        {
            Ok(dest) => {
                let cloud_pruned = crate::modules::cloud_backup::rotate_cloud_objects(
                    db,
                    app_cfg.effective_vault_key(),
                    &app_cfg.jwt_secret,
                    &format!("site/{}_", slug),
                    keep,
                )
                .await;
                msg.push_str(&format!(
                    " | Cloud OK: {} (rotasi cloud hapus {})",
                    dest, cloud_pruned
                ));
            }
            Err(ce) => {
                status = "FAILED";
                msg.push_str(&format!(" | Cloud FAILED: {}", ce));
            }
        }
    }
    (status.to_string(), msg)
}

async fn run_preset_http_ping(cfg: &serde_json::Value) -> (String, String) {
    let url = cfg.get("url").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    let method = cfg
        .get("method")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_else(|| "GET".to_string());
    let (parsed, host, port) = match crate::modules::files::validate_remote_url_host(url) {
        Ok(v) => v,
        Err(e) => return ("FAILED".to_string(), e),
    };
    let resolved: Vec<std::net::SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(iter) => iter.collect(),
        Err(e) => return ("FAILED".to_string(), format!("Gagal resolve DNS '{}': {}", host, e)),
    };
    if resolved.is_empty() {
        return ("FAILED".to_string(), format!("DNS '{}' tidak menghasilkan alamat IP", host));
    }
    for sa in &resolved {
        if crate::modules::files::is_ssrf_blocked_ip(sa.ip()) {
            return (
                "FAILED".to_string(),
                format!("Tujuan '{}' mengarah ke IP terlarang {} (anti-SSRF)", host, sa.ip()),
            );
        }
    }
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&host, resolved[0])
        .no_proxy()
        .build()
    {
        Ok(c) => c,
        Err(e) => return ("FAILED".to_string(), e.to_string()),
    };
    let start = Instant::now();
    let req = if method == "POST" {
        client.post(parsed)
    } else {
        client.get(parsed)
    };
    match req.send().await {
        Ok(resp) => {
            let ms = start.elapsed().as_millis();
            let code = resp.status().as_u16();
            let status = if resp.status().is_success() { "OK" } else { "FAILED" };
            (
                status.to_string(),
                format!("{} {} -> HTTP {} ({} ms)", method, url, code, ms),
            )
        }
        Err(e) => ("FAILED".to_string(), format!("HTTP ping error: {}", e)),
    }
}

fn run_preset_log_rotate(cfg: &serde_json::Value) -> (String, String) {
    let target_dir = cfg
        .get("target_dir")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("/var/log/nginx");
    if !is_safe_log_dir(target_dir) {
        return ("FAILED".to_string(), format!("Direktori log ditolak: {}", target_dir));
    }
    let max_mb = cfg.get("max_mb").and_then(|v| v.as_u64()).unwrap_or(100).clamp(1, 10_000);
    let max_bytes = max_mb * 1024 * 1024;

    let Ok(rd) = fs::read_dir(target_dir) else {
        return ("FAILED".to_string(), format!("Folder log '{}' tidak dapat dibaca", target_dir));
    };
    let mut rotated = Vec::new();
    let mut freed: u64 = 0;
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".log") {
            continue;
        }
        let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        if size > max_bytes {
            if fs::OpenOptions::new().write(true).truncate(true).open(&p).is_ok() {
                freed = freed.saturating_add(size);
                rotated.push(format!("{} ({} MB)", name, size / (1024 * 1024)));
            }
        }
    }
    if rotated.is_empty() {
        (
            "OK".to_string(),
            format!("Tidak ada file .log > {} MB di {}", max_mb, target_dir),
        )
    } else {
        (
            "OK".to_string(),
            format!(
                "Truncate {} file (dibebaskan {} MB): {}",
                rotated.len(),
                freed / (1024 * 1024),
                rotated.join(", ")
            ),
        )
    }
}

async fn run_preset_free_cache() -> (String, String) {
    #[cfg(not(target_os = "linux"))]
    {
        ("FAILED".to_string(), "Preset free_cache hanya tersedia di Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        let mut sys = sysinfo::System::new();
        sys.refresh_memory();
        let before_mb = sys.available_memory() / (1024 * 1024);

        let _ = Command::new("sync").output().await;
        if let Err(e) = fs::write("/proc/sys/vm/drop_caches", "3\n") {
            return ("FAILED".to_string(), format!("Gagal drop_caches: {}", e));
        }

        sys.refresh_memory();
        let after_mb = sys.available_memory() / (1024 * 1024);
        (
            "OK".to_string(),
            format!(
                "Page cache dibebaskan (sync + drop_caches=3). RAM tersedia: {} MB -> {} MB",
                before_mb, after_mb
            ),
        )
    }
}

pub async fn execute_job(db: &Database, app_cfg: &LembaraConfig, job: &CronJob) -> Result<CronJob, String> {
    let cfg: serde_json::Value =
        serde_json::from_str(&job.preset_config).unwrap_or_else(|_| serde_json::json!({}));
    let keep = job.retention_count.clamp(1, 100) as usize;

    let (status, output) = match job.job_type.as_str() {
        "backup_db" => run_preset_backup_db(db, app_cfg, &cfg, keep).await,
        "backup_site" => run_preset_backup_site(db, app_cfg, &cfg, keep).await,
        "http_ping" => run_preset_http_ping(&cfg).await,
        "log_rotate" => run_preset_log_rotate(&cfg),
        "free_cache" => run_preset_free_cache().await,
        _ => {
            #[cfg(target_os = "linux")]
            let mut cmd = {
                let mut c = Command::new("/bin/sh");
                c.args(["-c", &job.command]).kill_on_drop(true);
                c
            };

            #[cfg(not(target_os = "linux"))]
            let mut cmd = {
                let mut c = Command::new("powershell");
                c.args(["-NoProfile", "-Command", &job.command]).kill_on_drop(true);
                c
            };

            let fut = cmd.output();

            match tokio::time::timeout(Duration::from_secs(300), fut).await {
                Ok(Ok(out)) => {
                    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
                    let err = String::from_utf8_lossy(&out.stderr);
                    if !err.is_empty() {
                        if !text.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(&err);
                    }
                    if text.len() > 16384 {
                        let mut cut = 16384;
                        while cut > 0 && !text.is_char_boundary(cut) {
                            cut -= 1;
                        }
                        text.truncate(cut);
                        text.push_str("\n...[output terpotong]");
                    }
                    (
                        if out.status.success() { "OK" } else { "FAILED" }.to_string(),
                        text,
                    )
                }
                Ok(Err(e)) => ("FAILED".to_string(), format!("Gagal eksekusi: {}", e)),
                Err(_) => ("TIMEOUT".to_string(), "Melebihi batas waktu 300 detik".to_string()),
            }
        }
    };

    let now = Utc::now().to_rfc3339();
    let _ = db.with_conn(|conn| {
        conn.execute(
            "UPDATE cron_jobs SET last_run = ?1, last_status = ?2, last_output = ?3 WHERE id = ?4",
            params![now, status, output, job.id],
        )
        .map_err(|e| e.to_string())
    });

    get_job(db, job.id)?.ok_or_else(|| "Job tidak ditemukan".to_string())
}

pub fn spawn_cron_scheduler(db: Database, app_cfg: Arc<LembaraConfig>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(20));
        let mut last_minute: Option<(i32, u32, u32, u32, u32)> = None;
        interval.tick().await; // skip immediate tick
        loop {
            interval.tick().await;
            let now = Utc::now();
            let key = (now.year(), now.month(), now.day(), now.hour(), now.minute());
            if last_minute == Some(key) {
                continue;
            }
            last_minute = Some(key);
            if let Ok(jobs) = list_jobs(&db) {
                for job in jobs {
                    if job.enabled && cron_matches(&job.schedule, now) {
                        let db_clone = db.clone();
                        let cfg_clone = app_cfg.clone();
                        tokio::spawn(async move {
                            let _ = execute_job(&db_clone, &cfg_clone, &job).await;
                        });
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn test_cron_validation_and_matching() {
        assert!(validate_cron_expr("*/5 * * * *"));
        assert!(validate_cron_expr("0 2 * * 1-5"));
        assert!(!validate_cron_expr("60 * * * *"));
        assert!(!validate_cron_expr("* * *"));

        let dt = Utc.with_ymd_and_hms(2026, 12, 23, 2, 15, 0).unwrap();
        assert!(cron_matches("*/15 2 * * *", dt));
        assert!(cron_matches("15 2 * * *", dt));
        assert!(!cron_matches("0 2 * * *", dt));
    }

    #[test]
    fn test_preset_validations() {
        assert!(validate_preset("backup_db", "", r#"{"database":"all"}"#).is_ok());
        assert!(validate_preset("backup_db", "", r#"{"database":"app_prod"}"#).is_ok());
        assert!(validate_preset("backup_db", "", r#"{"database":"--all"}"#).is_err());

        assert!(validate_preset("backup_site", "", r#"{"target_path":"/www/wwwroot/app"}"#).is_ok());
        assert!(validate_preset("backup_site", "", r#"{"target_path":"/etc"}"#).is_err());
        assert!(validate_preset("backup_site", "", r#"{"target_path":"/www/../etc"}"#).is_err());

        assert!(validate_preset("http_ping", "", r#"{"url":"https://example.com/health","method":"GET"}"#).is_ok());
        assert!(validate_preset("http_ping", "", r#"{"url":"http://127.0.0.1/admin","method":"GET"}"#).is_err());

        assert!(validate_preset("log_rotate", "", r#"{"target_dir":"/var/log/nginx","max_mb":100}"#).is_ok());
        assert!(validate_preset("log_rotate", "", r#"{"target_dir":"/etc","max_mb":100}"#).is_err());
        assert!(validate_preset("free_cache", "", "{}").is_ok());
    }

    #[test]
    fn test_retention_rotation_and_update_job() {
        let base = std::env::temp_dir().join(format!("lembara_cron_test_{}", rand::random::<u64>()));
        fs::create_dir_all(&base).unwrap();

        for ts in ["20261201_020000", "20261202_020000", "20261203_020000", "20261204_020000"] {
            fs::write(base.join(format!("mydb_{}.sql.gz", ts)), b"gz").unwrap();
        }
        let removed = rotate_backup_files(&base, "mydb_", ".sql.gz", 2);
        assert_eq!(removed, 2);
        assert!(!base.join("mydb_20261201_020000.sql.gz").exists());
        assert!(!base.join("mydb_20261202_020000.sql.gz").exists());
        assert!(base.join("mydb_20261203_020000.sql.gz").exists());
        assert!(base.join("mydb_20261204_020000.sql.gz").exists());

        // Test update_job
        let db = Database::open(&base.join("cron.db")).unwrap();
        let created = create_job(
            &db,
            CreateCronRequest {
                name: "Backup DB".to_string(),
                schedule: "0 2 * * *".to_string(),
                command: String::new(),
                job_type: "backup_db".to_string(),
                preset_config: r#"{"database":"all"}"#.to_string(),
                retention_count: 7,
            },
        )
        .unwrap();
        assert_eq!(created.job_type, "backup_db");

        let updated = update_job(
            &db,
            created.id,
            CreateCronRequest {
                name: "Backup DB Harian".to_string(),
                schedule: "30 3 * * *".to_string(),
                command: String::new(),
                job_type: "backup_db".to_string(),
                preset_config: r#"{"database":"app_prod"}"#.to_string(),
                retention_count: 14,
            },
        )
        .unwrap();
        assert_eq!(updated.name, "Backup DB Harian");
        assert_eq!(updated.schedule, "30 3 * * *");
        assert_eq!(updated.retention_count, 14);

        let _ = fs::remove_dir_all(&base);
    }
}
