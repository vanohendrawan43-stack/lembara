use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NginxTuning {
    pub worker_processes: String, // "auto" or "1".."64"
    pub worker_connections: u32,  // 256..65535
    pub keepalive_timeout: u32,   // 5..300
    pub client_max_body_size_mb: u32, // 1..2048
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MariaDbTuning {
    pub innodb_buffer_pool_size_mb: u32, // 64..65536
    pub max_connections: u32,            // 20..5000
    pub slow_query_log: bool,
    pub long_query_time: u32,            // 1..60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedisTuning {
    pub maxmemory_mb: u32,        // 32..65536
    pub maxmemory_policy: String, // allkeys-lru | volatile-lru | noeviction | allkeys-lfu
    pub appendonly: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RamPreset {
    pub tier: String,
    pub nginx: NginxTuning,
    pub mariadb: MariaDbTuning,
    pub redis: RedisTuning,
}

#[derive(Debug, Clone, Serialize)]
pub struct TunerOverview {
    pub total_ram_mb: u64,
    pub recommended_tier: String,
    pub nginx_installed: bool,
    pub mariadb_installed: bool,
    pub redis_installed: bool,
    pub nginx: NginxTuning,
    pub mariadb: MariaDbTuning,
    pub redis: RedisTuning,
    pub presets: Vec<RamPreset>,
}

pub fn preset_for_ram(ram_tier: &str) -> RamPreset {
    match ram_tier.trim().to_ascii_lowercase().as_str() {
        "1gb" => RamPreset {
            tier: "1gb".to_string(),
            nginx: NginxTuning {
                worker_processes: "auto".to_string(),
                worker_connections: 1024,
                keepalive_timeout: 30,
                client_max_body_size_mb: 50,
            },
            mariadb: MariaDbTuning {
                innodb_buffer_pool_size_mb: 128,
                max_connections: 60,
                slow_query_log: true,
                long_query_time: 2,
            },
            redis: RedisTuning {
                maxmemory_mb: 64,
                maxmemory_policy: "allkeys-lru".to_string(),
                appendonly: false,
            },
        },
        "4gb" => RamPreset {
            tier: "4gb".to_string(),
            nginx: NginxTuning {
                worker_processes: "auto".to_string(),
                worker_connections: 4096,
                keepalive_timeout: 65,
                client_max_body_size_mb: 100,
            },
            mariadb: MariaDbTuning {
                innodb_buffer_pool_size_mb: 1024,
                max_connections: 250,
                slow_query_log: true,
                long_query_time: 2,
            },
            redis: RedisTuning {
                maxmemory_mb: 512,
                maxmemory_policy: "allkeys-lru".to_string(),
                appendonly: true,
            },
        },
        "8gb" => RamPreset {
            tier: "8gb".to_string(),
            nginx: NginxTuning {
                worker_processes: "auto".to_string(),
                worker_connections: 8192,
                keepalive_timeout: 65,
                client_max_body_size_mb: 256,
            },
            mariadb: MariaDbTuning {
                innodb_buffer_pool_size_mb: 2048,
                max_connections: 500,
                slow_query_log: true,
                long_query_time: 2,
            },
            redis: RedisTuning {
                maxmemory_mb: 1024,
                maxmemory_policy: "allkeys-lru".to_string(),
                appendonly: true,
            },
        },
        _ => RamPreset {
            tier: "2gb".to_string(),
            nginx: NginxTuning {
                worker_processes: "auto".to_string(),
                worker_connections: 2048,
                keepalive_timeout: 45,
                client_max_body_size_mb: 50,
            },
            mariadb: MariaDbTuning {
                innodb_buffer_pool_size_mb: 256,
                max_connections: 120,
                slow_query_log: true,
                long_query_time: 2,
            },
            redis: RedisTuning {
                maxmemory_mb: 128,
                maxmemory_policy: "allkeys-lru".to_string(),
                appendonly: false,
            },
        },
    }
}

pub fn detect_redis_conf_path() -> Option<&'static str> {
    for p in ["/etc/redis/redis.conf", "/www/server/redis/redis.conf"] {
        if Path::new(p).is_file() {
            return Some(p);
        }
    }
    None
}

pub fn detect_nginx_conf_path() -> Option<&'static str> {
    for p in ["/etc/nginx/nginx.conf", "/www/server/nginx/conf/nginx.conf"] {
        if Path::new(p).is_file() {
            return Some(p);
        }
    }
    None
}

pub fn apply_nginx_conf_lines(existing: &str, cfg: &NginxTuning) -> Result<String, String> {
    let wp = cfg.worker_processes.trim();
    if wp != "auto" {
        let n: u32 = wp
            .parse()
            .map_err(|_| "worker_processes harus 'auto' atau angka 1..64".to_string())?;
        if !(1..=64).contains(&n) {
            return Err("worker_processes harus antara 1..64".to_string());
        }
    }
    if !(256..=65535).contains(&cfg.worker_connections) {
        return Err("worker_connections harus antara 256..65535".to_string());
    }
    if !(5..=300).contains(&cfg.keepalive_timeout) {
        return Err("keepalive_timeout harus antara 5..300 detik".to_string());
    }
    if !(1..=2048).contains(&cfg.client_max_body_size_mb) {
        return Err("client_max_body_size_mb harus antara 1..2048 MB".to_string());
    }

    let mut out: Vec<String> = Vec::new();
    let mut seen_wp = false;
    let mut seen_wc = false;
    let mut seen_ka = false;
    let mut seen_body = false;

    for raw in existing.lines() {
        let trimmed = raw.trim();
        let indent_len = raw.len() - raw.trim_start().len();
        let indent = &raw[..indent_len];

        if !trimmed.starts_with('#') && trimmed.starts_with("worker_processes ") {
            if !seen_wp {
                out.push(format!("{}worker_processes {};", indent, wp));
                seen_wp = true;
            }
        } else if !trimmed.starts_with('#') && trimmed.starts_with("worker_connections ") {
            if !seen_wc {
                out.push(format!("{}worker_connections {};", indent, cfg.worker_connections));
                seen_wc = true;
            }
        } else if !trimmed.starts_with('#') && trimmed.starts_with("keepalive_timeout ") {
            if !seen_ka {
                out.push(format!("{}keepalive_timeout {};", indent, cfg.keepalive_timeout));
                seen_ka = true;
            }
        } else if !trimmed.starts_with('#') && trimmed.starts_with("client_max_body_size ") {
            if !seen_body {
                out.push(format!(
                    "{}client_max_body_size {}m;",
                    indent, cfg.client_max_body_size_mb
                ));
                seen_body = true;
            }
        } else {
            out.push(raw.to_string());
        }
    }

    if !seen_wp {
        out.insert(0, format!("worker_processes {};", wp));
    }

    // If client_max_body_size wasn't present in http {}, insert right after keepalive_timeout
    if !seen_body {
        if let Some(pos) = out.iter().position(|l| l.trim().starts_with("keepalive_timeout ")) {
            let indent_len = out[pos].len() - out[pos].trim_start().len();
            let indent = out[pos][..indent_len].to_string();
            out.insert(
                pos + 1,
                format!("{}client_max_body_size {}m;", indent, cfg.client_max_body_size_mb),
            );
        }
    }

    let mut joined = out.join("\n");
    joined.push('\n');
    Ok(joined)
}

pub fn generate_nginx_tuning_conf(cfg: &NginxTuning) -> Result<String, String> {
    let base = "worker_processes auto;\nevents {\n    worker_connections 1024;\n}\nhttp {\n    keepalive_timeout 65;\n}\n";
    apply_nginx_conf_lines(base, cfg)
}

pub fn generate_mariadb_tuning_cnf(cfg: &MariaDbTuning) -> Result<String, String> {
    if !(64..=65536).contains(&cfg.innodb_buffer_pool_size_mb) {
        return Err("innodb_buffer_pool_size_mb harus antara 64..65536 MB".to_string());
    }
    if !(20..=5000).contains(&cfg.max_connections) {
        return Err("max_connections harus antara 20..5000".to_string());
    }
    if !(1..=60).contains(&cfg.long_query_time) {
        return Err("long_query_time harus antara 1..60 detik".to_string());
    }
    Ok(format!(
        "# Managed by LEMBARA Config Tuner\n\
         [mysqld]\n\
         innodb_buffer_pool_size = {}M\n\
         max_connections = {}\n\
         slow_query_log = {}\n\
         long_query_time = {}\n",
        cfg.innodb_buffer_pool_size_mb,
        cfg.max_connections,
        if cfg.slow_query_log { 1 } else { 0 },
        cfg.long_query_time
    ))
}

pub fn apply_redis_conf_lines(existing: &str, cfg: &RedisTuning) -> Result<String, String> {
    if !(32..=65536).contains(&cfg.maxmemory_mb) {
        return Err("maxmemory_mb harus antara 32..65536 MB".to_string());
    }
    let pol = cfg.maxmemory_policy.trim();
    if !matches!(
        pol,
        "allkeys-lru" | "volatile-lru" | "noeviction" | "allkeys-lfu"
    ) {
        return Err(format!("maxmemory_policy tidak valid: '{}'", pol));
    }
    let aof = if cfg.appendonly { "yes" } else { "no" };

    let mut out = Vec::new();
    let mut seen_mem = false;
    let mut seen_pol = false;
    let mut seen_aof = false;

    for line in existing.lines() {
        let t = line.trim();
        if t.starts_with("maxmemory ") {
            out.push(format!("maxmemory {}mb", cfg.maxmemory_mb));
            seen_mem = true;
        } else if t.starts_with("maxmemory-policy ") {
            out.push(format!("maxmemory-policy {}", pol));
            seen_pol = true;
        } else if t.starts_with("appendonly ") {
            out.push(format!("appendonly {}", aof));
            seen_aof = true;
        } else {
            out.push(line.to_string());
        }
    }
    if !seen_mem {
        out.push(format!("maxmemory {}mb", cfg.maxmemory_mb));
    }
    if !seen_pol {
        out.push(format!("maxmemory-policy {}", pol));
    }
    if !seen_aof {
        out.push(format!("appendonly {}", aof));
    }
    let mut joined = out.join("\n");
    joined.push('\n');
    Ok(joined)
}

pub fn get_overview() -> TunerOverview {
    let mut sys = sysinfo::System::new();
    sys.refresh_memory();
    let total_ram_mb = sys.total_memory() / (1024 * 1024);
    let recommended_tier = if total_ram_mb <= 1400 {
        "1gb"
    } else if total_ram_mb <= 3200 {
        "2gb"
    } else if total_ram_mb <= 6400 {
        "4gb"
    } else {
        "8gb"
    }
    .to_string();

    let rec = preset_for_ram(&recommended_tier);
    let nginx_installed = crate::modules::nginx::detect_nginx_bin().is_some();
    let mariadb_installed =
        Path::new("/etc/mysql").is_dir() || Path::new("/usr/bin/mariadb").exists() || Path::new("/usr/bin/mysql").exists();
    let redis_installed = detect_redis_conf_path().is_some();

    let mut nginx = rec.nginx.clone();
    if let Some(conf_path) = detect_nginx_conf_path() {
        if let Ok(content) = std::fs::read_to_string(conf_path) {
            for line in content.lines() {
                let l = line.trim();
                if l.starts_with('#') {
                    continue;
                }
                if let Some(v) = l.strip_prefix("worker_processes ") {
                    let val = v.trim_end_matches(';').trim();
                    if !val.is_empty() {
                        nginx.worker_processes = val.to_string();
                    }
                } else if let Some(v) = l.strip_prefix("worker_connections ") {
                    if let Ok(n) = v.trim_end_matches(';').trim().parse() {
                        nginx.worker_connections = n;
                    }
                } else if let Some(v) = l.strip_prefix("keepalive_timeout ") {
                    if let Ok(n) = v.trim_end_matches(';').trim_end_matches('s').trim().parse() {
                        nginx.keepalive_timeout = n;
                    }
                } else if let Some(v) = l.strip_prefix("client_max_body_size ") {
                    if let Ok(n) = v.trim_end_matches(';').trim_end_matches('m').trim_end_matches('M').trim().parse() {
                        nginx.client_max_body_size_mb = n;
                    }
                }
            }
        }
    }

    let mut mariadb = rec.mariadb.clone();
    for p in [
        "/etc/mysql/mariadb.conf.d/99-lembara-tuning.cnf",
        "/etc/mysql/conf.d/99-lembara-tuning.cnf",
    ] {
        if let Ok(content) = std::fs::read_to_string(p) {
            for line in content.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    let key = k.trim();
                    let val = v.trim();
                    if key == "innodb_buffer_pool_size" {
                        if let Ok(n) = val.trim_end_matches('M').trim_end_matches('m').parse() {
                            mariadb.innodb_buffer_pool_size_mb = n;
                        }
                    } else if key == "max_connections" {
                        if let Ok(n) = val.parse() {
                            mariadb.max_connections = n;
                        }
                    } else if key == "slow_query_log" {
                        mariadb.slow_query_log = val == "1" || val.eq_ignore_ascii_case("on");
                    } else if key == "long_query_time" {
                        if let Ok(n) = val.parse() {
                            mariadb.long_query_time = n;
                        }
                    }
                }
            }
            break;
        }
    }

    let mut redis = rec.redis.clone();
    if let Some(redis_path) = detect_redis_conf_path() {
        if let Ok(content) = std::fs::read_to_string(redis_path) {
            for line in content.lines() {
                let t = line.trim();
                if let Some(v) = t.strip_prefix("maxmemory ") {
                    if let Ok(n) = v.trim().trim_end_matches("mb").trim_end_matches("MB").trim_end_matches('m').parse() {
                        redis.maxmemory_mb = n;
                    }
                } else if let Some(v) = t.strip_prefix("maxmemory-policy ") {
                    redis.maxmemory_policy = v.trim().to_string();
                } else if let Some(v) = t.strip_prefix("appendonly ") {
                    redis.appendonly = v.trim().eq_ignore_ascii_case("yes");
                }
            }
        }
    }

    TunerOverview {
        total_ram_mb,
        recommended_tier,
        nginx_installed,
        mariadb_installed,
        redis_installed,
        nginx,
        mariadb,
        redis,
        presets: vec![
            preset_for_ram("1gb"),
            preset_for_ram("2gb"),
            preset_for_ram("4gb"),
            preset_for_ram("8gb"),
        ],
    }
}

pub async fn apply_nginx_tuning(cfg: NginxTuning) -> Result<String, String> {
    let _ = generate_nginx_tuning_conf(&cfg)?;

    #[cfg(not(target_os = "linux"))]
    {
        Err("Tuning Nginx hanya tersedia di server Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        use tokio::process::Command;
        let conf_path = detect_nginx_conf_path()
            .ok_or_else(|| "File nginx.conf tidak ditemukan".to_string())?;
        let existing = std::fs::read_to_string(conf_path)
            .map_err(|e| format!("Gagal membaca {}: {}", conf_path, e))?;
        let updated = apply_nginx_conf_lines(&existing, &cfg)?;

        // Remove legacy drop-in if present so keepalive_timeout is never duplicated
        let legacy_dropin = Path::new("/etc/nginx/conf.d/lembara-tuning.conf");
        let old_dropin = std::fs::read_to_string(legacy_dropin).ok();
        if legacy_dropin.exists() {
            let _ = std::fs::remove_file(legacy_dropin);
        }

        std::fs::write(conf_path, &updated)
            .map_err(|e| format!("Gagal menulis {}: {}", conf_path, e))?;

        let nginx_bin = crate::modules::nginx::detect_nginx_bin().unwrap_or_else(|| "nginx".to_string());
        let test = Command::new(&nginx_bin)
            .arg("-t")
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan nginx -t: {}", e))?;
        if !test.status.success() {
            let _ = std::fs::write(conf_path, &existing);
            if let Some(d) = old_dropin {
                let _ = std::fs::write(legacy_dropin, d);
            }
            return Err(format!(
                "nginx -t gagal (rollback otomatis): {}",
                String::from_utf8_lossy(&test.stderr).trim()
            ));
        }
        let _ = Command::new(&nginx_bin).args(["-s", "reload"]).output().await;
        Ok(format!("Tuning Nginx diterapkan in-place pada {} (nginx -t OK).", conf_path))
    }
}

pub async fn apply_mariadb_tuning(cfg: MariaDbTuning) -> Result<String, String> {
    let cnf = generate_mariadb_tuning_cnf(&cfg)?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = cnf;
        Err("Tuning MariaDB hanya tersedia di server Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        use tokio::process::Command;
        let target = if Path::new("/etc/mysql/mariadb.conf.d").is_dir() {
            "/etc/mysql/mariadb.conf.d/99-lembara-tuning.cnf"
        } else {
            let _ = std::fs::create_dir_all("/etc/mysql/conf.d");
            "/etc/mysql/conf.d/99-lembara-tuning.cnf"
        };
        let old = std::fs::read_to_string(target).ok();
        std::fs::write(target, &cnf).map_err(|e| format!("Gagal menulis {}: {}", target, e))?;

        let mut ok = false;
        for svc in ["mariadb", "mysql"] {
            if let Ok(out) = Command::new("systemctl").args(["restart", svc]).output().await {
                if out.status.success() {
                    ok = true;
                    break;
                }
            }
        }
        if !ok {
            match old {
                Some(c) => {
                    let _ = std::fs::write(target, c);
                }
                None => {
                    let _ = std::fs::remove_file(target);
                }
            }
            // Restart MariaDB/MySQL back up after restoring previous config (BUG-10)
            for svc in ["mariadb", "mysql"] {
                if let Ok(out) = Command::new("systemctl").args(["restart", svc]).output().await {
                    if out.status.success() {
                        break;
                    }
                }
            }
            return Err("Gagal restart MariaDB/MySQL setelah tuning (rollback dilakukan)".to_string());
        }
        Ok(format!("Tuning MariaDB diterapkan ke {} & service di-restart.", target))
    }
}

pub async fn apply_redis_tuning(cfg: RedisTuning) -> Result<String, String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = apply_redis_conf_lines("", &cfg)?;
        Err("Tuning Redis hanya tersedia di server Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        use tokio::process::Command;
        let path = detect_redis_conf_path()
            .ok_or_else(|| "File redis.conf tidak ditemukan (pastikan Redis terpasang)".to_string())?;
        let existing = std::fs::read_to_string(path)
            .map_err(|e| format!("Gagal membaca {}: {}", path, e))?;
        let updated = apply_redis_conf_lines(&existing, &cfg)?;
        std::fs::write(path, &updated).map_err(|e| format!("Gagal menulis {}: {}", path, e))?;

        let mut restarted = false;
        let mut last_err = String::new();
        for svc in ["redis-server", "redis"] {
            if let Ok(out) = Command::new("systemctl").args(["restart", svc]).output().await {
                if out.status.success() {
                    restarted = true;
                    break;
                }
                last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            }
        }
        if !restarted {
            let _ = std::fs::write(path, &existing);
            for svc in ["redis-server", "redis"] {
                let _ = Command::new("systemctl").args(["restart", svc]).output().await;
            }
            return Err(format!("Restart Redis gagal (rollback dilakukan): {}", last_err));
        }
        Ok(format!("Tuning Redis diterapkan ke {} & service Redis di-restart.", path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ram_presets_and_config_generators() {
        let p1 = preset_for_ram("1gb");
        let p2 = preset_for_ram("2gb");
        let p4 = preset_for_ram("4gb");
        let p8 = preset_for_ram("8gb");
        assert!(p1.mariadb.innodb_buffer_pool_size_mb < p2.mariadb.innodb_buffer_pool_size_mb);
        assert!(p2.mariadb.innodb_buffer_pool_size_mb < p4.mariadb.innodb_buffer_pool_size_mb);
        assert!(p4.mariadb.innodb_buffer_pool_size_mb < p8.mariadb.innodb_buffer_pool_size_mb);

        let ng = generate_nginx_tuning_conf(&p2.nginx).expect("nginx conf");
        assert_eq!(ng.matches("worker_processes ").count(), 1);
        assert_eq!(ng.matches("worker_connections ").count(), 1);
        assert_eq!(ng.matches("keepalive_timeout ").count(), 1);
        assert_eq!(ng.matches("client_max_body_size ").count(), 1);
        assert!(ng.contains("worker_connections 2048;"));
        assert!(ng.contains("keepalive_timeout 45;"));
        assert!(ng.contains("client_max_body_size 50m;"));

        // Running apply_nginx_conf_lines a second time must never duplicate directives
        let ng2 = apply_nginx_conf_lines(&ng, &p4.nginx).expect("second apply");
        assert_eq!(ng2.matches("keepalive_timeout ").count(), 1);
        assert_eq!(ng2.matches("client_max_body_size ").count(), 1);
        assert!(ng2.contains("worker_connections 4096;"));
        assert!(ng2.contains("client_max_body_size 100m;"));

        let my = generate_mariadb_tuning_cnf(&p4.mariadb).expect("my.cnf");
        assert!(my.contains("innodb_buffer_pool_size = 1024M"));
        assert!(my.contains("max_connections = 250"));

        let rd = apply_redis_conf_lines("port 6379\nmaxmemory 64mb\n", &p4.redis).expect("redis");
        assert!(rd.contains("maxmemory 512mb"));
        assert!(rd.contains("maxmemory-policy allkeys-lru"));
        assert!(rd.contains("appendonly yes"));
    }
}
