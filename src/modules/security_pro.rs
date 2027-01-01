use crate::db::Database;
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

const WAF_CONFIG_KEY: &str = "nginx_waf_config";

pub fn detect_waf_paths() -> (std::path::PathBuf, std::path::PathBuf, String) {
    use std::path::{Path, PathBuf};
    if Path::new("/www/server/nginx/conf/nginx.conf").is_file()
        && !Path::new("/etc/nginx/conf.d").is_dir()
    {
        let http_p = PathBuf::from("/www/server/nginx/conf/lembara-waf-http.conf");
        let srv_p = PathBuf::from("/www/server/nginx/conf/lembara-waf-rules.conf");
        let dir = format!("include {};", srv_p.display());
        (http_p, srv_p, dir)
    } else {
        let http_p = PathBuf::from("/etc/nginx/conf.d/lembara-waf-http.conf");
        let srv_p = PathBuf::from("/etc/nginx/lembara-waf-rules.conf");
        let dir = format!("include {};", srv_p.display());
        (http_p, srv_p, dir)
    }
}

fn default_rate() -> u32 {
    20
}
fn default_burst() -> u32 {
    40
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NginxWafConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub cc_rate_limit: bool,
    #[serde(default = "default_rate")]
    pub rate_per_sec: u32,
    #[serde(default = "default_burst")]
    pub burst: u32,
    #[serde(default)]
    pub block_sqli_xss: bool,
    #[serde(default)]
    pub block_bad_bots: bool,
    #[serde(default)]
    pub block_sensitive_paths: bool,
    #[serde(default)]
    pub ip_blacklist: Vec<String>,
    #[serde(default)]
    pub ip_whitelist: Vec<String>,
}

impl Default for NginxWafConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cc_rate_limit: true,
            rate_per_sec: 20,
            burst: 40,
            block_sqli_xss: true,
            block_bad_bots: true,
            block_sensitive_paths: true,
            ip_blacklist: vec![],
            ip_whitelist: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WafConfigView {
    pub config: NginxWafConfig,
    pub http_snippet: String,
    pub server_snippet: String,
    pub include_directive: String,
}

pub fn validate_ip_or_cidr(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty()
        || s.contains('\n')
        || s.contains('\r')
        || s.contains(';')
        || s.contains('{')
        || s.contains('}')
        || s.contains(' ')
    {
        return Err(format!("IP/CIDR tidak valid: '{}'", raw));
    }
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| format!("Alamat IP CIDR tidak valid: '{}'", raw))?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("Prefix CIDR tidak valid: '{}'", raw))?;
        let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max_prefix {
            return Err(format!("Prefix CIDR melebihi batas (0..={}): '{}'", max_prefix, raw));
        }
        Ok(format!("{}/{}", ip, prefix))
    } else {
        let ip: IpAddr = s
            .parse()
            .map_err(|_| format!("Alamat IP tidak valid: '{}'", raw))?;
        Ok(ip.to_string())
    }
}

pub fn generate_waf_snippets(cfg: &NginxWafConfig) -> Result<(String, String), String> {
    let mut whitelist = Vec::new();
    for entry in &cfg.ip_whitelist {
        let t = entry.trim();
        if !t.is_empty() {
            whitelist.push(validate_ip_or_cidr(t)?);
        }
    }
    let mut blacklist = Vec::new();
    for entry in &cfg.ip_blacklist {
        let t = entry.trim();
        if !t.is_empty() {
            blacklist.push(validate_ip_or_cidr(t)?);
        }
    }

    let rate = cfg.rate_per_sec.clamp(1, 10_000);
    let burst = cfg.burst.clamp(1, 20_000);

    let http_snippet = if cfg.enabled && cfg.cc_rate_limit {
        format!(
            "# Managed by LEMBARA Active WAF Pro\n\
             limit_req_zone $binary_remote_addr zone=lembara_cc:10m rate={}r/s;\n\
             limit_req_status 429;\n",
            rate
        )
    } else {
        "# Managed by LEMBARA Active WAF Pro (CC rate limit disabled)\n".to_string()
    };

    if !cfg.enabled {
        return Ok((
            http_snippet,
            "# Managed by LEMBARA Active WAF Pro (disabled)\n".to_string(),
        ));
    }

    let mut srv = String::from("# Managed by LEMBARA Active WAF Pro\n");
    for ip in &whitelist {
        srv.push_str(&format!("allow {};\n", ip));
    }
    for ip in &blacklist {
        srv.push_str(&format!("deny {};\n", ip));
    }

    if cfg.cc_rate_limit {
        srv.push_str(&format!(
            "limit_req zone=lembara_cc burst={} nodelay;\n",
            burst
        ));
    }

    if cfg.block_bad_bots {
        srv.push_str(
            "if ($http_user_agent ~* \"(sqlmap|nikto|acunetix|masscan|zgrab|nmap|dirbuster|gobuster|wpscan)\") {\n\
             \x20   return 403;\n\
             }\n",
        );
    }

    if cfg.block_sensitive_paths {
        srv.push_str(
            "location ~* \"/(\\.env|\\.git|\\.svn|wp-config\\.php|composer\\.json|.*\\.(sql|bak))$\" {\n\
             \x20   deny all;\n\
             \x20   return 403;\n\
             }\n",
        );
    }

    if cfg.block_sqli_xss {
        srv.push_str(
            "if ($query_string ~* \"(union[\\s/+]+select|select.+from|information_schema|sleep\\(|benchmark\\(|<script|%3cscript|javascript:|onerror=|onload=)\") {\n\
             \x20   return 403;\n\
             }\n\
             if ($request_uri ~* \"(\\.\\./|etc/passwd|/proc/self)\") {\n\
             \x20   return 403;\n\
             }\n",
        );
    }

    Ok((http_snippet, srv))
}

pub fn load_waf_config(db: &Database) -> NginxWafConfig {
    db.get_setting(WAF_CONFIG_KEY)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<NginxWafConfig>(&s).ok())
        .unwrap_or_default()
}

pub fn get_waf_view(db: &Database) -> WafConfigView {
    let config = load_waf_config(db);
    let (http_snippet, server_snippet) =
        generate_waf_snippets(&config).unwrap_or_else(|_| (String::new(), String::new()));
    let (_, _, include_directive) = detect_waf_paths();
    WafConfigView {
        config,
        http_snippet,
        server_snippet,
        include_directive,
    }
}

pub async fn apply_waf_config(db: &Database, mut cfg: NginxWafConfig) -> Result<WafConfigView, String> {
    cfg.rate_per_sec = cfg.rate_per_sec.clamp(1, 10_000);
    cfg.burst = cfg.burst.clamp(1, 20_000);
    cfg.ip_blacklist = cfg
        .ip_blacklist
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    cfg.ip_whitelist = cfg
        .ip_whitelist
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let (http_snippet, server_snippet) = generate_waf_snippets(&cfg)?;

    let (http_path, srv_path, include_directive) = detect_waf_paths();
    #[cfg(not(target_os = "linux"))]
    let _ = (&http_path, &srv_path);

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        use tokio::process::Command;

        let old_http = std::fs::read_to_string(&http_path).ok();
        let old_srv = std::fs::read_to_string(&srv_path).ok();

        if let Some(parent) = http_path.parent() {
            let _ = std::fs::create_dir_all(parent);
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
        }

        std::fs::write(&http_path, &http_snippet)
            .map_err(|e| format!("Gagal menulis {}: {}", http_path.display(), e))?;
        let _ = std::fs::set_permissions(&http_path, std::fs::Permissions::from_mode(0o644));

        std::fs::write(&srv_path, &server_snippet)
            .map_err(|e| format!("Gagal menulis {}: {}", srv_path.display(), e))?;
        let _ = std::fs::set_permissions(&srv_path, std::fs::Permissions::from_mode(0o644));

        let rollback = || {
            match &old_http {
                Some(c) => {
                    let _ = std::fs::write(&http_path, c);
                }
                None => {
                    let _ = std::fs::remove_file(&http_path);
                }
            }
            match &old_srv {
                Some(c) => {
                    let _ = std::fs::write(&srv_path, c);
                }
                None => {
                    let _ = std::fs::remove_file(&srv_path);
                }
            }
        };

        let nginx_bin = crate::modules::nginx::detect_nginx_bin()
            .unwrap_or_else(|| "nginx".to_string());
        let test_out = match Command::new(&nginx_bin).arg("-t").output().await {
            Ok(o) => o,
            Err(e) => {
                rollback();
                return Err(format!("Gagal menjalankan '{} -t' (auto-rollback dilakukan): {}", nginx_bin, e));
            }
        };
        if !test_out.status.success() {
            rollback();
            let stderr = String::from_utf8_lossy(&test_out.stderr).trim().to_string();
            return Err(format!("nginx -t gagal (auto-rollback dilakukan): {}", stderr));
        }
        let _ = Command::new(&nginx_bin).args(["-s", "reload"]).output().await;
    }

    let json = serde_json::to_string(&cfg).map_err(|e| e.to_string())?;
    db.set_setting(WAF_CONFIG_KEY, &json)?;
    Ok(WafConfigView {
        config: cfg,
        http_snippet,
        server_snippet,
        include_directive,
    })
}

// =========================================================================
// PART 2: FAIL2BAN IPS MANAGER GUI
// =========================================================================

#[derive(Debug, Clone, Serialize)]
pub struct Fail2BanJail {
    pub name: String,
    pub currently_failed: u64,
    pub total_failed: u64,
    pub currently_banned: u64,
    pub total_banned: u64,
    pub banned_ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Fail2BanOverview {
    pub supported: bool,
    pub running: bool,
    pub jails: Vec<Fail2BanJail>,
    pub message: Option<String>,
}

pub fn parse_fail2ban_jail_list(stdout: &str) -> Vec<String> {
    for line in stdout.lines() {
        if let Some((_, rest)) = line.split_once("Jail list:") {
            return rest
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    vec![]
}

pub fn parse_fail2ban_jail_status(name: &str, stdout: &str) -> Fail2BanJail {
    let mut currently_failed = 0u64;
    let mut total_failed = 0u64;
    let mut currently_banned = 0u64;
    let mut total_banned = 0u64;
    let mut banned_ips = Vec::new();

    for line in stdout.lines() {
        let l = line.trim();
        if let Some((_, v)) = l.split_once("Currently failed:") {
            currently_failed = v.trim().parse().unwrap_or(0);
        } else if let Some((_, v)) = l.split_once("Total failed:") {
            total_failed = v.trim().parse().unwrap_or(0);
        } else if let Some((_, v)) = l.split_once("Currently banned:") {
            currently_banned = v.trim().parse().unwrap_or(0);
        } else if let Some((_, v)) = l.split_once("Total banned:") {
            total_banned = v.trim().parse().unwrap_or(0);
        } else if let Some((_, v)) = l.split_once("Banned IP list:") {
            banned_ips = v
                .split_whitespace()
                .map(|ip| ip.trim().to_string())
                .filter(|ip| !ip.is_empty())
                .collect();
        }
    }

    Fail2BanJail {
        name: name.to_string(),
        currently_failed,
        total_failed,
        currently_banned,
        total_banned,
        banned_ips,
    }
}

pub fn is_valid_jail_name(jail: &str) -> bool {
    let j = jail.trim();
    !j.is_empty()
        && j.len() <= 64
        && j.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub async fn get_fail2ban_overview() -> Fail2BanOverview {
    #[cfg(not(target_os = "linux"))]
    {
        Fail2BanOverview {
            supported: false,
            running: false,
            jails: vec![],
            message: Some("Fail2Ban IPS hanya tersedia di server Linux.".to_string()),
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::path::Path;
        use tokio::process::Command;

        let bin = if Path::new("/usr/bin/fail2ban-client").exists() {
            "/usr/bin/fail2ban-client"
        } else {
            "fail2ban-client"
        };

        let out = match Command::new(bin).arg("status").output().await {
            Ok(o) => o,
            Err(_) => {
                return Fail2BanOverview {
                    supported: false,
                    running: false,
                    jails: vec![],
                    message: Some(
                        "Fail2Ban belum terpasang. Pasang paket Fail2Ban IPS melalui tab App Store."
                            .to_string(),
                    ),
                };
            }
        };

        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Fail2BanOverview {
                supported: true,
                running: false,
                jails: vec![],
                message: Some(if err.is_empty() {
                    "Service fail2ban sedang tidak berjalan.".to_string()
                } else {
                    err
                }),
            };
        }

        let stdout = String::from_utf8_lossy(&out.stdout);
        let jail_names = parse_fail2ban_jail_list(&stdout);
        let mut jails = Vec::new();
        for name in jail_names {
            if let Ok(jout) = Command::new(bin).args(["status", &name]).output().await {
                if jout.status.success() {
                    let jtxt = String::from_utf8_lossy(&jout.stdout);
                    jails.push(parse_fail2ban_jail_status(&name, &jtxt));
                }
            }
        }

        Fail2BanOverview {
            supported: true,
            running: true,
            jails,
            message: None,
        }
    }
}

pub async fn fail2ban_unban_ip(jail: &str, ip: &str) -> Result<String, String> {
    if !is_valid_jail_name(jail) {
        return Err("Nama jail Fail2Ban tidak valid".to_string());
    }
    let parsed_ip: IpAddr = ip
        .trim()
        .parse()
        .map_err(|_| format!("Alamat IP tidak valid: '{}'", ip))?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = parsed_ip;
        Err("Fail2Ban unban hanya tersedia di server Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        use tokio::process::Command;
        let ip_str = parsed_ip.to_string();
        let out = Command::new("fail2ban-client")
            .args(["set", jail.trim(), "unbanip", &ip_str])
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan fail2ban-client: {}", e))?;
        if out.status.success() {
            Ok(format!("IP {} berhasil di-unban dari jail '{}'", ip_str, jail.trim()))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

pub async fn fail2ban_apply_preset(preset: &str) -> Result<String, String> {
    let p = preset.trim().to_ascii_lowercase();
    if !matches!(p.as_str(), "default" | "ssh_nginx" | "sshd") {
        return Err("Preset tidak dikenali (gunakan 'ssh_nginx' atau 'sshd')".to_string());
    }

    let mut conf = String::from(
        "# Managed by LEMBARA Fail2Ban IPS\n\
         [sshd]\n\
         enabled = true\n\
         maxretry = 5\n\
         bantime = 1h\n\
         findtime = 10m\n",
    );
    if p != "sshd" {
        conf.push_str(
            "\n[nginx-http-auth]\n\
             enabled = true\n\
             maxretry = 5\n\
             bantime = 1h\n\
             findtime = 10m\n",
        );
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = conf;
        Err("Preset Fail2Ban hanya tersedia di server Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        use tokio::process::Command;
        let path = "/etc/fail2ban/jail.d/lembara.local";
        let _ = std::fs::create_dir_all("/etc/fail2ban/jail.d");
        std::fs::write(path, &conf)
            .map_err(|e| format!("Gagal menulis {}: {}", path, e))?;
        let _ = Command::new("systemctl")
            .args(["enable", "--now", "fail2ban"])
            .output()
            .await;
        let out = Command::new("fail2ban-client")
            .arg("reload")
            .output()
            .await
            .map_err(|e| format!("Gagal reload fail2ban: {}", e))?;
        if out.status.success() {
            Ok(format!("Preset '{}' diterapkan ke {} & Fail2Ban di-reload.", p, path))
        } else {
            Err(format!(
                "Fail2Ban reload gagal: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

// =========================================================================
// PART 3: WEBSITE TAMPER-PROOF / ANTI-DEFACE (chattr +i)
// =========================================================================

#[derive(Debug, Clone, Serialize)]
pub struct TamperRule {
    pub id: i64,
    pub root_path: String,
    pub whitelist_subdirs: String,
    pub locked: bool,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct UpsertTamperRequest {
    pub root_path: String,
    #[serde(default = "default_whitelist_subdirs")]
    pub whitelist_subdirs: String,
    #[serde(default = "default_true")]
    pub lock: bool,
}

fn default_whitelist_subdirs() -> String {
    "uploads,storage,cache,tmp".to_string()
}
fn default_true() -> bool {
    true
}

pub fn validate_tamper_root_path(raw: &str) -> Result<String, String> {
    let p = raw.trim().trim_end_matches('/');
    if !p.starts_with('/')
        || p.contains("..")
        || p.contains('\0')
        || p.contains('\n')
        || p.contains('\r')
        || p.contains(';')
    {
        return Err(format!("Path Tamper-Proof tidak valid: '{}'", raw));
    }
    let allowed_bases = ["/www/wwwroot/", "/var/www/", "/opt/"];
    let ok_base = allowed_bases.iter().any(|b| {
        if let Some(rest) = p.strip_prefix(b) {
            !rest.is_empty() && !rest.starts_with('/')
        } else {
            false
        }
    });
    if !ok_base {
        return Err(format!(
            "Demi keamanan OS, Tamper-Proof hanya diizinkan pada subdirektori di bawah /www/wwwroot/, /var/www/, atau /opt/ (ditolak: '{}')",
            p
        ));
    }
    Ok(p.to_string())
}

pub fn validate_whitelist_subdirs(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let s = part.trim();
        if s.is_empty() {
            continue;
        }
        if s.contains("..")
            || s.contains('/')
            || s.contains('\\')
            || s.contains('\0')
            || !s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        {
            return Err(format!("Nama folder whitelist tidak valid: '{}'", s));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

pub async fn apply_tamper_lock(
    root_path: &str,
    whitelist: &[String],
    lock: bool,
) -> Result<String, String> {
    let valid_root = validate_tamper_root_path(root_path)?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = whitelist;
        Ok(format!(
            "[Simulasi non-Linux] {} pada {}",
            if lock { "LOCK (+i)" } else { "UNLOCK (-i)" },
            valid_root
        ))
    }

    #[cfg(target_os = "linux")]
    {
        use std::path::Path;
        use tokio::process::Command;

        // Canonicalize to prevent symlink escape (e.g. /www/wwwroot/evil -> /etc) (BUG-09)
        let canon = std::fs::canonicalize(&valid_root)
            .map_err(|_| format!("Direktori '{}' tidak ditemukan", valid_root))?;
        let canon_str = canon.to_string_lossy().to_string();
        let safe_canon = validate_tamper_root_path(&canon_str)?;
        if !Path::new(&safe_canon).is_dir() {
            return Err(format!("Direktori '{}' tidak valid", safe_canon));
        }

        let flag = if lock { "+i" } else { "-i" };
        // Use `find ! -type l` so symlinks (e.g. Laravel public/storage, node_modules/.bin) do not cause chattr -R to fail
        let out = Command::new("find")
            .args([&safe_canon, "!", "-type", "l", "-exec", "chattr", flag, "{}", "+"])
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan find+chattr: {}", e))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("chattr {} gagal: {}", flag, err));
        }

        if lock {
            let mut unlocked_subs = Vec::new();
            for sub in whitelist {
                let sub_path = Path::new(&safe_canon).join(sub);
                if sub_path.exists() {
                    let _ = Command::new("find")
                        .args([&sub_path.to_string_lossy(), "!", "-type", "l", "-exec", "chattr", "-i", "{}", "+"])
                        .output()
                        .await;
                    unlocked_subs.push(sub.as_str());
                }
            }
            Ok(format!(
                "Direktori '{}' dikunci immutable (+i). Whitelist tetap writable: [{}]",
                safe_canon,
                unlocked_subs.join(", ")
            ))
        } else {
            Ok(format!("Kunci immutable (-i) dilepas pada '{}'", safe_canon))
        }
    }
}

pub fn list_tamper_rules(db: &Database) -> Result<Vec<TamperRule>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, root_path, whitelist_subdirs, locked, updated_at \
                 FROM tamper_rules ORDER BY id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(TamperRule {
                    id: r.get(0)?,
                    root_path: r.get(1)?,
                    whitelist_subdirs: r.get(2)?,
                    locked: r.get::<_, i64>(3)? != 0,
                    updated_at: r.get(4)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    })
}

pub fn get_tamper_rule(db: &Database, id: i64) -> Result<Option<TamperRule>, String> {
    Ok(list_tamper_rules(db)?.into_iter().find(|r| r.id == id))
}

pub async fn upsert_tamper_rule(
    db: &Database,
    req: UpsertTamperRequest,
) -> Result<(TamperRule, String), String> {
    let root = validate_tamper_root_path(&req.root_path)?;
    let wl = validate_whitelist_subdirs(&req.whitelist_subdirs)?;
    let wl_csv = wl.join(",");

    let msg = apply_tamper_lock(&root, &wl, req.lock).await?;
    let now = Utc::now().to_rfc3339();
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO tamper_rules (root_path, whitelist_subdirs, locked, updated_at) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(root_path) DO UPDATE SET \
             whitelist_subdirs = excluded.whitelist_subdirs, locked = excluded.locked, updated_at = excluded.updated_at",
            params![root, wl_csv, if req.lock { 1 } else { 0 }, now],
        )
        .map_err(|e| format!("Gagal menyimpan tamper rule: {}", e))?;
        Ok(())
    })?;

    let rule = list_tamper_rules(db)?
        .into_iter()
        .find(|r| r.root_path == root)
        .ok_or_else(|| "Rule tamper-proof tidak ditemukan".to_string())?;
    Ok((rule, msg))
}

pub async fn toggle_tamper_rule(
    db: &Database,
    id: i64,
    lock: bool,
) -> Result<(TamperRule, String), String> {
    let existing = get_tamper_rule(db, id)?
        .ok_or_else(|| "Aturan Tamper-Proof tidak ditemukan".to_string())?;
    let wl = validate_whitelist_subdirs(&existing.whitelist_subdirs)?;
    let msg = apply_tamper_lock(&existing.root_path, &wl, lock).await?;
    let now = Utc::now().to_rfc3339();
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE tamper_rules SET locked = ?1, updated_at = ?2 WHERE id = ?3",
            params![if lock { 1 } else { 0 }, now, id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    let updated = get_tamper_rule(db, id)?
        .ok_or_else(|| "Aturan Tamper-Proof tidak ditemukan".to_string())?;
    Ok((updated, msg))
}

pub async fn delete_tamper_rule(db: &Database, id: i64) -> Result<String, String> {
    let existing = get_tamper_rule(db, id)?
        .ok_or_else(|| "Aturan Tamper-Proof tidak ditemukan".to_string())?;
    // Always unlock (-i) before removing from DB; propagate error if path still exists so folder is never left stranded locked (BUG-09)
    if existing.locked && std::path::Path::new(&existing.root_path).exists() {
        apply_tamper_lock(&existing.root_path, &[], false).await?;
    }
    db.with_conn(|conn| {
        conn.execute("DELETE FROM tamper_rules WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    Ok(format!(
        "Aturan Tamper-Proof '{}' dibuka (-i) dan dihapus.",
        existing.root_path
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_waf_snippet_generation_and_ip_injection_guard() {
        let mut cfg = NginxWafConfig::default();
        cfg.enabled = true;
        cfg.rate_per_sec = 30;
        cfg.burst = 60;
        cfg.ip_whitelist = vec!["10.0.0.1".to_string(), "192.168.1.0/24".to_string()];
        cfg.ip_blacklist = vec!["203.0.113.5".to_string()];

        let (http, srv) = generate_waf_snippets(&cfg).expect("valid waf config");
        assert!(http.contains("rate=30r/s"));
        assert!(srv.contains("allow 10.0.0.1;"));
        assert!(srv.contains("allow 192.168.1.0/24;"));
        assert!(srv.contains("deny 203.0.113.5;"));
        assert!(srv.contains("limit_req zone=lembara_cc burst=60 nodelay;"));
        assert!(srv.contains("sqlmap|nikto"));
        assert!(srv.contains("wp-config"));
        assert!(srv.contains("union"));

        // Injection attempts must be rejected
        cfg.ip_blacklist.push("1.2.3.4; return 200;".to_string());
        assert!(generate_waf_snippets(&cfg).is_err());

        cfg.ip_blacklist = vec!["192.168.1.0/33".to_string()];
        assert!(generate_waf_snippets(&cfg).is_err());
    }

    #[test]
    fn test_fail2ban_parsers() {
        let status_out = "Status\n|- Number of jail: 2\n`- Jail list:\tsshd, nginx-http-auth\n";
        let jails = parse_fail2ban_jail_list(status_out);
        assert_eq!(jails, vec!["sshd", "nginx-http-auth"]);

        let jail_out = "\
Status for the jail: sshd
|- Filter
|  |- Currently failed:\t3
|  |- Total failed:\t42
`- Actions
   |- Currently banned:\t2
   |- Total banned:\t9
   `- Banned IP list:\t198.51.100.10 203.0.113.77
";
        let parsed = parse_fail2ban_jail_status("sshd", jail_out);
        assert_eq!(parsed.name, "sshd");
        assert_eq!(parsed.currently_failed, 3);
        assert_eq!(parsed.total_failed, 42);
        assert_eq!(parsed.currently_banned, 2);
        assert_eq!(parsed.total_banned, 9);
        assert_eq!(parsed.banned_ips, vec!["198.51.100.10", "203.0.113.77"]);
    }

    #[test]
    fn test_tamper_path_and_whitelist_validation() {
        assert_eq!(
            validate_tamper_root_path("/www/wwwroot/app/").unwrap(),
            "/www/wwwroot/app"
        );
        assert_eq!(
            validate_tamper_root_path("/var/www/html").unwrap(),
            "/var/www/html"
        );
        assert_eq!(
            validate_tamper_root_path("/opt/myservice").unwrap(),
            "/opt/myservice"
        );

        for bad in ["/", "/etc", "/var/lib", "/www/wwwroot", "/var/www", "/www/wwwroot/../etc"] {
            assert!(
                validate_tamper_root_path(bad).is_err(),
                "expected '{}' to be rejected",
                bad
            );
        }

        let wl = validate_whitelist_subdirs("uploads, storage, cache").unwrap();
        assert_eq!(wl, vec!["uploads", "storage", "cache"]);
        assert!(validate_whitelist_subdirs("uploads,../etc").is_err());
        assert!(validate_whitelist_subdirs("a/b").is_err());
    }
}
