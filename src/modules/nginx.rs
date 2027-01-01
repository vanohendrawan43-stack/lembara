use crate::db::Database;
use chrono::Utc;
use ring::digest;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct ListeningPort {
    pub address: String,
    pub port: u16,
    pub process: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VhostItem {
    pub file: String,
    pub path: String,
    pub server_names: Vec<String>,
    pub proxy_targets: Vec<String>,
    pub ssl_enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct NginxOverview {
    pub supported: bool,
    pub nginx_bin: Option<String>,
    pub vhost_dir: Option<String>,
    pub vhosts: Vec<VhostItem>,
    pub listening_ports: Vec<ListeningPort>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpTrafficStat {
    pub ip: String,
    pub requests: u64,
    pub errors_4xx_5xx: u64,
    pub suspicious_hits: u64,
    pub threat_level: String, // normal | suspicious | high
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentThreat {
    pub ip: String,
    pub method: String,
    pub path: String,
    pub status: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct SslCertInfo {
    pub domain: String,
    pub path: String,
    pub not_after: String,
    pub days_left: i64,
    pub status: String, // ok | warn | critical | expired
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficOverview {
    pub supported: bool,
    pub log_source: Option<String>,
    pub total_requests: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub top_ips: Vec<IpTrafficStat>,
    pub recent_threats: Vec<RecentThreat>,
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateProxyRequest {
    pub domain: String,
    pub upstream_port: u16,
    #[serde(default)]
    pub upstream_host: Option<String>,
    #[allow(dead_code)]
    #[serde(default = "default_true")]
    pub websocket: bool,
    #[serde(default = "default_true")]
    pub security_headers: bool,
    #[serde(default)]
    pub rate_limit: bool,
}

fn default_true() -> bool {
    true
}

pub fn is_valid_domain(domain: &str) -> bool {
    let d = domain.trim();
    if d.is_empty() || d.len() > 253 || !d.contains('.') {
        return false;
    }
    if d.starts_with('.') || d.ends_with('.') || d.contains("..") {
        return false;
    }
    d.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

pub fn is_valid_email(email: &str) -> bool {
    let e = email.trim();
    if e.len() < 5 || e.len() > 128 || e.contains(char::is_whitespace) {
        return false;
    }
    let Some((local, dom)) = e.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
        && is_valid_domain(dom)
}

pub fn detect_nginx_log_dir() -> &'static str {
    if Path::new("/www/server/nginx/sbin/nginx").exists() && Path::new("/www/wwwlogs").is_dir() {
        "/www/wwwlogs"
    } else if Path::new("/var/log/nginx").is_dir() {
        "/var/log/nginx"
    } else if Path::new("/www/wwwlogs").is_dir() {
        "/www/wwwlogs"
    } else {
        "/var/log/nginx"
    }
}

fn find_best_server_name_insert_pos(cleaned: &str) -> Option<usize> {
    let mut offset = 0usize;
    let mut first_valid: Option<usize> = None;
    let mut ssl_block_pos: Option<usize> = None;

    let mut in_server = false;
    let mut brace_depth: i32 = 0;
    let mut cur_block_has_ssl = false;
    let mut cur_block_sn_pos: Option<usize> = None;

    for raw_line in cleaned.split_inclusive('\n') {
        let trimmed = raw_line.trim();
        let line_end = offset + raw_line.len();

        if !trimmed.starts_with('#') {
            if !in_server && (trimmed.starts_with("server ") || trimmed.starts_with("server{")) {
                in_server = true;
                brace_depth = 0;
                cur_block_has_ssl = false;
                cur_block_sn_pos = None;
            }
            if in_server {
                let opens = trimmed.chars().filter(|&c| c == '{').count() as i32;
                let closes = trimmed.chars().filter(|&c| c == '}').count() as i32;
                brace_depth += opens - closes;

                if trimmed.starts_with("ssl_certificate ")
                    || (trimmed.starts_with("listen ") && trimmed.contains("443"))
                {
                    cur_block_has_ssl = true;
                }
                if trimmed.starts_with("server_name ") && cur_block_sn_pos.is_none() {
                    cur_block_sn_pos = Some(line_end);
                    if first_valid.is_none() {
                        first_valid = Some(line_end);
                    }
                }
                if brace_depth <= 0 && closes > 0 {
                    if cur_block_has_ssl && cur_block_sn_pos.is_some() {
                        ssl_block_pos = cur_block_sn_pos;
                    }
                    in_server = false;
                }
            } else if trimmed.starts_with("server_name ") && first_valid.is_none() {
                first_valid = Some(line_end);
            }
        }
        offset = line_end;
    }

    ssl_block_pos.or(first_valid)
}

pub fn detect_nginx_bin() -> Option<String> {
    let candidates = [
        "/www/server/nginx/sbin/nginx",
        "/usr/sbin/nginx",
        "/usr/local/sbin/nginx",
    ];
    for c in candidates {
        if Path::new(c).exists() {
            return Some(c.to_string());
        }
    }
    None
}

fn detect_vhost_dir() -> Option<PathBuf> {
    let candidates = [
        "/www/vhost/nginx",
        "/www/server/panel/vhost/nginx",
        "/etc/nginx/sites-enabled",
        "/etc/nginx/conf.d",
    ];
    for c in candidates {
        let p = Path::new(c);
        if p.is_dir() {
            return Some(p.to_path_buf());
        }
    }
    None
}

fn parse_vhost_info(file_name: &str, path: &Path, content: &str) -> VhostItem {
    let mut server_names = Vec::new();
    let mut proxy_targets = Vec::new();
    let mut ssl_enabled = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with("server_name ") {
            let body = line
                .trim_start_matches("server_name")
                .trim_end_matches(';')
                .trim();
            for name in body.split_whitespace() {
                if !name.is_empty() && name != "_" && !server_names.contains(&name.to_string()) {
                    server_names.push(name.to_string());
                }
            }
        } else if line.starts_with("proxy_pass ") {
            let target = line
                .trim_start_matches("proxy_pass")
                .trim_end_matches(';')
                .trim()
                .to_string();
            if !target.is_empty() && !proxy_targets.contains(&target) {
                proxy_targets.push(target);
            }
        } else if line.starts_with("ssl_certificate ") {
            ssl_enabled = true;
        }
    }

    VhostItem {
        file: file_name.to_string(),
        path: path.to_string_lossy().to_string(),
        server_names,
        proxy_targets,
        ssl_enabled,
    }
}

fn parse_vhost_file(path: &Path) -> Option<VhostItem> {
    let file_name = path.file_name()?.to_string_lossy().to_string();
    if !file_name.ends_with(".conf") || file_name.starts_with("0.") {
        return None;
    }
    let content = fs::read_to_string(path).ok()?;
    Some(parse_vhost_info(&file_name, path, &content))
}

pub async fn list_listening_ports() -> Vec<ListeningPort> {
    #[cfg(not(target_os = "linux"))]
    {
        vec![]
    }

    #[cfg(target_os = "linux")]
    {
        let Ok(out) = Command::new("ss").args(["-tlnpH"]).output().await else {
            return vec![];
        };
        if !out.status.success() {
            return vec![];
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut ports = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for line in stdout.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            let local = cols[3];
            let Some((addr, port_str)) = local.rsplit_once(':') else {
                continue;
            };
            let Ok(port) = port_str.parse::<u16>() else {
                continue;
            };
            if matches!(port, 21 | 22 | 53 | 80 | 443 | 2626 | 3306) {
                continue;
            }
            let proc_col = cols.get(5).copied().unwrap_or("");
            let process = proc_col
                .split('"')
                .nth(1)
                .unwrap_or("unknown")
                .to_string();
            if seen.insert((port, process.clone())) {
                ports.push(ListeningPort {
                    address: addr.to_string(),
                    port,
                    process,
                });
            }
        }
        ports.sort_by_key(|p| p.port);
        ports
    }
}

pub async fn get_overview() -> NginxOverview {
    let nginx_bin = detect_nginx_bin();
    let vhost_dir = detect_vhost_dir();
    let listening_ports = list_listening_ports().await;

    let Some(dir) = vhost_dir.as_ref() else {
        return NginxOverview {
            supported: false,
            nginx_bin,
            vhost_dir: None,
            vhosts: vec![],
            listening_ports,
            message: Some(
                "Nginx vhost directory tidak ditemukan (mode lokal Windows atau Nginx belum terpasang)."
                    .to_string(),
            ),
        };
    };

    let mut vhosts = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(v) = parse_vhost_file(&entry.path()) {
                vhosts.push(v);
            }
        }
    }
    vhosts.sort_by(|a, b| a.file.cmp(&b.file));

    NginxOverview {
        supported: true,
        nginx_bin,
        vhost_dir: Some(dir.to_string_lossy().to_string()),
        vhosts,
        listening_ports,
        message: None,
    }
}

pub fn generate_proxy_config(req: &CreateProxyRequest) -> String {
    let domain = req.domain.trim();
    let host = req
        .upstream_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1");

    let ws_block = if req.websocket {
        "        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n"
    } else {
        "        proxy_http_version 1.1;\n"
    };

    let sec_block = if req.security_headers {
        "    add_header X-Frame-Options \"SAMEORIGIN\" always;\n    add_header X-Content-Type-Options \"nosniff\" always;\n    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
    } else {
        ""
    };

    let rl_note = if req.rate_limit {
        "    # Basic connection limit protection\n    limit_rate_after 5m;\n    limit_rate 512k;\n"
    } else {
        ""
    };

    format!(
        "# Generated by LEMBARA Reverse Proxy Manager\nserver {{\n    listen 80;\n    server_name {domain};\n{sec_block}{rl_note}\n    location / {{\n        proxy_pass http://{host}:{port};\n{ws_block}        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_read_timeout 120s;\n    }}\n}}\n",
        domain = domain,
        host = host,
        port = req.upstream_port,
        ws_block = ws_block,
        sec_block = sec_block,
        rl_note = rl_note,
    )
}

pub async fn create_reverse_proxy(req: CreateProxyRequest) -> Result<String, String> {
    if !is_valid_domain(&req.domain) {
        return Err("Format domain tidak valid (contoh: app.example.com)".to_string());
    }
    if req.upstream_port == 0 {
        return Err("Port upstream harus 1..65535".to_string());
    }
    if let Some(ref h) = req.upstream_host {
        let h = h.trim();
        if !h.is_empty() && !matches!(h, "127.0.0.1" | "localhost") && h.parse::<std::net::IpAddr>().is_err() {
            return Err("Upstream host harus IP valid atau localhost".to_string());
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let preview = generate_proxy_config(&req);
        return Err(format!(
            "Deploy Nginx hanya tersedia di Linux. Preview config:\n{}",
            preview
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let nginx_bin = detect_nginx_bin()
            .ok_or_else(|| "Binary nginx tidak ditemukan di server".to_string())?;
        let vhost_dir = detect_vhost_dir()
            .ok_or_else(|| "Direktori vhost nginx tidak ditemukan".to_string())?;

        let conf_path = vhost_dir.join(format!("{}.conf", req.domain.trim()));
        let backup = if conf_path.exists() {
            Some(fs::read_to_string(&conf_path).map_err(|e| format!("Gagal backup config lama: {}", e))?)
        } else {
            None
        };

        let content = generate_proxy_config(&req);
        fs::write(&conf_path, &content)
            .map_err(|e| format!("Gagal menulis vhost {:?}: {}", conf_path, e))?;

        let test = Command::new(&nginx_bin)
            .arg("-t")
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan nginx -t: {}", e))?;

        if !test.status.success() {
            // Auto-rollback!
            if let Some(old) = backup {
                let _ = fs::write(&conf_path, old);
            } else {
                let _ = fs::remove_file(&conf_path);
            }
            return Err(format!(
                "Validasi nginx -t gagal (config di-rollback): {}",
                String::from_utf8_lossy(&test.stderr).trim()
            ));
        }

        let reload = Command::new(&nginx_bin)
            .args(["-s", "reload"])
            .output()
            .await
            .map_err(|e| format!("Gagal reload nginx: {}", e))?;

        if !reload.status.success() {
            return Err(format!(
                "Nginx reload gagal: {}",
                String::from_utf8_lossy(&reload.stderr).trim()
            ));
        }

        let host_used = req
            .upstream_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1");
        Ok(format!(
            "Reverse proxy {} -> {}:{} aktif & nginx berhasil di-reload.",
            req.domain.trim(),
            host_used,
            req.upstream_port
        ))
    }
}

pub fn inject_acme_challenge_location(conf: &str, webroot: &str) -> Result<String, String> {
    if conf.contains(".well-known/acme-challenge") {
        return Ok(conf.to_string());
    }
    let snippet = format!(
        "    location ^~ /.well-known/acme-challenge/ {{\n        root {};\n        default_type text/plain;\n    }}\n",
        webroot
    );
    if let Some(insert_at) = find_best_server_name_insert_pos(conf) {
        let mut out = String::with_capacity(conf.len() + snippet.len());
        out.push_str(&conf[..insert_at]);
        out.push_str(&snippet);
        out.push_str(&conf[insert_at..]);
        return Ok(out);
    }
    Err("Format file vhost Nginx tidak valid (server_name tidak ditemukan)".to_string())
}

pub fn inject_ssl_directives(conf: &str, domain: &str) -> Result<String, String> {
    if conf.contains("ssl_certificate ") {
        return Ok(conf.to_string());
    }
    let snippet = format!(
        "    listen 443 ssl;\n    ssl_certificate /etc/letsencrypt/live/{d}/fullchain.pem;\n    ssl_certificate_key /etc/letsencrypt/live/{d}/privkey.pem;\n    ssl_protocols TLSv1.2 TLSv1.3;\n",
        d = domain
    );
    if let Some(insert_at) = find_best_server_name_insert_pos(conf) {
        let mut out = String::with_capacity(conf.len() + snippet.len());
        out.push_str(&conf[..insert_at]);
        out.push_str(&snippet);
        out.push_str(&conf[insert_at..]);
        return Ok(out);
    }
    Err("Format file vhost Nginx tidak valid (server_name tidak ditemukan)".to_string())
}

#[cfg(target_os = "linux")]
async fn issue_ssl_webroot(domain: &str, email: &str) -> Result<String, String> {
    let nginx_bin =
        detect_nginx_bin().ok_or_else(|| "Binary nginx tidak ditemukan di server".to_string())?;
    let vhost_dir = detect_vhost_dir()
        .ok_or_else(|| "Direktori vhost nginx tidak ditemukan di server".to_string())?;

    // Find vhost file for this domain (prefer `<domain>.conf`, fallback scan server_name)
    let mut conf_path = vhost_dir.join(format!("{}.conf", domain));
    if !conf_path.is_file() {
        if let Ok(rd) = fs::read_dir(&vhost_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("conf") {
                    if let Ok(raw) = fs::read_to_string(&p) {
                        let info = parse_vhost_info(&e.file_name().to_string_lossy(), &p, &raw);
                        if info.server_names.iter().any(|s| s.eq_ignore_ascii_case(domain)) {
                            conf_path = p;
                            break;
                        }
                    }
                }
            }
        }
    }
    if !conf_path.is_file() {
        return Err(format!(
            "File vhost untuk domain '{}' tidak ditemukan di {}",
            domain,
            vhost_dir.display()
        ));
    }

    let webroot = "/var/www/lembara-acme";
    fs::create_dir_all(webroot).map_err(|e| format!("Gagal membuat {}: {}", webroot, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(webroot, fs::Permissions::from_mode(0o755));
    }

    let original_conf = fs::read_to_string(&conf_path)
        .map_err(|e| format!("Gagal membaca vhost {}: {}", conf_path.display(), e))?;

    // Step 1: Ensure `/.well-known/acme-challenge/` is served from webroot & reload Nginx
    let acme_conf = inject_acme_challenge_location(&original_conf, webroot)?;
    if acme_conf != original_conf {
        fs::write(&conf_path, &acme_conf)
            .map_err(|e| format!("Gagal menulis vhost ACME: {}", e))?;
        let test = Command::new(&nginx_bin)
            .arg("-t")
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan nginx -t: {}", e))?;
        if !test.status.success() {
            let _ = fs::write(&conf_path, &original_conf);
            return Err(format!(
                "Validasi nginx -t gagal saat menyiapkan ACME webroot: {}",
                String::from_utf8_lossy(&test.stderr).trim()
            ));
        }
        let _ = Command::new(&nginx_bin).args(["-s", "reload"]).output().await;
    }

    // Step 2: Issue certificate via `certbot certonly --webroot` (zero dependency on python3-certbot-nginx!)
    let out = Command::new("certbot")
        .args([
            "certonly",
            "--webroot",
            "-w",
            webroot,
            "-d",
            domain,
            "--non-interactive",
            "--agree-tos",
            "-m",
            email,
        ])
        .output()
        .await
        .map_err(|e| format!("certbot tidak ditemukan atau gagal dijalankan: {}", e))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(if !stderr.is_empty() { stderr } else { stdout });
    }

    // Step 3: Inject SSL directives into vhost, validate `nginx -t` with auto-rollback, and reload
    let current_conf = fs::read_to_string(&conf_path).unwrap_or(acme_conf);
    let ssl_conf = inject_ssl_directives(&current_conf, domain)?;
    if ssl_conf != current_conf {
        fs::write(&conf_path, &ssl_conf)
            .map_err(|e| format!("Sertifikat terbit, tapi gagal menulis SSL ke vhost: {}", e))?;
        let test = Command::new(&nginx_bin)
            .arg("-t")
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan nginx -t: {}", e))?;
        if !test.status.success() {
            let _ = fs::write(&conf_path, &current_conf);
            return Err(format!(
                "Sertifikat terbit, tapi nginx -t gagal saat pasang SSL (di-rollback): {}",
                String::from_utf8_lossy(&test.stderr).trim()
            ));
        }
        let _ = Command::new(&nginx_bin).args(["-s", "reload"]).output().await;
    }

    Ok(format!(
        "SSL Let's Encrypt berhasil diterbitkan (webroot mode) & diaktifkan untuk {}",
        domain
    ))
}

pub async fn issue_ssl(domain: &str, email: &str) -> Result<String, String> {
    if !is_valid_domain(domain) {
        return Err("Domain tidak valid".to_string());
    }
    if !is_valid_email(email) {
        return Err("Email Let's Encrypt tidak valid".to_string());
    }

    #[cfg(not(target_os = "linux"))]
    {
        return Err("Penerbitan SSL Let's Encrypt hanya tersedia di VPS Linux".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let dom = domain.trim();
        let em = email.trim();

        // On custom Nginx (/www/server/nginx), `python3-certbot-nginx` is not used — use webroot mode directly
        if detect_nginx_bin().as_deref() == Some("/www/server/nginx/sbin/nginx") {
            return issue_ssl_webroot(dom, em).await;
        }

        let out = Command::new("certbot")
            .args([
                "--nginx",
                "-d",
                dom,
                "--non-interactive",
                "--agree-tos",
                "-m",
                em,
            ])
            .output()
            .await
            .map_err(|e| format!("certbot tidak ditemukan atau gagal dijalankan: {}", e))?;

        if out.status.success() {
            Ok(format!("SSL Let's Encrypt berhasil diterbitkan untuk {}", dom))
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if stderr.contains("nginx plugin does not appear to be installed") {
                return issue_ssl_webroot(dom, em).await;
            }
            Err(stderr)
        }
    }
}

pub fn is_valid_vhost_filename(file: &str) -> bool {
    let f = file.trim();
    !f.is_empty()
        && f.len() <= 128
        && f.ends_with(".conf")
        && !f.contains('/')
        && !f.contains('\\')
        && !f.contains("..")
        && f.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub fn read_vhost_raw(file: &str) -> Result<String, String> {
    if !is_valid_vhost_filename(file) {
        return Err("Nama file vhost tidak valid".to_string());
    }
    let dir = detect_vhost_dir().ok_or_else(|| "Direktori vhost Nginx tidak ditemukan".to_string())?;
    let path = dir.join(file.trim());
    fs::read_to_string(&path).map_err(|e| format!("Gagal membaca vhost {}: {}", file, e))
}

pub async fn save_vhost_raw(file: &str, content: &str) -> Result<String, String> {
    if !is_valid_vhost_filename(file) {
        return Err("Nama file vhost tidak valid".to_string());
    }
    if content.len() > 512 * 1024 {
        return Err("Ukuran config vhost melebihi 512 KB".to_string());
    }

    #[cfg(not(target_os = "linux"))]
    {
        return Err("Edit & reload vhost Nginx hanya tersedia di Linux".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let nginx_bin = detect_nginx_bin().ok_or_else(|| "Binary nginx tidak ditemukan".to_string())?;
        let dir = detect_vhost_dir().ok_or_else(|| "Direktori vhost Nginx tidak ditemukan".to_string())?;
        let conf_path = dir.join(file.trim());
        let backup = fs::read_to_string(&conf_path).ok();

        fs::write(&conf_path, content).map_err(|e| format!("Gagal menulis vhost: {}", e))?;

        let test = Command::new(&nginx_bin)
            .arg("-t")
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan nginx -t: {}", e))?;

        if !test.status.success() {
            if let Some(old) = backup {
                let _ = fs::write(&conf_path, old);
            } else {
                let _ = fs::remove_file(&conf_path);
            }
            return Err(format!(
                "Validasi nginx -t gagal (config otomatis di-rollback):\n{}",
                String::from_utf8_lossy(&test.stderr).trim()
            ));
        }

        let reload = Command::new(&nginx_bin)
            .args(["-s", "reload"])
            .output()
            .await
            .map_err(|e| format!("Gagal reload nginx: {}", e))?;

        if !reload.status.success() {
            return Err(format!(
                "Nginx reload gagal: {}",
                String::from_utf8_lossy(&reload.stderr).trim()
            ));
        }

        Ok(format!("Vhost {} berhasil disimpan, lolos nginx -t & di-reload.", file.trim()))
    }
}

pub async fn delete_vhost(file: &str) -> Result<String, String> {
    if !is_valid_vhost_filename(file) {
        return Err("Nama file vhost tidak valid".to_string());
    }
    if file.starts_with("0.") || file == "default.conf" {
        return Err("Vhost default sistem tidak dapat dihapus".to_string());
    }

    #[cfg(not(target_os = "linux"))]
    {
        return Err("Hapus vhost Nginx hanya tersedia di Linux".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let nginx_bin = detect_nginx_bin().ok_or_else(|| "Binary nginx tidak ditemukan".to_string())?;
        let dir = detect_vhost_dir().ok_or_else(|| "Direktori vhost Nginx tidak ditemukan".to_string())?;
        let conf_path = dir.join(file.trim());
        if !conf_path.exists() {
            return Err("File vhost tidak ditemukan".to_string());
        }
        fs::remove_file(&conf_path).map_err(|e| format!("Gagal menghapus vhost: {}", e))?;
        let _ = Command::new(&nginx_bin).args(["-s", "reload"]).output().await;
        Ok(format!("Vhost {} dihapus dan Nginx di-reload.", file.trim()))
    }
}

fn is_suspicious_path(path: &str) -> bool {
    let p = path.to_lowercase();
    p.contains(".env")
        || p.contains("/.git")
        || p.contains("wp-login")
        || p.contains("wp-admin")
        || p.contains("xmlrpc.php")
        || p.contains("phpmyadmin")
        || p.contains("../")
        || p.contains("/etc/passwd")
        || p.contains("eval(")
        || p.contains("union+select")
}

fn read_tail_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).to_string();
    if start > 0 {
        // Drop partial first line after mid-file seek
        text.split_once('\n')
            .map(|(_, rest)| rest.to_string())
            .or(Some(text))
    } else {
        Some(text)
    }
}

pub fn analyze_traffic() -> TrafficOverview {
    let mut log_files: Vec<PathBuf> = Vec::new();
    let std_log = Path::new("/var/log/nginx/access.log");
    if std_log.is_file() {
        log_files.push(std_log.to_path_buf());
    }
    let aa_dir = Path::new("/www/wwwlogs");
    if aa_dir.is_dir() {
        if let Ok(rd) = fs::read_dir(aa_dir) {
            for e in rd.flatten() {
                let p = e.path();
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if p.is_file() && name.ends_with(".log") && !name.contains("error") {
                    log_files.push(p);
                }
            }
        }
    }

    if log_files.is_empty() {
        return TrafficOverview {
            supported: false,
            log_source: None,
            total_requests: 0,
            status_2xx: 0,
            status_3xx: 0,
            status_4xx: 0,
            status_5xx: 0,
            top_ips: vec![],
            recent_threats: vec![],
            message: Some("Access log Nginx tidak ditemukan (/var/log/nginx/access.log atau /www/wwwlogs).".to_string()),
        };
    }

    let mut total: u64 = 0;
    let mut s2: u64 = 0;
    let mut s3: u64 = 0;
    let mut s4: u64 = 0;
    let mut s5: u64 = 0;
    let mut ip_map: std::collections::HashMap<String, (u64, u64, u64)> = std::collections::HashMap::new();
    let mut threats: Vec<RecentThreat> = Vec::new();

    for path in log_files.iter().take(12) {
        let Some(raw) = read_tail_utf8(path, 256 * 1024) else { continue };
        let lines: Vec<&str> = raw.lines().rev().take(600).collect();
        for line in lines {
            // Standard Nginx combined format: <ip> - - [time] "METHOD /path HTTP/1.1" <status> ...
            let Some(ip) = line.split_whitespace().next() else { continue };
            if ip.parse::<std::net::IpAddr>().is_err() {
                continue;
            }
            let mut parts = line.split('"');
            let _prefix = parts.next();
            let req_line = parts.next().unwrap_or("");
            let after_req = parts.next().unwrap_or("");
            let status: u16 = after_req
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if status == 0 {
                continue;
            }

            let mut req_parts = req_line.split_whitespace();
            let method = req_parts.next().unwrap_or("-").to_string();
            let req_path = req_parts.next().unwrap_or("/").to_string();

            total += 1;
            match status {
                200..=299 => s2 += 1,
                300..=399 => s3 += 1,
                400..=499 => s4 += 1,
                500..=599 => s5 += 1,
                _ => {}
            }

            let is_err = status >= 400;
            let susp = is_suspicious_path(&req_path);
            let entry = ip_map.entry(ip.to_string()).or_insert((0, 0, 0));
            entry.0 += 1;
            if is_err {
                entry.1 += 1;
            }
            if susp {
                entry.2 += 1;
                if threats.len() < 25 {
                    threats.push(RecentThreat {
                        ip: ip.to_string(),
                        method,
                        path: req_path.chars().take(96).collect(),
                        status,
                    });
                }
            }
        }
    }

    let mut top_ips: Vec<IpTrafficStat> = ip_map
        .into_iter()
        .map(|(ip, (reqs, errs, susp))| {
            let threat_level = if susp >= 3 || (errs >= 30 && errs * 2 >= reqs) {
                "high"
            } else if susp >= 1 || errs >= 15 {
                "suspicious"
            } else {
                "normal"
            }
            .to_string();
            IpTrafficStat {
                ip,
                requests: reqs,
                errors_4xx_5xx: errs,
                suspicious_hits: susp,
                threat_level,
            }
        })
        .collect();

    top_ips.sort_by(|a, b| {
        b.suspicious_hits
            .cmp(&a.suspicious_hits)
            .then_with(|| b.requests.cmp(&a.requests))
    });
    top_ips.truncate(15);

    TrafficOverview {
        supported: true,
        log_source: Some(format!("{} file log dipindai", log_files.len())),
        total_requests: total,
        status_2xx: s2,
        status_3xx: s3,
        status_4xx: s4,
        status_5xx: s5,
        top_ips,
        recent_threats: threats,
        message: None,
    }
}

pub async fn list_ssl_certs() -> Vec<SslCertInfo> {
    #[cfg(not(target_os = "linux"))]
    {
        vec![]
    }

    #[cfg(target_os = "linux")]
    {
        let mut cert_paths: Vec<(String, PathBuf)> = Vec::new();
        for base in [
            "/www/vhost/cert",
            "/www/server/panel/vhost/cert",
            "/etc/letsencrypt/live",
        ] {
            let dir = Path::new(base);
            if !dir.is_dir() {
                continue;
            }
            if let Ok(rd) = fs::read_dir(dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if !p.is_dir() {
                        continue;
                    }
                    let domain = entry.file_name().to_string_lossy().to_string();
                    let fullchain = p.join("fullchain.pem");
                    if fullchain.is_file() && !cert_paths.iter().any(|(d, _)| d == &domain) {
                        cert_paths.push((domain, fullchain));
                    }
                }
            }
        }

        let mut results = Vec::new();
        let now_ts = chrono::Utc::now().timestamp();

        for (domain, path) in cert_paths {
            let Ok(out) = Command::new("openssl")
                .args(["x509", "-enddate", "-noout", "-in", &path.to_string_lossy()])
                .output()
                .await
            else {
                continue;
            };
            if !out.status.success() {
                continue;
            }
            let raw = String::from_utf8_lossy(&out.stdout);
            let date_str = raw
                .trim()
                .trim_start_matches("notAfter=")
                .trim()
                .to_string();

            // Parse OpenSSL date format e.g. "Mar 14 14:32:31 2027 GMT" via `date -d`
            let exp_ts = Command::new("date")
                .args(["-d", &date_str, "+%s"])
                .output()
                .await
                .ok()
                .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<i64>().ok())
                .unwrap_or(now_ts);

            let days_left = (exp_ts - now_ts) / 86400;
            let status = if days_left < 0 {
                "expired"
            } else if days_left <= 7 {
                "critical"
            } else if days_left <= 30 {
                "warn"
            } else {
                "ok"
            }
            .to_string();

            results.push(SslCertInfo {
                domain,
                path: path.to_string_lossy().to_string(),
                not_after: date_str,
                days_left,
                status,
            });
        }

        results.sort_by_key(|c| c.days_left);
        results
    }
}

pub async fn renew_all_ssl() -> Result<String, String> {
    #[cfg(not(target_os = "linux"))]
    {
        return Err("Perpanjangan SSL Certbot hanya tersedia di Linux".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let out = Command::new("certbot")
            .args(["renew", "--non-interactive"])
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan certbot renew: {}", e))?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            if let Some(nginx_bin) = detect_nginx_bin() {
                let _ = Command::new(nginx_bin).args(["-s", "reload"]).output().await;
            }
            Ok(combined.trim().to_string())
        } else {
            Err(combined.trim().to_string())
        }
    }
}

// =========================================================================
// Website Manager Pro (4-Type Wizard, Site Settings, Htpasswd, Per-Site Logs)
// =========================================================================

#[derive(Debug, Clone, Serialize)]
pub struct PhpSocketInfo {
    pub version: String,
    pub socket_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectRule {
    pub from_path: String,
    pub to_url: String,
    #[serde(default = "default_301")]
    pub code: u16,
}

fn default_301() -> u16 {
    301
}
fn default_50() -> u32 {
    50
}
fn default_120() -> u32 {
    120
}
fn default_proxy_type() -> String {
    "proxy".to_string()
}
fn default_none() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateSiteRequest {
    pub domain: String,
    #[serde(default = "default_proxy_type")]
    pub site_type: String, // proxy | spa | static | php
    #[serde(default)]
    pub upstream_host: Option<String>,
    #[serde(default)]
    pub upstream_port: Option<u16>,
    #[serde(default)]
    pub extra_upstreams: Vec<String>,
    #[serde(default)]
    pub root_path: Option<String>,
    #[serde(default)]
    pub php_socket: Option<String>,
    #[serde(default)]
    pub php_version: Option<String>,
    #[serde(default = "default_none")]
    pub rewrite_preset: String,
    #[allow(dead_code)]
    #[serde(default = "default_true")]
    pub websocket: bool,
    #[serde(default = "default_true")]
    pub security_headers: bool,
    #[serde(default = "default_true")]
    pub gzip_enabled: bool,
    #[serde(default)]
    pub rate_limit: bool,
    #[serde(default = "default_50")]
    pub client_max_body_mb: u32,
    #[serde(default = "default_120")]
    pub proxy_read_timeout_secs: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteSettings {
    pub file: String,
    pub domain: String,
    pub site_type: String,
    pub root_path: String,
    pub upstream: String,
    pub php_version: String,
    pub rewrite_preset: String,
    pub force_https: bool,
    pub gzip_enabled: bool,
    pub anti_hotlink: bool,
    pub hotlink_domains: Vec<String>,
    pub basic_auth_enabled: bool,
    pub basic_auth_user: String,
    pub redirects: Vec<RedirectRule>,
    pub client_max_body_mb: u32,
    pub proxy_read_timeout_secs: u32,
    pub websocket: bool,
    pub security_headers: bool,
    pub ssl_enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateSiteSettingsRequest {
    #[serde(default)]
    pub site_type: Option<String>,
    #[serde(default)]
    pub root_path: Option<String>,
    #[serde(default)]
    pub upstream: Option<String>,
    #[serde(default)]
    pub php_version: Option<String>,
    #[serde(default = "default_none")]
    pub rewrite_preset: String,
    #[serde(default)]
    pub force_https: bool,
    #[serde(default = "default_true")]
    pub gzip_enabled: bool,
    #[serde(default)]
    pub anti_hotlink: bool,
    #[serde(default)]
    pub hotlink_domains: Vec<String>,
    #[serde(default)]
    pub basic_auth_enabled: bool,
    #[serde(default)]
    pub basic_auth_user: String,
    #[serde(default)]
    pub basic_auth_password: String,
    #[serde(default)]
    pub redirects: Vec<RedirectRule>,
    #[serde(default = "default_50")]
    pub client_max_body_mb: u32,
    #[serde(default = "default_120")]
    pub proxy_read_timeout_secs: u32,
    #[allow(dead_code)]
    #[serde(default = "default_true")]
    pub websocket: bool,
    #[serde(default = "default_true")]
    pub security_headers: bool,
}

pub fn is_safe_nginx_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && !s.chars().any(|c| c.is_control() || matches!(c, ';' | '{' | '}' | '\n' | '\r' | '\0' | '"' | '\''))
}

pub fn is_safe_root_path(p: &str) -> bool {
    let t = p.trim();
    t.starts_with('/')
        && !t.contains("..")
        && is_safe_nginx_token(t)
        && !t.chars().any(char::is_whitespace)
}

pub fn is_safe_upstream_addr(u: &str) -> bool {
    let t = u.trim();
    if t.is_empty() || !is_safe_nginx_token(t) || t.chars().any(char::is_whitespace) {
        return false;
    }
    let clean = t
        .strip_prefix("http://")
        .or_else(|| t.strip_prefix("https://"))
        .unwrap_or(t);
    let Some((host, port_str)) = clean.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    matches!(host, "127.0.0.1" | "localhost")
        || host.parse::<std::net::IpAddr>().is_ok()
        || is_valid_domain(host)
}

pub fn is_safe_redirect_rule(rule: &RedirectRule) -> Result<(), String> {
    let from = rule.from_path.trim();
    let to = rule.to_url.trim();
    if !from.starts_with('/') || from.chars().any(char::is_whitespace) || !is_safe_nginx_token(from) {
        return Err(format!("Redirect from_path tidak valid: '{}'", from));
    }
    let valid_to = (to.starts_with("http://") || to.starts_with("https://") || to.starts_with('/'))
        && !to.chars().any(char::is_whitespace)
        && is_safe_nginx_token(to);
    if !valid_to {
        return Err(format!("Redirect to_url tidak valid: '{}'", to));
    }
    if !matches!(rule.code, 301 | 302) {
        return Err("Kode redirect harus 301 atau 302".to_string());
    }
    Ok(())
}

fn base64_encode_std(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Generates an Nginx-native `{SHA}` htpasswd entry (`username:{SHA}<base64>`).
pub fn generate_htpasswd_sha_line(username: &str, password: &str) -> Result<String, String> {
    let u = username.trim();
    if u.is_empty()
        || u.len() > 64
        || !u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("Username Basic Auth hanya boleh huruf, angka, _, -, . (maks 64)".to_string());
    }
    if password.len() < 4 || password.contains('\n') || password.contains('\r') {
        return Err("Password Basic Auth minimal 4 karakter tanpa newline".to_string());
    }
    let hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
    let b64 = base64_encode_std(hash.as_ref());
    Ok(format!("{}:{{SHA}}{}\n", u, b64))
}

pub fn list_php_fpm_sockets() -> Vec<PhpSocketInfo> {
    let mut found = Vec::new();
    let scan_dirs = ["/run/php", "/var/run/php", "/tmp"];
    for dir in scan_dirs {
        let Ok(rd) = fs::read_dir(dir) else { continue };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let path = entry.path().to_string_lossy().to_string();
            if name.starts_with("php") && name.ends_with(".sock") {
                let ver = name
                    .trim_start_matches("php-cgi-")
                    .trim_start_matches("php")
                    .trim_end_matches("-fpm.sock")
                    .trim_end_matches(".sock")
                    .to_string();
                let version = if ver.is_empty() { "default".to_string() } else { ver };
                if !found.iter().any(|x: &PhpSocketInfo| x.socket_path == path) {
                    found.push(PhpSocketInfo {
                        version,
                        socket_path: path,
                    });
                }
            }
        }
    }
    found.sort_by(|a, b| b.version.cmp(&a.version));
    found
}

fn rewrite_snippet(preset: &str) -> &'static str {
    match preset.trim().to_ascii_lowercase().as_str() {
        "wordpress" => "    location / {\n        try_files $uri $uri/ /index.php?$args;\n    }\n",
        "laravel" => "    location / {\n        try_files $uri $uri/ /index.php?$query_string;\n    }\n",
        "codeigniter" => "    location / {\n        try_files $uri $uri/ /index.php?/$request_uri;\n    }\n",
        "thinkphp" => "    location / {\n        if (!-e $request_filename) {\n            rewrite ^(.*)$ /index.php?s=$1 last;\n        }\n    }\n",
        "spa" => "    location / {\n        try_files $uri $uri/ /index.html;\n    }\n",
        _ => "",
    }
}

pub fn generate_site_config(req: &CreateSiteRequest) -> Result<String, String> {
    if !is_valid_domain(&req.domain) {
        return Err("Format domain tidak valid (contoh: app.example.com)".to_string());
    }
    let domain = req.domain.trim();
    let site_type = req.site_type.trim().to_ascii_lowercase();
    if !matches!(site_type.as_str(), "proxy" | "spa" | "static" | "php") {
        return Err("site_type harus salah satu dari: proxy, spa, static, php".to_string());
    }

    let max_body = req.client_max_body_mb.clamp(1, 2048);
    let read_timeout = req.proxy_read_timeout_secs.clamp(5, 3600);
    let gzip_block = if req.gzip_enabled {
        "    gzip on;\n    gzip_types text/plain text/css application/json application/javascript text/xml application/xml text/javascript image/svg+xml;\n"
    } else {
        "    gzip off;\n"
    };
    let sec_block = if req.security_headers {
        "    add_header X-Frame-Options \"SAMEORIGIN\" always;\n    add_header X-Content-Type-Options \"nosniff\" always;\n    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
    } else {
        ""
    };
    let rl_note = if req.rate_limit {
        "    # Rate limit aktif (sesuaikan limit_req_zone di nginx.conf jika belum ada)\n    # limit_req zone=one burst=20 nodelay;\n"
    } else {
        ""
    };
    let log_dir = detect_nginx_log_dir();
    let log_block = format!(
        "    access_log {dir}/{d}.access.log;\n    error_log {dir}/{d}.error.log;\n",
        dir = log_dir,
        d = domain
    );

    match site_type.as_str() {
        "proxy" => {
            let port = req.upstream_port.unwrap_or(0);
            if port == 0 {
                return Err("Port upstream wajib diisi (1..65535)".to_string());
            }
            let host = req
                .upstream_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1");
            let primary = format!("{}:{}", host, port);
            if !is_safe_upstream_addr(&primary) {
                return Err("Upstream host/port tidak valid".to_string());
            }
            let mut valid_extras = Vec::new();
            for extra in &req.extra_upstreams {
                let e = extra.trim();
                if e.is_empty() {
                    continue;
                }
                if !is_safe_upstream_addr(e) {
                    return Err(format!("Extra upstream tidak valid: '{}'", e));
                }
                let clean = e
                    .strip_prefix("http://")
                    .or_else(|| e.strip_prefix("https://"))
                    .unwrap_or(e);
                valid_extras.push(clean.to_string());
            }

            let (upstream_block, proxy_target) = if valid_extras.is_empty() {
                (String::new(), format!("http://{}", primary))
            } else {
                let slug: String = domain
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect();
                let mut lines = format!("upstream lembara_{} {{\n    server {};\n", slug, primary);
                for ex in &valid_extras {
                    lines.push_str(&format!("    server {};\n", ex));
                }
                lines.push_str("}\n\n");
                (lines, format!("http://lembara_{}", slug))
            };

            let ws_block = if req.websocket {
                "        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n"
            } else {
                ""
            };

            Ok(format!(
                "# Generated by LEMBARA Website Manager Pro (type=proxy)\n{upstream_block}server {{\n    listen 80;\n    server_name {domain};\n    client_max_body_size {max_body}M;\n{log_block}{gzip_block}{sec_block}{rl_note}\n    location / {{\n        proxy_pass {proxy_target};\n{ws_block}        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_read_timeout {read_timeout}s;\n    }}\n}}\n"
            ))
        }
        "spa" => {
            let root = req
                .root_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("/www/wwwroot/{}", domain));
            if !is_safe_root_path(&root) {
                return Err("root_path tidak valid (harus path absolut tanpa .. atau karakter spesial)".to_string());
            }
            Ok(format!(
                "# Generated by LEMBARA Website Manager Pro (type=spa)\nserver {{\n    listen 80;\n    server_name {domain};\n    root {root};\n    index index.html;\n    client_max_body_size {max_body}M;\n{log_block}{gzip_block}{sec_block}\n    location /assets/ {{\n        expires 1y;\n        add_header Cache-Control \"public, immutable\";\n        try_files $uri =404;\n    }}\n\n    location / {{\n        try_files $uri $uri/ /index.html;\n    }}\n}}\n"
            ))
        }
        "static" => {
            let root = req
                .root_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("/www/wwwroot/{}", domain));
            if !is_safe_root_path(&root) {
                return Err("root_path tidak valid".to_string());
            }
            Ok(format!(
                "# Generated by LEMBARA Website Manager Pro (type=static)\nserver {{\n    listen 80;\n    server_name {domain};\n    root {root};\n    index index.html index.htm;\n    client_max_body_size {max_body}M;\n{log_block}{gzip_block}{sec_block}\n    location / {{\n        try_files $uri $uri/ =404;\n    }}\n}}\n"
            ))
        }
        "php" => {
            let root = req
                .root_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("/www/wwwroot/{}", domain));
            if !is_safe_root_path(&root) {
                return Err("root_path tidak valid".to_string());
            }
            let sock = req
                .php_socket
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .or_else(|| list_php_fpm_sockets().into_iter().next().map(|x| x.socket_path))
                .unwrap_or_else(|| "/run/php/php-fpm.sock".to_string());
            if !is_safe_root_path(&sock) {
                return Err("Path PHP-FPM socket tidak valid".to_string());
            }
            let rw = rewrite_snippet(&req.rewrite_preset);
            let loc_block = if rw.is_empty() {
                "    location / {\n        try_files $uri $uri/ /index.php?$query_string;\n    }\n"
            } else {
                rw
            };
            Ok(format!(
                "# Generated by LEMBARA Website Manager Pro (type=php)\nserver {{\n    listen 80;\n    server_name {domain};\n    root {root};\n    index index.php index.html;\n    client_max_body_size {max_body}M;\n{log_block}{gzip_block}{sec_block}\n{loc_block}\n    location ~ \\.php$ {{\n        try_files $uri =404;\n        include fastcgi_params;\n        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n        fastcgi_pass unix:{sock};\n        fastcgi_read_timeout {read_timeout}s;\n    }}\n\n    location ~ /\\.ht {{\n        deny all;\n    }}\n}}\n"
            ))
        }
        _ => unreachable!(),
    }
}

pub async fn create_site(db: &Database, req: CreateSiteRequest) -> Result<String, String> {
    let content = generate_site_config(&req)?;
    let domain = req.domain.trim().to_string();
    let site_type = req.site_type.trim().to_ascii_lowercase();
    let root_path = if matches!(site_type.as_str(), "spa" | "static" | "php") {
        req.root_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("/www/wwwroot/{}", domain))
    } else {
        String::new()
    };
    let upstream = if site_type == "proxy" {
        let host = req.upstream_host.as_deref().unwrap_or("127.0.0.1").trim();
        format!("{}:{}", host, req.upstream_port.unwrap_or(3000))
    } else {
        String::new()
    };
    let php_version = req.php_version.clone().unwrap_or_default();

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (db, root_path, upstream, php_version);
        return Err(format!(
            "Deploy Nginx hanya tersedia di Linux. Preview config:\n{}",
            content
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let nginx_bin = detect_nginx_bin()
            .ok_or_else(|| "Binary nginx tidak ditemukan di server".to_string())?;
        let vhost_dir = detect_vhost_dir()
            .ok_or_else(|| "Direktori vhost nginx tidak ditemukan".to_string())?;

        if !root_path.is_empty() {
            fs::create_dir_all(&root_path)
                .map_err(|e| format!("Gagal membuat root_path {}: {}", root_path, e))?;
            let idx = Path::new(&root_path).join("index.html");
            let idx_php = Path::new(&root_path).join("index.php");
            if !idx.exists() && !idx_php.exists() {
                let placeholder = format!(
                    "<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title></head><body style=\"font-family:sans-serif;background:#09090b;color:#fafafa;display:grid;place-items:center;min-height:100vh;margin:0\"><div><h1>{}</h1><p>Hosted with LEMBARA</p></div></body></html>",
                    domain, domain
                );
                let _ = fs::write(&idx, placeholder);
            }
        }

        let vhost_file = format!("{}.conf", domain);
        let conf_path = vhost_dir.join(&vhost_file);
        let backup = if conf_path.exists() {
            Some(fs::read_to_string(&conf_path).map_err(|e| format!("Gagal backup config lama: {}", e))?)
        } else {
            None
        };

        fs::write(&conf_path, &content)
            .map_err(|e| format!("Gagal menulis vhost {:?}: {}", conf_path, e))?;

        let test = Command::new(&nginx_bin)
            .arg("-t")
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan nginx -t: {}", e))?;
        if !test.status.success() {
            if let Some(old) = backup {
                let _ = fs::write(&conf_path, old);
            } else {
                let _ = fs::remove_file(&conf_path);
            }
            return Err(format!(
                "Validasi nginx -t gagal (config di-rollback): {}",
                String::from_utf8_lossy(&test.stderr).trim()
            ));
        }

        let reload = Command::new(&nginx_bin)
            .args(["-s", "reload"])
            .output()
            .await
            .map_err(|e| format!("Gagal reload nginx: {}", e))?;
        if !reload.status.success() {
            return Err(format!(
                "Nginx reload gagal: {}",
                String::from_utf8_lossy(&reload.stderr).trim()
            ));
        }

        let now = Utc::now().to_rfc3339();
        let _ = db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO website_profiles \
                 (domain, vhost_file, site_type, root_path, upstream, php_version, rewrite_preset, \
                  force_https, gzip_enabled, anti_hotlink, basic_auth_enabled, client_max_body_mb, \
                  proxy_read_timeout_secs, created_at, updated_at) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,0,?8,0,0,?9,?10,?11,?11) \
                 ON CONFLICT(domain) DO UPDATE SET \
                  vhost_file=excluded.vhost_file, site_type=excluded.site_type, root_path=excluded.root_path, \
                  upstream=excluded.upstream, php_version=excluded.php_version, rewrite_preset=excluded.rewrite_preset, \
                  gzip_enabled=excluded.gzip_enabled, client_max_body_mb=excluded.client_max_body_mb, \
                  proxy_read_timeout_secs=excluded.proxy_read_timeout_secs, updated_at=excluded.updated_at",
                params![
                    domain,
                    vhost_file,
                    site_type,
                    root_path,
                    upstream,
                    php_version,
                    req.rewrite_preset,
                    if req.gzip_enabled { 1 } else { 0 },
                    req.client_max_body_mb as i64,
                    req.proxy_read_timeout_secs as i64,
                    now
                ],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        });

        Ok(format!(
            "Website '{}' (tipe: {}) berhasil dibuat & Nginx di-reload.",
            domain, site_type
        ))
    }
}

pub fn get_site_settings(db: &Database, file: &str) -> Result<SiteSettings, String> {
    let raw = read_vhost_raw(file)?;
    let parsed = parse_vhost_info(file, Path::new(file), &raw);
    let domain = parsed
        .server_names
        .first()
        .cloned()
        .unwrap_or_else(|| file.trim_end_matches(".conf").to_string());

    let mut site_type = if !parsed.proxy_targets.is_empty() {
        "proxy".to_string()
    } else if raw.contains("fastcgi_pass") {
        "php".to_string()
    } else if raw.contains("/index.html") {
        "spa".to_string()
    } else {
        "static".to_string()
    };

    let mut root_path = raw
        .lines()
        .find_map(|l| {
            let t = l.trim();
            t.strip_prefix("root ")
                .map(|r| r.trim_end_matches(';').trim().to_string())
        })
        .unwrap_or_default();
    let mut upstream = parsed.proxy_targets.first().cloned().unwrap_or_default();
    let mut php_version = String::new();
    let mut rewrite_preset = "none".to_string();
    let mut force_https = raw.contains("return 301 https://$host$request_uri");
    let mut gzip_enabled = !raw.contains("gzip off;");
    let mut anti_hotlink = raw.contains("valid_referers");
    let mut basic_auth_enabled = raw.contains("auth_basic \"Restricted\"");
    let mut client_max_body_mb: u32 = raw
        .lines()
        .find_map(|l| {
            let t = l.trim();
            t.strip_prefix("client_max_body_size ")
                .and_then(|r| r.trim_end_matches(';').trim().trim_end_matches(['M', 'm']).parse::<u32>().ok())
        })
        .unwrap_or(50);
    let mut proxy_read_timeout_secs: u32 = raw
        .lines()
        .find_map(|l| {
            let t = l.trim();
            t.strip_prefix("proxy_read_timeout ")
                .and_then(|r| r.trim_end_matches(';').trim().trim_end_matches('s').parse::<u32>().ok())
        })
        .unwrap_or(120);

    // Parse hotlink domains & redirects from managed block if present
    let mut hotlink_domains = Vec::new();
    let mut redirects = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("valid_referers none blocked server_names") {
            for tok in rest.trim_end_matches(';').split_whitespace() {
                if !tok.is_empty() {
                    hotlink_domains.push(tok.to_string());
                }
            }
        }
        if let Some(rest) = t.strip_prefix("# LEMBARA_REDIRECT ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() == 3 {
                if let Ok(code) = parts[0].parse::<u16>() {
                    redirects.push(RedirectRule {
                        code,
                        from_path: parts[1].to_string(),
                        to_url: parts[2].to_string(),
                    });
                }
            }
        }
    }

    // Merge stored metadata from website_profiles if present
    let _ = db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT site_type, root_path, upstream, php_version, rewrite_preset, \
                 force_https, gzip_enabled, anti_hotlink, basic_auth_enabled, \
                 client_max_body_mb, proxy_read_timeout_secs \
                 FROM website_profiles WHERE domain = ?1 OR vhost_file = ?2 LIMIT 1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![domain, file], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)? != 0,
                    r.get::<_, i64>(6)? != 0,
                    r.get::<_, i64>(7)? != 0,
                    r.get::<_, i64>(8)? != 0,
                    r.get::<_, i64>(9)? as u32,
                    r.get::<_, i64>(10)? as u32,
                ))
            })
            .map_err(|e| e.to_string())?;
        if let Some(Ok(row)) = rows.next() {
            if !row.0.is_empty() { site_type = row.0; }
            if !row.1.is_empty() { root_path = row.1; }
            if !row.2.is_empty() { upstream = row.2; }
            php_version = row.3;
            rewrite_preset = row.4;
            force_https = row.5 || force_https;
            gzip_enabled = row.6;
            anti_hotlink = row.7 || anti_hotlink;
            basic_auth_enabled = row.8 || basic_auth_enabled;
            client_max_body_mb = row.9;
            proxy_read_timeout_secs = row.10;
        }
        Ok(())
    });

    Ok(SiteSettings {
        file: file.to_string(),
        domain,
        site_type,
        root_path,
        upstream,
        php_version,
        rewrite_preset,
        force_https,
        gzip_enabled,
        anti_hotlink,
        hotlink_domains,
        basic_auth_enabled,
        basic_auth_user: String::new(),
        redirects,
        client_max_body_mb,
        proxy_read_timeout_secs,
        websocket: raw.contains("Upgrade $http_upgrade"),
        security_headers: raw.contains("X-Content-Type-Options"),
        ssl_enabled: parsed.ssl_enabled,
    })
}

/// Applies managed LEMBARA settings to an existing Nginx `.conf` while strictly preserving
/// Certbot SSL directives (`ssl_certificate`, `listen 443 ssl`, etc.).
pub fn apply_site_settings_to_conf(
    raw_conf: &str,
    req: &UpdateSiteSettingsRequest,
    htpasswd_path: Option<&Path>,
) -> Result<String, String> {
    if let Some(ref rp) = req.root_path {
        if !rp.trim().is_empty() && !is_safe_root_path(rp) {
            return Err("root_path tidak valid".to_string());
        }
    }
    let new_upstream_target = if let Some(ref up) = req.upstream {
        let trimmed = up.trim();
        if trimmed.is_empty() {
            None
        } else if trimmed.starts_with("http://lembara_") || trimmed.starts_with("lembara_") {
            if !is_safe_nginx_token(trimmed) {
                return Err("upstream lembara_ tidak valid".to_string());
            }
            Some(if trimmed.starts_with("http://") {
                trimmed.to_string()
            } else {
                format!("http://{}", trimmed)
            })
        } else {
            if !is_safe_upstream_addr(trimmed) {
                return Err("upstream tidak valid".to_string());
            }
            Some(if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                trimmed.to_string()
            } else {
                format!("http://{}", trimmed)
            })
        }
    } else {
        None
    };

    for d in &req.hotlink_domains {
        let dt = d.trim();
        if !dt.is_empty() && !is_valid_domain(dt.trim_start_matches("*.")) {
            return Err(format!("Domain anti-hotlink tidak valid: '{}'", dt));
        }
    }
    for r in &req.redirects {
        is_safe_redirect_rule(r)?;
    }

    let read_timeout = req.proxy_read_timeout_secs.clamp(5, 3600);

    // Strip any previous LEMBARA managed block AND top-level duplicate client_max_body_size / gzip on|off
    // Also update proxy_pass & proxy_read_timeout in place
    let begin_marker = "    # BEGIN LEMBARA_MANAGED";
    let end_marker = "    # END LEMBARA_MANAGED";
    let mut cleaned = String::with_capacity(raw_conf.len());
    let mut skipping = false;
    for line in raw_conf.lines() {
        let trimmed = line.trim();
        if trimmed == "# BEGIN LEMBARA_MANAGED" {
            skipping = true;
            continue;
        }
        if trimmed == "# END LEMBARA_MANAGED" {
            skipping = false;
            continue;
        }
        if skipping {
            continue;
        }
        if trimmed.starts_with("client_max_body_size ") || trimmed == "gzip on;" || trimmed == "gzip off;" {
            continue;
        }
        if trimmed.starts_with("proxy_pass ") {
            if let Some(ref target) = new_upstream_target {
                let indent = &line[..line.len() - line.trim_start().len()];
                cleaned.push_str(&format!("{}proxy_pass {};\n", indent, target));
                continue;
            }
        }
        if trimmed.starts_with("proxy_read_timeout ") {
            let indent = &line[..line.len() - line.trim_start().len()];
            cleaned.push_str(&format!("{}proxy_read_timeout {}s;\n", indent, read_timeout));
            continue;
        }
        cleaned.push_str(line);
        cleaned.push('\n');
    }

    let ssl_enabled = cleaned.contains("ssl_certificate");
    let max_body = req.client_max_body_mb.clamp(1, 2048);

    // Build managed block
    let mut managed = String::new();
    managed.push_str(begin_marker);
    managed.push('\n');
    managed.push_str(&format!("    client_max_body_size {}M;\n", max_body));
    managed.push_str(if req.gzip_enabled {
        "    gzip on;\n"
    } else {
        "    gzip off;\n"
    });
    if req.security_headers && !cleaned.contains("X-Content-Type-Options") {
        managed.push_str("    add_header X-Frame-Options \"SAMEORIGIN\" always;\n    add_header X-Content-Type-Options \"nosniff\" always;\n");
    }
    if req.basic_auth_enabled {
        if let Some(hp) = htpasswd_path {
            let hp_str = hp.to_string_lossy();
            managed.push_str("    auth_basic \"Restricted\";\n");
            managed.push_str(&format!("    auth_basic_user_file {};\n", hp_str));
        }
    }
    if req.anti_hotlink {
        let extras: Vec<&str> = req
            .hotlink_domains
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        let extra_str = if extras.is_empty() {
            String::new()
        } else {
            format!(" {}", extras.join(" "))
        };
        managed.push_str(&format!(
            "    location ~* \\.(png|jpg|jpeg|gif|webp|mp4|svg)$ {{\n        valid_referers none blocked server_names{};\n        if ($invalid_referer) {{ return 403; }}\n    }}\n",
            extra_str
        ));
    }
    for r in &req.redirects {
        managed.push_str(&format!(
            "    # LEMBARA_REDIRECT {} {} {}\n    location = {} {{\n        return {} {};\n    }}\n",
            r.code,
            r.from_path.trim(),
            r.to_url.trim(),
            r.from_path.trim(),
            r.code,
            r.to_url.trim()
        ));
    }
    if req.force_https && ssl_enabled {
        managed.push_str("    if ($scheme = http) {\n        return 301 https://$host$request_uri;\n    }\n");
    }
    let rw = rewrite_snippet(&req.rewrite_preset);
    if !rw.is_empty() && !cleaned.contains("location / {") {
        managed.push_str(rw);
    }
    managed.push_str(end_marker);
    managed.push('\n');

    // Inject right after non-comment `server_name ...;` prioritizing the HTTPS/SSL server block (BUG-03)
    if let Some(insert_at) = find_best_server_name_insert_pos(&cleaned) {
        let mut out = String::with_capacity(cleaned.len() + managed.len());
        out.push_str(&cleaned[..insert_at]);
        out.push_str(&managed);
        out.push_str(&cleaned[insert_at..]);
        return Ok(out);
    }
    if let Some(pos) = cleaned.rfind('}') {
        let mut out = String::with_capacity(cleaned.len() + managed.len());
        out.push_str(&cleaned[..pos]);
        out.push_str(&managed);
        out.push_str(&cleaned[pos..]);
        return Ok(out);
    }
    Err("Format file vhost Nginx tidak valid (tidak ditemukan blok server)".to_string())
}

pub async fn update_site_settings(
    db: &Database,
    data_dir: &Path,
    file: &str,
    req: UpdateSiteSettingsRequest,
) -> Result<String, String> {
    let _ = data_dir;
    let raw = read_vhost_raw(file)?;
    let parsed = parse_vhost_info(file, Path::new(file), &raw);
    let domain = parsed
        .server_names
        .first()
        .cloned()
        .unwrap_or_else(|| file.trim_end_matches(".conf").to_string());

    #[cfg(target_os = "linux")]
    let htpasswd_dir = PathBuf::from("/etc/nginx/lembara-htpasswd");
    #[cfg(not(target_os = "linux"))]
    let htpasswd_dir = data_dir.join("htpasswd");

    let htpasswd_path = htpasswd_dir.join(format!("{}.htpasswd", domain));
    let htpasswd_opt = if req.basic_auth_enabled {
        if !req.basic_auth_user.trim().is_empty() && !req.basic_auth_password.is_empty() {
            let line = generate_htpasswd_sha_line(&req.basic_auth_user, &req.basic_auth_password)?;
            fs::create_dir_all(&htpasswd_dir)
                .map_err(|e| format!("Gagal membuat folder htpasswd: {}", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&htpasswd_dir, fs::Permissions::from_mode(0o755));
            }
            fs::write(&htpasswd_path, line)
                .map_err(|e| format!("Gagal menulis htpasswd: {}", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&htpasswd_path, fs::Permissions::from_mode(0o644));
            }
        } else if !htpasswd_path.exists() {
            return Err("Masukkan username & password untuk mengaktifkan Basic Auth".to_string());
        }
        Some(htpasswd_path.as_path())
    } else {
        None
    };

    let updated_conf = apply_site_settings_to_conf(&raw, &req, htpasswd_opt)?;
    let msg = save_vhost_raw(file, &updated_conf).await?;

    let now = Utc::now().to_rfc3339();
    let site_type = req.site_type.unwrap_or_else(|| "proxy".to_string());
    let root_path = req.root_path.unwrap_or_default();
    let upstream = req.upstream.unwrap_or_default();
    let php_version = req.php_version.unwrap_or_default();
    let _ = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO website_profiles \
             (domain, vhost_file, site_type, root_path, upstream, php_version, rewrite_preset, \
              force_https, gzip_enabled, anti_hotlink, basic_auth_enabled, client_max_body_mb, \
              proxy_read_timeout_secs, created_at, updated_at) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?14) \
             ON CONFLICT(domain) DO UPDATE SET \
              vhost_file=excluded.vhost_file, site_type=excluded.site_type, root_path=excluded.root_path, \
              upstream=excluded.upstream, php_version=excluded.php_version, rewrite_preset=excluded.rewrite_preset, \
              force_https=excluded.force_https, gzip_enabled=excluded.gzip_enabled, \
              anti_hotlink=excluded.anti_hotlink, basic_auth_enabled=excluded.basic_auth_enabled, \
              client_max_body_mb=excluded.client_max_body_mb, \
              proxy_read_timeout_secs=excluded.proxy_read_timeout_secs, updated_at=excluded.updated_at",
            params![
                domain,
                file,
                site_type,
                root_path,
                upstream,
                php_version,
                req.rewrite_preset,
                if req.force_https { 1 } else { 0 },
                if req.gzip_enabled { 1 } else { 0 },
                if req.anti_hotlink { 1 } else { 0 },
                if req.basic_auth_enabled { 1 } else { 0 },
                req.client_max_body_mb as i64,
                req.proxy_read_timeout_secs as i64,
                now
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    });

    Ok(msg)
}

pub fn read_site_logs(file: &str, kind: &str, lines: usize) -> Result<(String, String), String> {
    let raw = read_vhost_raw(file)?;
    let parsed = parse_vhost_info(file, Path::new(file), &raw);
    let domain = parsed
        .server_names
        .first()
        .cloned()
        .unwrap_or_else(|| file.trim_end_matches(".conf").to_string());
    let is_error = kind.eq_ignore_ascii_case("error");
    let directive = if is_error { "error_log " } else { "access_log " };

    let mut candidates = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix(directive) {
            if let Some(path_tok) = rest.split_whitespace().next() {
                let p = path_tok.trim_end_matches(';');
                if p.starts_with('/') && p != "/dev/null" {
                    candidates.push(PathBuf::from(p));
                }
            }
        }
    }
    if is_error {
        candidates.push(PathBuf::from(format!("/var/log/nginx/{}.error.log", domain)));
        candidates.push(PathBuf::from(format!("/www/wwwlogs/{}.error.log", domain)));
        candidates.push(PathBuf::from("/var/log/nginx/error.log"));
    } else {
        candidates.push(PathBuf::from(format!("/var/log/nginx/{}.access.log", domain)));
        candidates.push(PathBuf::from(format!("/www/wwwlogs/{}.log", domain)));
        candidates.push(PathBuf::from("/var/log/nginx/access.log"));
    }

    let Some(chosen) = candidates.into_iter().find(|p| p.exists()) else {
        return Ok((
            "(tidak ditemukan)".to_string(),
            format!("Belum ada file {} log untuk '{}'.", kind, domain),
        ));
    };

    const MAX_TAIL_BYTES: u64 = 256 * 1024;
    let mut f = fs::File::open(&chosen).map_err(|e| format!("Gagal membuka log: {}", e))?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > MAX_TAIL_BYTES {
        let _ = f.seek(SeekFrom::Start(len - MAX_TAIL_BYTES));
    }
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)
        .map_err(|e| format!("Gagal membaca log: {}", e))?;
    let text = String::from_utf8_lossy(&buf);
    let max_lines = lines.clamp(10, 1000);
    let all_lines: Vec<&str> = text.lines().collect();
    let start = all_lines.len().saturating_sub(max_lines);
    let content = all_lines[start..].join("\n");
    Ok((chosen.to_string_lossy().to_string(), content))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_and_email_validation() {
        assert!(is_valid_domain("app.bsoel.com"));
        assert!(is_valid_domain("sub-1.legalgen.id"));
        assert!(!is_valid_domain("bad;rm -rf /"));
        assert!(!is_valid_domain("../etc/passwd"));
        assert!(!is_valid_domain("-bad.com"));
        assert!(is_valid_email("admin@bsoel.com"));
        assert!(!is_valid_email("bad email@bsoel.com"));
    }

    #[test]
    fn test_generate_4_site_types() {
        // 1. Proxy with multi-upstream load balancing
        let proxy_req = CreateSiteRequest {
            domain: "api.example.com".to_string(),
            site_type: "proxy".to_string(),
            upstream_host: Some("127.0.0.1".to_string()),
            upstream_port: Some(3000),
            extra_upstreams: vec!["127.0.0.1:3001".to_string()],
            root_path: None,
            php_socket: None,
            php_version: None,
            rewrite_preset: "none".to_string(),
            websocket: true,
            security_headers: true,
            gzip_enabled: true,
            rate_limit: false,
            client_max_body_mb: 100,
            proxy_read_timeout_secs: 180,
        };
        let proxy_conf = generate_site_config(&proxy_req).unwrap();
        assert!(proxy_conf.contains("upstream lembara_api_example_com"));
        assert!(proxy_conf.contains("server 127.0.0.1:3000;"));
        assert!(proxy_conf.contains("server 127.0.0.1:3001;"));
        assert!(proxy_conf.contains("proxy_read_timeout 180s;"));
        assert!(proxy_conf.contains("access_log /var/log/nginx/api.example.com.access.log;"));

        // 2. SPA
        let mut spa_req = proxy_req.clone();
        spa_req.site_type = "spa".to_string();
        spa_req.domain = "app.example.com".to_string();
        let spa_conf = generate_site_config(&spa_req).unwrap();
        assert!(spa_conf.contains("try_files $uri $uri/ /index.html;"));
        assert!(spa_conf.contains("location /assets/"));

        // 3. Static
        let mut static_req = proxy_req.clone();
        static_req.site_type = "static".to_string();
        let static_conf = generate_site_config(&static_req).unwrap();
        assert!(static_conf.contains("try_files $uri $uri/ =404;"));

        // 4. PHP + Laravel & WordPress rewrite
        let mut php_req = proxy_req.clone();
        php_req.site_type = "php".to_string();
        php_req.php_socket = Some("/run/php/php8.3-fpm.sock".to_string());
        php_req.rewrite_preset = "wordpress".to_string();
        let wp_conf = generate_site_config(&php_req).unwrap();
        assert!(wp_conf.contains("fastcgi_pass unix:/run/php/php8.3-fpm.sock;"));
        assert!(wp_conf.contains("try_files $uri $uri/ /index.php?$args;"));

        php_req.rewrite_preset = "laravel".to_string();
        let lv_conf = generate_site_config(&php_req).unwrap();
        assert!(lv_conf.contains("try_files $uri $uri/ /index.php?$query_string;"));
    }

    #[test]
    fn test_anti_config_injection_guards() {
        assert!(is_safe_root_path("/www/wwwroot/site"));
        assert!(!is_safe_root_path("/www/../../etc"));
        assert!(!is_safe_root_path("/www/site; return 200;"));
        assert!(!is_safe_root_path("/www/site\nlisten 80;"));

        assert!(is_safe_redirect_rule(&RedirectRule {
            from_path: "/old".to_string(),
            to_url: "https://example.com/new".to_string(),
            code: 301,
        })
        .is_ok());
        assert!(is_safe_redirect_rule(&RedirectRule {
            from_path: "/old; } location /pwn {".to_string(),
            to_url: "https://example.com/".to_string(),
            code: 301,
        })
        .is_err());
        assert!(is_safe_redirect_rule(&RedirectRule {
            from_path: "/old".to_string(),
            to_url: "https://example.com/;\nreturn 200".to_string(),
            code: 301,
        })
        .is_err());
        assert!(generate_htpasswd_sha_line("bad:user", "pass1234").is_err());
        assert!(generate_htpasswd_sha_line("admin;x", "pass1234").is_err());
    }

    #[test]
    fn test_htpasswd_sha_format() {
        let line = generate_htpasswd_sha_line("alice", "secret123").unwrap();
        assert!(line.starts_with("alice:{SHA}"));
        assert!(line.ends_with('\n'));
        // Base64 of 20-byte SHA-1 is always 28 chars
        let b64 = line.trim().strip_prefix("alice:{SHA}").unwrap();
        assert_eq!(b64.len(), 28);
    }

    #[test]
    fn test_ssl_preservation_and_force_https() {
        let ssl_conf = r#"server {
    listen 80;
    listen 443 ssl;
    server_name secure.example.com;
    ssl_certificate /etc/letsencrypt/live/secure.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/secure.example.com/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
"#;
        let req = UpdateSiteSettingsRequest {
            site_type: Some("proxy".to_string()),
            root_path: None,
            upstream: Some("127.0.0.1:3000".to_string()),
            php_version: None,
            rewrite_preset: "none".to_string(),
            force_https: true,
            gzip_enabled: true,
            anti_hotlink: true,
            hotlink_domains: vec!["cdn.example.com".to_string()],
            basic_auth_enabled: true,
            basic_auth_user: "admin".to_string(),
            basic_auth_password: "password".to_string(),
            redirects: vec![RedirectRule {
                from_path: "/legacy".to_string(),
                to_url: "/v2".to_string(),
                code: 301,
            }],
            client_max_body_mb: 80,
            proxy_read_timeout_secs: 120,
            websocket: true,
            security_headers: true,
        };
        let out = apply_site_settings_to_conf(
            ssl_conf,
            &req,
            Some(Path::new("/var/lib/lembara/htpasswd/secure.example.com.htpasswd")),
        )
        .unwrap();
        assert!(out.contains("ssl_certificate /etc/letsencrypt/live/secure.example.com/fullchain.pem;"));
        assert!(out.contains("ssl_certificate_key /etc/letsencrypt/live/secure.example.com/privkey.pem;"));
        assert!(out.contains("return 301 https://$host$request_uri;"));
        assert!(out.contains("auth_basic \"Restricted\";"));
        assert!(out.contains("valid_referers none blocked server_names cdn.example.com;"));
        assert!(out.contains("location = /legacy {"));
    }

    #[test]
    fn test_generate_then_apply_settings_no_duplicates_and_updates_proxy() {
        let create_req = CreateSiteRequest {
            domain: "node.example.com".to_string(),
            site_type: "proxy".to_string(),
            upstream_host: Some("127.0.0.1".to_string()),
            upstream_port: Some(3000),
            extra_upstreams: vec![],
            root_path: None,
            php_socket: None,
            php_version: None,
            rewrite_preset: "none".to_string(),
            websocket: true,
            security_headers: true,
            gzip_enabled: true,
            rate_limit: false,
            client_max_body_mb: 50,
            proxy_read_timeout_secs: 120,
        };
        let initial = generate_site_config(&create_req).unwrap();
        let with_ssl = initial.replace(
            "listen 80;\n",
            "listen 80;\n    listen 443 ssl;\n    ssl_certificate /etc/letsencrypt/live/node.example.com/fullchain.pem;\n",
        );

        let update_req = UpdateSiteSettingsRequest {
            site_type: Some("proxy".to_string()),
            root_path: None,
            upstream: Some("127.0.0.1:4500".to_string()),
            php_version: None,
            rewrite_preset: "none".to_string(),
            force_https: true,
            gzip_enabled: false,
            anti_hotlink: false,
            hotlink_domains: vec![],
            basic_auth_enabled: false,
            basic_auth_user: String::new(),
            basic_auth_password: String::new(),
            redirects: vec![],
            client_max_body_mb: 200,
            proxy_read_timeout_secs: 300,
            websocket: true,
            security_headers: true,
        };

        let updated = apply_site_settings_to_conf(&with_ssl, &update_req, None).unwrap();
        let body_count = updated
            .lines()
            .filter(|l| l.trim().starts_with("client_max_body_size "))
            .count();
        let gzip_count = updated
            .lines()
            .filter(|l| matches!(l.trim(), "gzip on;" | "gzip off;"))
            .count();
        assert_eq!(body_count, 1, "client_max_body_size must appear exactly once");
        assert_eq!(gzip_count, 1, "gzip on/off must appear exactly once");
        assert!(updated.contains("client_max_body_size 200M;"));
        assert!(updated.contains("gzip off;"));
        assert!(updated.contains("proxy_pass http://127.0.0.1:4500;"));
        assert!(updated.contains("proxy_read_timeout 300s;"));
        assert!(updated.contains("ssl_certificate /etc/letsencrypt/live/node.example.com/fullchain.pem;"));
    }

    #[test]
    fn test_apply_settings_certbot_multiblock_and_comment_server_name() {
        let conf = "\
# server_name commented.example.com;
server {
    listen 80;
    server_name app.example.com;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    server_name app.example.com;
    ssl_certificate /etc/letsencrypt/live/app.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/app.example.com/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
";
        let req = UpdateSiteSettingsRequest {
            site_type: Some("proxy".to_string()),
            upstream: None,
            root_path: None,
            php_version: None,
            rewrite_preset: "none".to_string(),
            force_https: false,
            gzip_enabled: true,
            anti_hotlink: false,
            hotlink_domains: vec![],
            basic_auth_enabled: false,
            basic_auth_user: String::new(),
            basic_auth_password: String::new(),
            redirects: vec![],
            client_max_body_mb: 100,
            proxy_read_timeout_secs: 90,
            websocket: true,
            security_headers: true,
        };
        let out = apply_site_settings_to_conf(conf, &req, None).expect("apply settings");
        let managed_pos = out.find("# BEGIN LEMBARA_MANAGED").unwrap();
        let ssl_listen_pos = out.find("listen 443 ssl;").unwrap();
        assert!(
            managed_pos > ssl_listen_pos,
            "managed block must be placed inside HTTPS 443 server block, not comment or HTTP 80 block"
        );
    }

    #[test]
    fn test_webroot_acme_and_ssl_directive_injection() {
        let base = "server {\n    listen 80;\n    server_name acs.bsoel.com;\n    location / {\n        proxy_pass http://127.0.0.1:7547;\n    }\n}\n";
        let with_acme = inject_acme_challenge_location(base, "/var/www/lembara-acme").unwrap();
        assert!(with_acme.contains("location ^~ /.well-known/acme-challenge/"));
        assert!(with_acme.contains("root /var/www/lembara-acme;"));
        // Idempotent second call
        assert_eq!(
            inject_acme_challenge_location(&with_acme, "/var/www/lembara-acme").unwrap(),
            with_acme
        );

        let with_ssl = inject_ssl_directives(&with_acme, "acs.bsoel.com").unwrap();
        assert!(with_ssl.contains("listen 443 ssl;"));
        assert!(with_ssl.contains("/etc/letsencrypt/live/acs.bsoel.com/fullchain.pem;"));
        assert!(with_ssl.contains("/etc/letsencrypt/live/acs.bsoel.com/privkey.pem;"));
        // Idempotent second call
        assert_eq!(inject_ssl_directives(&with_ssl, "acs.bsoel.com").unwrap(), with_ssl);
    }
}
