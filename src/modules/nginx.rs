use serde::{Deserialize, Serialize};
use std::fs;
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

fn detect_nginx_bin() -> Option<String> {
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

fn parse_vhost_file(path: &Path) -> Option<VhostItem> {
    let file_name = path.file_name()?.to_string_lossy().to_string();
    if !file_name.ends_with(".conf") || file_name.starts_with("0.") {
        return None;
    }
    let content = fs::read_to_string(path).ok()?;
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

    Some(VhostItem {
        file: file_name,
        path: path.to_string_lossy().to_string(),
        server_names,
        proxy_targets,
        ssl_enabled,
    })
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
        let out = Command::new("certbot")
            .args([
                "--nginx",
                "-d",
                domain.trim(),
                "--non-interactive",
                "--agree-tos",
                "-m",
                email.trim(),
            ])
            .output()
            .await
            .map_err(|e| format!("certbot tidak ditemukan atau gagal dijalankan: {}", e))?;

        if out.status.success() {
            Ok(format!("SSL Let's Encrypt berhasil diterbitkan untuk {}", domain.trim()))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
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
}
