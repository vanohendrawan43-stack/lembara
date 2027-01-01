use crate::db::Database;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::path::Path;

pub const POPULAR_EXTENSIONS: &[&str] = &[
    "curl", "gd", "imagick", "intl", "mbstring", "mysql", "pgsql", "redis", "xml", "zip",
    "bcmath", "opcache",
];

pub const AVAILABLE_VERSIONS: &[&str] = &["8.4", "8.3", "8.2", "8.1", "7.4"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhpIniValues {
    pub memory_limit: String,
    pub upload_max_filesize: String,
    pub post_max_size: String,
    pub max_execution_time: u32,
    pub disable_functions: String,
}

impl Default for PhpIniValues {
    fn default() -> Self {
        Self {
            memory_limit: "256M".to_string(),
            upload_max_filesize: "64M".to_string(),
            post_max_size: "64M".to_string(),
            max_execution_time: 60,
            disable_functions: "exec,passthru,shell_exec,system,proc_open,popen".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PhpVersionInfo {
    pub version: String,
    pub fpm_service: String,
    pub socket_path: String,
    pub active: bool,
    pub ini_path: String,
    pub extensions: Vec<String>,
    pub ini: PhpIniValues,
}

#[derive(Debug, Clone, Serialize)]
pub struct PhpOverview {
    pub supported: bool,
    pub versions: Vec<PhpVersionInfo>,
    pub popular_extensions: Vec<String>,
    pub available_versions: Vec<String>,
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PhpIniUpdateRequest {
    pub version: String,
    pub memory_limit: String,
    pub upload_max_filesize: String,
    pub post_max_size: String,
    pub max_execution_time: u32,
    #[serde(default)]
    pub disable_functions: String,
}

#[derive(Debug, Deserialize)]
pub struct InstallPhpExtRequest {
    pub version: String,
    pub extension: String,
}

pub fn is_valid_php_version(v: &str) -> bool {
    let t = v.trim();
    let Some((maj, min)) = t.split_once('.') else {
        return false;
    };
    !maj.is_empty()
        && !min.is_empty()
        && maj.len() <= 2
        && min.len() <= 2
        && maj.chars().all(|c| c.is_ascii_digit())
        && min.chars().all(|c| c.is_ascii_digit())
}

pub fn is_allowed_php_extension(ext: &str) -> bool {
    let e = ext.trim().to_ascii_lowercase();
    POPULAR_EXTENSIONS.contains(&e.as_str())
}

fn is_valid_php_size(s: &str) -> bool {
    let t = s.trim();
    if t == "-1" {
        return true;
    }
    if t.len() < 2 || t.len() > 8 {
        return false;
    }
    let last = t.chars().last().unwrap_or(' ');
    if !matches!(last, 'K' | 'M' | 'G' | 'k' | 'm' | 'g') {
        return false;
    }
    let digits = &t[..t.len() - 1];
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
}

pub fn validate_php_ini_update(req: &PhpIniUpdateRequest) -> Result<(), String> {
    if !is_valid_php_version(&req.version) {
        return Err(format!("Versi PHP tidak valid: '{}'", req.version));
    }
    if !is_valid_php_size(&req.memory_limit) {
        return Err(format!(
            "Format memory_limit tidak valid (contoh: 256M, 512M, 1G): '{}'",
            req.memory_limit
        ));
    }
    if !is_valid_php_size(&req.upload_max_filesize) {
        return Err(format!(
            "Format upload_max_filesize tidak valid (contoh: 64M): '{}'",
            req.upload_max_filesize
        ));
    }
    if !is_valid_php_size(&req.post_max_size) {
        return Err(format!(
            "Format post_max_size tidak valid (contoh: 64M): '{}'",
            req.post_max_size
        ));
    }
    if !(1..=3600).contains(&req.max_execution_time) {
        return Err("max_execution_time harus antara 1..3600 detik".to_string());
    }
    if !req
        .disable_functions
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | ',' | ' '))
    {
        return Err("disable_functions hanya boleh berisi [a-z0-9_, ]".to_string());
    }
    Ok(())
}

pub fn parse_php_ini_values(content: &str) -> PhpIniValues {
    let mut vals = PhpIniValues::default();
    for raw in content.lines() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with(';') || l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "memory_limit" => vals.memory_limit = val.to_string(),
                "upload_max_filesize" => vals.upload_max_filesize = val.to_string(),
                "post_max_size" => vals.post_max_size = val.to_string(),
                "max_execution_time" => {
                    if let Ok(n) = val.parse() {
                        vals.max_execution_time = n;
                    }
                }
                "disable_functions" => vals.disable_functions = val.to_string(),
                _ => {}
            }
        }
    }
    vals
}

pub fn apply_php_ini_lines(existing: &str, req: &PhpIniUpdateRequest) -> Result<String, String> {
    validate_php_ini_update(req)?;

    let mut out = Vec::new();
    let mut seen_mem = false;
    let mut seen_up = false;
    let mut seen_post = false;
    let mut seen_exec = false;
    let mut seen_dis = false;

    for raw in existing.lines() {
        let t = raw.trim();
        if !t.starts_with(';') && !t.starts_with('#') {
            if let Some((k, _)) = t.split_once('=') {
                match k.trim() {
                    "memory_limit" => {
                        if !seen_mem {
                            out.push(format!("memory_limit = {}", req.memory_limit.trim()));
                            seen_mem = true;
                        }
                        continue;
                    }
                    "upload_max_filesize" => {
                        if !seen_up {
                            out.push(format!("upload_max_filesize = {}", req.upload_max_filesize.trim()));
                            seen_up = true;
                        }
                        continue;
                    }
                    "post_max_size" => {
                        if !seen_post {
                            out.push(format!("post_max_size = {}", req.post_max_size.trim()));
                            seen_post = true;
                        }
                        continue;
                    }
                    "max_execution_time" => {
                        if !seen_exec {
                            out.push(format!("max_execution_time = {}", req.max_execution_time));
                            seen_exec = true;
                        }
                        continue;
                    }
                    "disable_functions" => {
                        if !seen_dis {
                            out.push(format!("disable_functions = {}", req.disable_functions.trim()));
                            seen_dis = true;
                        }
                        continue;
                    }
                    _ => {}
                }
            }
        }
        out.push(raw.to_string());
    }

    if !seen_mem {
        out.push(format!("memory_limit = {}", req.memory_limit.trim()));
    }
    if !seen_up {
        out.push(format!("upload_max_filesize = {}", req.upload_max_filesize.trim()));
    }
    if !seen_post {
        out.push(format!("post_max_size = {}", req.post_max_size.trim()));
    }
    if !seen_exec {
        out.push(format!("max_execution_time = {}", req.max_execution_time));
    }
    if !seen_dis {
        out.push(format!("disable_functions = {}", req.disable_functions.trim()));
    }

    let mut joined = out.join("\n");
    joined.push('\n');
    Ok(joined)
}

pub async fn get_php_overview() -> PhpOverview {
    let popular_extensions = POPULAR_EXTENSIONS.iter().map(|s| s.to_string()).collect();
    let available_versions = AVAILABLE_VERSIONS.iter().map(|s| s.to_string()).collect();

    #[cfg(not(target_os = "linux"))]
    {
        PhpOverview {
            supported: false,
            versions: vec![],
            popular_extensions,
            available_versions,
            message: Some("Multi-PHP Manager hanya tersedia di server Linux.".to_string()),
        }
    }

    #[cfg(target_os = "linux")]
    {
        use tokio::process::Command;
        let mut versions = Vec::new();

        // 1. Standard Debian/Ubuntu/Armbian (/etc/php/<ver>)
        if let Ok(rd) = std::fs::read_dir("/etc/php") {
            for entry in rd.flatten() {
                let ver = entry.file_name().to_string_lossy().to_string();
                if !is_valid_php_version(&ver) || !entry.path().is_dir() {
                    continue;
                }
                let fpm_service = format!("php{}-fpm", ver);
                let socket_path = format!("/run/php/php{}-fpm.sock", ver);
                let ini_path = format!("/etc/php/{}/fpm/php.ini", ver);
                let active = Command::new("systemctl")
                    .args(["is-active", &fpm_service])
                    .output()
                    .await
                    .ok()
                    .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "active");

                let php_bin = format!("/usr/bin/php{}", ver);
                let extensions = if Path::new(&php_bin).exists() {
                    Command::new(&php_bin)
                        .arg("-m")
                        .output()
                        .await
                        .ok()
                        .map(|o| {
                            String::from_utf8_lossy(&o.stdout)
                                .lines()
                                .map(str::trim)
                                .filter(|l| !l.is_empty() && !l.starts_with('['))
                                .map(String::from)
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    vec![]
                };

                let ini = std::fs::read_to_string(&ini_path)
                    .map(|c| parse_php_ini_values(&c))
                    .unwrap_or_default();

                versions.push(PhpVersionInfo {
                    version: ver,
                    fpm_service,
                    socket_path,
                    active,
                    ini_path,
                    extensions,
                    ini,
                });
            }
        }

        // 2. aaPanel custom PHP (/www/server/php/<XY>, e.g. 74 -> 7.4)
        if let Ok(rd) = std::fs::read_dir("/www/server/php") {
            for entry in rd.flatten() {
                let raw = entry.file_name().to_string_lossy().to_string();
                if raw.len() == 2 && raw.chars().all(|c| c.is_ascii_digit()) {
                    let ver = format!("{}.{}", &raw[..1], &raw[1..]);
                    if versions.iter().any(|v| v.version == ver) {
                        continue;
                    }
                    let ini_path = format!("/www/server/php/{}/etc/php.ini", raw);
                    let socket_path = format!("/tmp/php-cgi-{}.sock", raw);
                    let fpm_service = format!("php-fpm-{}", raw);
                    let active = Path::new(&socket_path).exists();
                    let php_bin = format!("/www/server/php/{}/bin/php", raw);
                    let extensions = if Path::new(&php_bin).exists() {
                        Command::new(&php_bin)
                            .arg("-m")
                            .output()
                            .await
                            .ok()
                            .map(|o| {
                                String::from_utf8_lossy(&o.stdout)
                                    .lines()
                                    .map(str::trim)
                                    .filter(|l| !l.is_empty() && !l.starts_with('['))
                                    .map(String::from)
                                    .collect()
                            })
                            .unwrap_or_default()
                    } else {
                        vec![]
                    };
                    let ini = std::fs::read_to_string(&ini_path)
                        .map(|c| parse_php_ini_values(&c))
                        .unwrap_or_default();
                    versions.push(PhpVersionInfo {
                        version: ver,
                        fpm_service,
                        socket_path,
                        active,
                        ini_path,
                        extensions,
                        ini,
                    });
                }
            }
        }

        versions.sort_by(|a, b| b.version.cmp(&a.version));
        PhpOverview {
            supported: true,
            versions,
            popular_extensions,
            available_versions,
            message: None,
        }
    }
}

pub fn start_install_php_extension(
    db: &Database,
    version: &str,
    extension: &str,
    started_by: &str,
) -> Result<String, String> {
    let ver = version.trim().to_string();
    let ext = extension.trim().to_ascii_lowercase();
    if !is_valid_php_version(&ver) {
        return Err(format!("Versi PHP tidak valid: '{}'", version));
    }
    if !is_allowed_php_extension(&ext) {
        return Err(format!("Ekstensi '{}' tidak termasuk whitelist aman", extension));
    }

    let pkg = format!("php{}-{}", ver, ext);
    let title = format!("Install Ekstensi PHP: {}", pkg);
    let task_id = crate::modules::tasks::create_task(db, "php_ext_install", &title, started_by)?;

    let db_clone = db.clone();
    let tid = task_id.clone();
    tokio::spawn(async move {
        #[cfg(not(target_os = "linux"))]
        {
            crate::modules::tasks::finish_task(
                &db_clone,
                &tid,
                false,
                &format!("Instalasi paket '{}' hanya tersedia di Linux.", pkg),
            );
        }

        #[cfg(target_os = "linux")]
        {
            use tokio::process::Command;
            crate::modules::tasks::update_progress(
                &db_clone,
                &tid,
                20,
                &format!("$ apt-get install -y {}", pkg),
            );
            let out = Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["install", "-y", "-qq", &pkg])
                .output()
                .await;
            match out {
                Ok(o) if o.status.success() => {
                    let fpm_svc = format!("php{}-fpm", ver);
                    let _ = Command::new("systemctl").args(["reload", &fpm_svc]).output().await;
                    let stdout = String::from_utf8_lossy(&o.stdout);
                    crate::modules::tasks::finish_task(
                        &db_clone,
                        &tid,
                        true,
                        &format!("{}\nBerhasil memasang {} & reload {}.", stdout.trim(), pkg, fpm_svc),
                    );
                }
                Ok(o) => {
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    crate::modules::tasks::finish_task(
                        &db_clone,
                        &tid,
                        false,
                        &format!("apt-get gagal: {}", stderr.trim()),
                    );
                }
                Err(e) => {
                    crate::modules::tasks::finish_task(
                        &db_clone,
                        &tid,
                        false,
                        &format!("Gagal menjalankan apt-get: {}", e),
                    );
                }
            }
        }
    });

    Ok(task_id)
}

pub async fn update_php_ini(req: PhpIniUpdateRequest) -> Result<String, String> {
    validate_php_ini_update(&req)?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = apply_php_ini_lines("", &req)?;
        Err("Update php.ini hanya tersedia di server Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        use tokio::process::Command;
        let ver = req.version.trim();
        let std_path = format!("/etc/php/{}/fpm/php.ini", ver);
        let aa_ver = ver.replace('.', "");
        let aa_path = format!("/www/server/php/{}/etc/php.ini", aa_ver);

        let (ini_path, fpm_svc) = if Path::new(&std_path).is_file() {
            (std_path, format!("php{}-fpm", ver))
        } else if Path::new(&aa_path).is_file() {
            (aa_path, format!("php-fpm-{}", aa_ver))
        } else {
            return Err(format!("File php.ini untuk PHP {} tidak ditemukan", ver));
        };

        let existing = std::fs::read_to_string(&ini_path)
            .map_err(|e| format!("Gagal membaca {}: {}", ini_path, e))?;
        let updated = apply_php_ini_lines(&existing, &req)?;
        std::fs::write(&ini_path, &updated)
            .map_err(|e| format!("Gagal menulis {}: {}", ini_path, e))?;

        let _ = Command::new("systemctl").args(["reload", &fpm_svc]).output().await;
        Ok(format!("php.ini PHP {} diperbarui ({}) & {} di-reload.", ver, ini_path, fpm_svc))
    }
}

pub async fn control_php_fpm(version: &str, action: &str) -> Result<String, String> {
    let ver = version.trim();
    if !is_valid_php_version(ver) {
        return Err("Versi PHP tidak valid".to_string());
    }
    if !matches!(action, "start" | "stop" | "restart" | "reload") {
        return Err("Aksi PHP-FPM harus start, stop, restart, atau reload".to_string());
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err("Kontrol PHP-FPM hanya tersedia di server Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        use tokio::process::Command;
        let aa_ver = ver.replace('.', "");
        let aa_init = format!("/etc/init.d/php-fpm-{}", aa_ver);
        let svc = format!("php{}-fpm", ver);
        let out = Command::new("systemctl")
            .args([action, &svc])
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan systemctl: {}", e))?;
        if out.status.success() {
            return Ok(format!("{} berhasil di-{}", svc, action));
        }
        // Fallback for aaPanel custom PHP-FPM service (`php-fpm-74`, etc.) (BUG-10)
        let aa_svc = format!("php-fpm-{}", aa_ver);
        if let Ok(aa_out) = Command::new("systemctl").args([action, &aa_svc]).output().await {
            if aa_out.status.success() {
                return Ok(format!("{} berhasil di-{}", aa_svc, action));
            }
        }
        if Path::new(&aa_init).exists() {
            if let Ok(init_out) = Command::new(&aa_init).arg(action).output().await {
                if init_out.status.success() {
                    return Ok(format!("{} berhasil di-{}", aa_svc, action));
                }
            }
        }
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_php_ini_update_and_extension_whitelist() {
        assert!(is_valid_php_version("8.3"));
        assert!(is_valid_php_version("7.4"));
        assert!(!is_valid_php_version("8.3;rm"));
        assert!(is_allowed_php_extension("redis"));
        assert!(is_allowed_php_extension("mbstring"));
        assert!(!is_allowed_php_extension("evil;id"));

        let base = "memory_limit = 128M\nupload_max_filesize = 2M\npost_max_size = 8M\nmax_execution_time = 30\n";
        let req = PhpIniUpdateRequest {
            version: "8.3".to_string(),
            memory_limit: "512M".to_string(),
            upload_max_filesize: "128M".to_string(),
            post_max_size: "128M".to_string(),
            max_execution_time: 120,
            disable_functions: "exec,system".to_string(),
        };
        let out = apply_php_ini_lines(base, &req).expect("valid php.ini");
        assert_eq!(out.matches("memory_limit =").count(), 1);
        assert!(out.contains("memory_limit = 512M"));
        assert!(out.contains("upload_max_filesize = 128M"));
        assert!(out.contains("max_execution_time = 120"));
        assert!(out.contains("disable_functions = exec,system"));

        let parsed = parse_php_ini_values(&out);
        assert_eq!(parsed.memory_limit, "512M");
        assert_eq!(parsed.max_execution_time, 120);

        let bad_req = PhpIniUpdateRequest {
            memory_limit: "512M; evil".to_string(),
            ..req
        };
        assert!(apply_php_ini_lines(base, &bad_req).is_err());
    }
}
