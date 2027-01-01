use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use tokio::process::Command;

pub const MANAGED_APP_PREFIX: &str = "lembara-app-";

#[derive(Debug, Clone, Serialize)]
pub struct ServiceItem {
    pub unit: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceListResponse {
    pub supported: bool,
    pub services: Vec<ServiceItem>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Reload,
}

impl ServiceAction {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "start" => Some(Self::Start),
            "stop" => Some(Self::Stop),
            "restart" => Some(Self::Restart),
            "reload" => Some(Self::Reload),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Reload => "reload",
        }
    }
}

pub fn is_valid_unit_name(unit: &str) -> bool {
    if unit.is_empty() || unit.len() > 128 {
        return false;
    }
    if !unit.ends_with(".service") {
        return false;
    }
    if unit.starts_with('-') || unit.contains("..") {
        return false;
    }
    unit.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
}

pub async fn list_services() -> ServiceListResponse {
    #[cfg(not(target_os = "linux"))]
    {
        return ServiceListResponse {
            supported: false,
            services: vec![],
            message: Some("Systemd hanya tersedia di Linux (mode lokal Windows aktif).".to_string()),
        };
    }

    #[cfg(target_os = "linux")]
    {
        let output = Command::new("systemctl")
            .args([
                "list-units",
                "--type=service",
                "--all",
                "--no-pager",
                "--no-legend",
                "--plain",
            ])
            .output()
            .await;

        match output {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let mut services = Vec::new();
                for line in stdout.lines() {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 4 {
                        let description = if parts.len() > 4 {
                            parts[4..].join(" ")
                        } else {
                            String::new()
                        };
                        services.push(ServiceItem {
                            unit: parts[0].to_string(),
                            load: parts[1].to_string(),
                            active: parts[2].to_string(),
                            sub: parts[3].to_string(),
                            description,
                        });
                    }
                }
                ServiceListResponse {
                    supported: true,
                    services,
                    message: None,
                }
            }
            Ok(out) => ServiceListResponse {
                supported: false,
                services: vec![],
                message: Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
            },
            Err(e) => ServiceListResponse {
                supported: false,
                services: vec![],
                message: Some(format!("systemctl tidak dapat dijalankan: {}", e)),
            },
        }
    }
}

pub async fn control_service(unit: &str, action: ServiceAction) -> Result<String, String> {
    if !is_valid_unit_name(unit) {
        return Err("Nama unit systemd tidak valid".to_string());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = action;
        return Err("Kontrol systemd hanya tersedia di Linux".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let output = Command::new("systemctl")
            .args([action.as_str(), unit])
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan systemctl: {}", e))?;

        if output.status.success() {
            Ok(format!("Service {} berhasil di-{}", unit, action.as_str()))
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
        }
    }
}

pub async fn get_service_logs(unit: &str, lines: usize) -> Result<String, String> {
    if !is_valid_unit_name(unit) {
        return Err("Nama unit systemd tidak valid".to_string());
    }
    let count = lines.clamp(10, 500).to_string();

    #[cfg(not(target_os = "linux"))]
    {
        let _ = count;
        return Ok(format!(
            "[dev-mode] journalctl tidak tersedia di OS {}. Jalankan LEMBARA di VPS Linux untuk melihat log systemd.",
            std::env::consts::OS
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let output = Command::new("journalctl")
            .args(["-u", unit, "-n", &count, "--no-pager", "--output=short-iso"])
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan journalctl: {}", e))?;

        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).to_string())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
        }
    }
}

pub async fn set_resource_limits(
    unit: &str,
    memory_max_mb: Option<u32>,
    cpu_quota_percent: Option<u32>,
) -> Result<String, String> {
    if !is_valid_unit_name(unit) {
        return Err("Nama unit systemd tidak valid".to_string());
    }
    let mut props: Vec<String> = Vec::new();
    if let Some(mb) = memory_max_mb {
        if !(32..=65536).contains(&mb) {
            return Err("MemoryMax harus antara 32 MB dan 65536 MB".to_string());
        }
        props.push(format!("MemoryMax={}M", mb));
    }
    if let Some(cpu) = cpu_quota_percent {
        if !(5..=1600).contains(&cpu) {
            return Err("CPUQuota harus antara 5% dan 1600%".to_string());
        }
        props.push(format!("CPUQuota={}%", cpu));
    }
    if props.is_empty() {
        return Err("Minimal satu limit (MemoryMax atau CPUQuota) harus diisi".to_string());
    }

    #[cfg(not(target_os = "linux"))]
    {
        return Err(format!(
            "cgroups v2 Resource Guard hanya tersedia di Linux. Perintah: systemctl set-property {} {}",
            unit,
            props.join(" ")
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let mut args = vec!["set-property".to_string(), unit.to_string()];
        args.extend(props.clone());
        let out = Command::new("systemctl")
            .args(&args)
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan systemctl set-property: {}", e))?;
        if out.status.success() {
            Ok(format!("Resource Guard diterapkan ke {}: {}", unit, props.join(", ")))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateAppServiceRequest {
    pub slug: String,
    #[serde(default = "default_runtime")]
    pub runtime: String, // node | go | rust | python | custom
    #[serde(default)]
    pub description: String,
    pub working_dir: String,
    pub exec_start: String,
    #[serde(default = "default_app_user")]
    pub user: String,
    #[serde(default)]
    pub env_vars: Vec<String>,
    #[serde(default)]
    pub memory_max_mb: Option<u32>,
    #[serde(default)]
    pub cpu_quota_percent: Option<u32>,
    #[serde(default = "default_true")]
    pub auto_start: bool,
}

fn default_runtime() -> String {
    "node".to_string()
}
fn default_app_user() -> String {
    "www-data".to_string()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
pub struct ManagedAppService {
    pub slug: String,
    pub unit: String,
    pub runtime: String,
    pub description: String,
    pub working_dir: String,
    pub exec_start: String,
    pub user: String,
    pub env_vars: Vec<String>,
    pub memory_max_mb: Option<u32>,
    pub cpu_quota_percent: Option<u32>,
    pub active: String,
}

pub fn validate_app_slug(raw: &str) -> Result<String, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.len() < 2 || s.len() > 48 {
        return Err("Slug aplikasi harus 2..48 karakter".to_string());
    }
    if s.starts_with('-') || s.ends_with('-') {
        return Err("Slug tidak boleh diawali atau diakhiri '-'".to_string());
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("Slug hanya boleh berisi huruf kecil a-z, angka 0-9, dan '-'".to_string());
    }
    Ok(s)
}

fn is_single_line_safe(s: &str) -> bool {
    !s.contains('\n') && !s.contains('\r') && !s.contains('\0')
}

pub fn generate_app_unit_file(req: &CreateAppServiceRequest) -> Result<String, String> {
    let slug = validate_app_slug(&req.slug)?;
    let runtime = req.runtime.trim().to_ascii_lowercase();
    if !matches!(runtime.as_str(), "node" | "go" | "rust" | "python" | "custom") {
        return Err(format!("Runtime tidak valid: '{}'", req.runtime));
    }

    let workdir = req.working_dir.trim();
    if !workdir.starts_with('/') || workdir.contains("..") || !is_single_line_safe(workdir) {
        return Err("WorkingDirectory harus path absolut valid tanpa '..'".to_string());
    }

    let exec_start = req.exec_start.trim();
    if exec_start.is_empty() || exec_start.len() > 1024 || !is_single_line_safe(exec_start) {
        return Err("ExecStart wajib diisi (1 baris aman, maks 1024 karakter)".to_string());
    }

    let user = req.user.trim();
    if user.is_empty()
        || user.len() > 32
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("Username systemd tidak valid".to_string());
    }

    let desc = if req.description.trim().is_empty() {
        format!("LEMBARA Managed App: {} ({})", slug, runtime)
    } else {
        let d = req.description.trim();
        if !is_single_line_safe(d) || d.len() > 200 {
            return Err("Deskripsi tidak valid".to_string());
        }
        d.to_string()
    };

    let mut env_lines = Vec::new();
    for raw_env in &req.env_vars {
        let line = raw_env.trim();
        if line.is_empty() {
            continue;
        }
        if !is_single_line_safe(line) {
            return Err("Environment variable tidak boleh mengandung newline".to_string());
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("Format env harus KEY=VALUE (gagal pada '{}')", line));
        };
        if k.is_empty()
            || !k
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(format!(
                "Nama key env '{}' harus huruf besar/angka/underscore [A-Z0-9_]",
                k
            ));
        }
        let escaped_v = v
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%");
        env_lines.push(format!("Environment=\"{}={}\"", k, escaped_v));
    }

    if let Some(mb) = req.memory_max_mb {
        if !(32..=65536).contains(&mb) {
            return Err("MemoryMax harus antara 32 MB dan 65536 MB".to_string());
        }
    }
    if let Some(cpu) = req.cpu_quota_percent {
        if !(5..=1600).contains(&cpu) {
            return Err("CPUQuota harus antara 5% dan 1600%".to_string());
        }
    }

    let mut unit = String::new();
    unit.push_str("# Managed by LEMBARA App Daemon Wizard\n");
    unit.push_str(&format!("# lembara-runtime={}\n", runtime));
    unit.push_str("[Unit]\n");
    unit.push_str(&format!("Description={}\n", desc));
    unit.push_str("After=network-online.target\n");
    unit.push_str("Wants=network-online.target\n\n");
    unit.push_str("[Service]\n");
    unit.push_str("Type=simple\n");
    unit.push_str(&format!("User={}\n", user));
    unit.push_str(&format!("WorkingDirectory={}\n", workdir));
    unit.push_str(&format!("ExecStart={}\n", exec_start));
    unit.push_str("Restart=always\n");
    unit.push_str("RestartSec=3\n");
    for ev in env_lines {
        unit.push_str(&ev);
        unit.push('\n');
    }
    if let Some(mb) = req.memory_max_mb {
        unit.push_str(&format!("MemoryMax={}M\n", mb));
    }
    if let Some(cpu) = req.cpu_quota_percent {
        unit.push_str(&format!("CPUQuota={}%\n", cpu));
    }
    unit.push_str("\n[Install]\n");
    unit.push_str("WantedBy=multi-user.target\n");
    Ok(unit)
}

#[cfg(target_os = "linux")]
fn parse_managed_unit_content(slug: &str, unit_name: &str, content: &str, active: String) -> ManagedAppService {
    let mut runtime = "custom".to_string();
    let mut description = String::new();
    let mut working_dir = String::new();
    let mut exec_start = String::new();
    let mut user = "www-data".to_string();
    let mut env_vars = Vec::new();
    let mut memory_max_mb = None;
    let mut cpu_quota_percent = None;

    for raw in content.lines() {
        let line = raw.trim();
        if let Some(r) = line.strip_prefix("# lembara-runtime=") {
            runtime = r.trim().to_string();
        } else if let Some(v) = line.strip_prefix("Description=") {
            description = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("WorkingDirectory=") {
            working_dir = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("ExecStart=") {
            exec_start = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("User=") {
            user = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("Environment=") {
            let trimmed = v.trim().trim_matches('"').replace("\\\"", "\"").replace("\\\\", "\\");
            if !trimmed.is_empty() {
                env_vars.push(trimmed);
            }
        } else if let Some(v) = line.strip_prefix("MemoryMax=") {
            if let Ok(n) = v.trim().trim_end_matches('M').parse::<u32>() {
                memory_max_mb = Some(n);
            }
        } else if let Some(v) = line.strip_prefix("CPUQuota=") {
            if let Ok(n) = v.trim().trim_end_matches('%').parse::<u32>() {
                cpu_quota_percent = Some(n);
            }
        }
    }

    ManagedAppService {
        slug: slug.to_string(),
        unit: unit_name.to_string(),
        runtime,
        description,
        working_dir,
        exec_start,
        user,
        env_vars,
        memory_max_mb,
        cpu_quota_percent,
        active,
    }
}

pub async fn list_managed_apps() -> Vec<ManagedAppService> {
    #[cfg(not(target_os = "linux"))]
    {
        vec![]
    }

    #[cfg(target_os = "linux")]
    {
        let Ok(rd) = std::fs::read_dir("/etc/systemd/system") else {
            return vec![];
        };
        let mut out = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(rest) = name.strip_prefix(MANAGED_APP_PREFIX) {
                if let Some(slug) = rest.strip_suffix(".service") {
                    if let Ok(content) = std::fs::read_to_string(entry.path()) {
                        let active = Command::new("systemctl")
                            .args(["is-active", &name])
                            .output()
                            .await
                            .ok()
                            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "inactive".to_string());
                        out.push(parse_managed_unit_content(slug, &name, &content, active));
                    }
                }
            }
        }
        out.sort_by(|a, b| a.slug.cmp(&b.slug));
        out
    }
}

pub async fn create_or_update_managed_app(req: CreateAppServiceRequest) -> Result<(String, String), String> {
    let slug = validate_app_slug(&req.slug)?;
    let unit_name = format!("{}{}.service", MANAGED_APP_PREFIX, slug);
    let unit_content = generate_app_unit_file(&req)?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (unit_content, req.auto_start);
        Err(format!(
            "Pembuatan systemd daemon '{}' hanya tersedia di Linux.",
            unit_name
        ))
    }

    #[cfg(target_os = "linux")]
    {
        let unit_path = format!("/etc/systemd/system/{}", unit_name);
        std::fs::write(&unit_path, &unit_content)
            .map_err(|e| format!("Gagal menulis {}: {}", unit_path, e))?;

        let reload = Command::new("systemctl")
            .arg("daemon-reload")
            .output()
            .await
            .map_err(|e| format!("Gagal daemon-reload: {}", e))?;
        if !reload.status.success() {
            return Err(String::from_utf8_lossy(&reload.stderr).trim().to_string());
        }

        if req.auto_start {
            let _ = Command::new("systemctl")
                .args(["enable", &unit_name])
                .output()
                .await;
            let restart = Command::new("systemctl")
                .args(["restart", &unit_name])
                .output()
                .await
                .map_err(|e| format!("Gagal menjalankan {}: {}", unit_name, e))?;
            if !restart.status.success() {
                return Err(format!(
                    "Unit dibuat tetapi gagal start: {}",
                    String::from_utf8_lossy(&restart.stderr).trim()
                ));
            }
        }

        Ok((
            unit_name.clone(),
            format!(
                "Daemon '{}' berhasil disimpan{}.",
                unit_name,
                if req.auto_start { " & dijalankan" } else { "" }
            ),
        ))
    }
}

pub async fn delete_managed_app(slug: &str) -> Result<String, String> {
    let valid_slug = validate_app_slug(slug)?;
    let unit_name = format!("{}{}.service", MANAGED_APP_PREFIX, valid_slug);

    #[cfg(not(target_os = "linux"))]
    {
        Err(format!("Penghapusan unit '{}' hanya tersedia di Linux", unit_name))
    }

    #[cfg(target_os = "linux")]
    {
        let unit_path = std::path::PathBuf::from("/etc/systemd/system").join(&unit_name);
        if !unit_path.exists() {
            return Err(format!("Managed app '{}' tidak ditemukan", unit_name));
        }
        let _ = Command::new("systemctl").args(["stop", &unit_name]).output().await;
        let _ = Command::new("systemctl").args(["disable", &unit_name]).output().await;
        std::fs::remove_file(&unit_path)
            .map_err(|e| format!("Gagal menghapus {}: {}", unit_path.display(), e))?;
        let _ = Command::new("systemctl").arg("daemon-reload").output().await;
        Ok(format!("Managed app '{}' dihentikan, dinonaktifkan, dan dihapus.", unit_name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_systemd_unit_validation() {
        assert!(is_valid_unit_name("kelasku.service"));
        assert!(is_valid_unit_name("apiturni-rust.service"));
        assert!(is_valid_unit_name("wg-quick@wg0.service"));
        assert!(!is_valid_unit_name("nginx"));
        assert!(!is_valid_unit_name("../evil.service"));
        assert!(!is_valid_unit_name("a;rm -rf /.service"));
    }

    #[test]
    fn test_generate_app_unit_file_and_guards() {
        let req = CreateAppServiceRequest {
            slug: "api-prod".to_string(),
            runtime: "node".to_string(),
            description: "Node.js API Server".to_string(),
            working_dir: "/www/wwwroot/api".to_string(),
            exec_start: "/usr/bin/node dist/server.js".to_string(),
            user: "www-data".to_string(),
            env_vars: vec![
                "NODE_ENV=production".to_string(),
                "PORT=3000".to_string(),
                "DATABASE_URL=postgres://u:p%40ss@127.0.0.1/db".to_string(),
            ],
            memory_max_mb: Some(512),
            cpu_quota_percent: Some(100),
            auto_start: true,
        };
        let unit = generate_app_unit_file(&req).expect("valid unit");
        assert!(unit.contains("Description=Node.js API Server"));
        assert!(unit.contains("WorkingDirectory=/www/wwwroot/api"));
        assert!(unit.contains("ExecStart=/usr/bin/node dist/server.js"));
        assert!(unit.contains("Environment=\"NODE_ENV=production\""));
        assert!(unit.contains("Environment=\"DATABASE_URL=postgres://u:p%%40ss@127.0.0.1/db\""));
        assert!(unit.contains("MemoryMax=512M"));
        assert!(unit.contains("CPUQuota=100%"));
        assert!(unit.contains("Restart=always"));

        // Reject invalid slug / env injection / newline
        let mut bad_slug = req.clone();
        bad_slug.slug = "../sshd".to_string();
        assert!(generate_app_unit_file(&bad_slug).is_err());

        let mut bad_env = req.clone();
        bad_env.env_vars = vec!["bad_key=1".to_string()];
        assert!(generate_app_unit_file(&bad_env).is_err());

        let mut bad_exec = req.clone();
        bad_exec.exec_start = "/usr/bin/node app.js\nExecStartPost=/bin/evil".to_string();
        assert!(generate_app_unit_file(&bad_exec).is_err());
    }
}
