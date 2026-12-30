use serde::Serialize;
#[cfg(target_os = "linux")]
use tokio::process::Command;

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
}
