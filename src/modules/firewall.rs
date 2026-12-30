use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct FirewallRule {
    pub number: u32,
    pub raw: String,
    pub to: String,
    pub action: String,
    pub from: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirewallOverview {
    pub supported: bool,
    pub active: bool,
    pub rules: Vec<FirewallRule>,
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AddRuleRequest {
    pub action: String, // allow | deny | reject
    pub port: String,   // e.g. "8443/tcp" or "51820/udp" or "80"
    #[serde(default)]
    pub from_ip: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
}

pub fn is_valid_port_spec(spec: &str) -> bool {
    let s = spec.trim();
    if s.is_empty() || s.len() > 24 {
        return false;
    }
    let (port_part, proto_opt) = match s.split_once('/') {
        Some((p, proto)) => (p, Some(proto)),
        None => (s, None),
    };
    if let Some(proto) = proto_opt {
        if !matches!(proto, "tcp" | "udp") {
            return false;
        }
    }
    if let Some((start, end)) = port_part.split_once(':') {
        match (start.parse::<u16>(), end.parse::<u16>()) {
            (Ok(a), Ok(b)) => a > 0 && b >= a,
            _ => false,
        }
    } else {
        port_part.parse::<u16>().map(|p| p > 0).unwrap_or(false)
    }
}

pub async fn get_overview() -> FirewallOverview {
    #[cfg(not(target_os = "linux"))]
    {
        return FirewallOverview {
            supported: false,
            active: false,
            rules: vec![],
            message: Some("UFW Firewall hanya tersedia di Linux (mode lokal Windows aktif).".to_string()),
        };
    }

    #[cfg(target_os = "linux")]
    {
        let out = Command::new("ufw").args(["status", "numbered"]).output().await;
        match out {
            Ok(res) if res.status.success() => {
                let stdout = String::from_utf8_lossy(&res.stdout);
                let active = stdout.contains("Status: active");
                let mut rules = Vec::new();
                for line in stdout.lines() {
                    let trimmed = line.trim();
                    if !trimmed.starts_with('[') {
                        continue;
                    }
                    let Some(close_idx) = trimmed.find(']') else {
                        continue;
                    };
                    let num_str = trimmed[1..close_idx].trim();
                    let Ok(number) = num_str.parse::<u32>() else {
                        continue;
                    };
                    let rest = trimmed[close_idx + 1..].trim();
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    let to = parts.first().copied().unwrap_or("").to_string();
                    let action = parts
                        .iter()
                        .find(|p| matches!(**p, "ALLOW" | "DENY" | "REJECT" | "LIMIT"))
                        .copied()
                        .unwrap_or("RULE")
                        .to_string();
                    let from = parts.last().copied().unwrap_or("Anywhere").to_string();
                    rules.push(FirewallRule {
                        number,
                        raw: rest.to_string(),
                        to,
                        action,
                        from,
                    });
                }
                FirewallOverview {
                    supported: true,
                    active,
                    rules,
                    message: None,
                }
            }
            Ok(res) => FirewallOverview {
                supported: false,
                active: false,
                rules: vec![],
                message: Some(String::from_utf8_lossy(&res.stderr).trim().to_string()),
            },
            Err(e) => FirewallOverview {
                supported: false,
                active: false,
                rules: vec![],
                message: Some(format!("UFW tidak ditemukan: {}", e)),
            },
        }
    }
}

pub async fn add_rule(req: AddRuleRequest) -> Result<String, String> {
    let action = match req.action.trim().to_lowercase().as_str() {
        "allow" => "allow",
        "deny" => "deny",
        "reject" => "reject",
        "limit" => "limit",
        _ => return Err("Aksi firewall harus allow, deny, reject, atau limit".to_string()),
    };
    if !is_valid_port_spec(&req.port) {
        return Err("Format port tidak valid (contoh: 8443/tcp, 51820/udp, 39000:40000/tcp)".to_string());
    }

    let mut args: Vec<String> = vec![action.to_string()];
    if let Some(ref ip) = req.from_ip {
        let ip = ip.trim();
        if !ip.is_empty() {
            let valid_ip = ip.parse::<std::net::IpAddr>().is_ok()
                || ip
                    .split_once('/')
                    .map(|(a, b)| a.parse::<std::net::IpAddr>().is_ok() && b.parse::<u8>().is_ok())
                    .unwrap_or(false);
            if !valid_ip {
                return Err("Format IP/CIDR tidak valid".to_string());
            }
            args.push("from".to_string());
            args.push(ip.to_string());
            args.push("to".to_string());
            args.push("any".to_string());
            args.push("port".to_string());
            args.push(req.port.split('/').next().unwrap_or(&req.port).to_string());
            if let Some((_, proto)) = req.port.split_once('/') {
                args.push("proto".to_string());
                args.push(proto.to_string());
            }
        } else {
            args.push(req.port.trim().to_string());
        }
    } else {
        args.push(req.port.trim().to_string());
    }

    if let Some(ref c) = req.comment {
        let clean: String = c
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '-' | '_' | '.'))
            .take(48)
            .collect();
        if !clean.is_empty() {
            args.push("comment".to_string());
            args.push(clean);
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        return Err(format!(
            "UFW hanya tersedia di Linux. Perintah yang akan dijalankan: ufw {}",
            args.join(" ")
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let out = Command::new("ufw")
            .args(&args)
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan ufw: {}", e))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

pub async fn delete_rule(number: u32) -> Result<String, String> {
    if number == 0 {
        return Err("Nomor rule tidak valid".to_string());
    }

    #[cfg(not(target_os = "linux"))]
    {
        return Err("Hapus rule UFW hanya tersedia di Linux".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let out = Command::new("ufw")
            .args(["--force", "delete", &number.to_string()])
            .output()
            .await
            .map_err(|e| format!("Gagal menghapus rule UFW: {}", e))?;
        if out.status.success() {
            Ok(format!("Rule UFW #{} berhasil dihapus.", number))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

pub async fn ban_ip(ip: &str, reason: Option<&str>) -> Result<String, String> {
    let clean_ip = ip.trim();
    if clean_ip.parse::<std::net::IpAddr>().is_err() {
        return Err("Alamat IP tidak valid".to_string());
    }
    if matches!(clean_ip, "127.0.0.1" | "::1") {
        return Err("Tidak diizinkan memblokir localhost".to_string());
    }
    let comment: String = reason
        .unwrap_or("LEMBARA WAF Ban")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        .take(48)
        .collect();

    #[cfg(not(target_os = "linux"))]
    {
        return Err(format!(
            "Ban IP UFW hanya tersedia di Linux (ufw insert 1 deny from {} to any comment '{}')",
            clean_ip, comment
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let out = Command::new("ufw")
            .args([
                "insert",
                "1",
                "deny",
                "from",
                clean_ip,
                "to",
                "any",
                "comment",
                &comment,
            ])
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan ufw: {}", e))?;
        if out.status.success() {
            Ok(format!("IP {} berhasil diblokir di UFW.", clean_ip))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_port_spec_validation() {
        assert!(is_valid_port_spec("8443/tcp"));
        assert!(is_valid_port_spec("51820/udp"));
        assert!(is_valid_port_spec("39000:40000/tcp"));
        assert!(is_valid_port_spec("80"));
        assert!(!is_valid_port_spec("80/icmp"));
        assert!(!is_valid_port_spec("80;whoami"));
        assert!(!is_valid_port_spec("40000:39000/tcp"));
    }
}
