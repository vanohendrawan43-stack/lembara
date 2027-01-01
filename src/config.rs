use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LembaraConfig {
    pub bind: String,
    pub port: u16,
    pub tls_enabled: bool,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    pub entrance_path: String,
    pub jwt_secret: String,
    #[serde(default)]
    pub vault_key: String,
    pub session_ttl_hours: i64,
    pub allow_ips: Vec<String>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default = "default_node_token")]
    pub node_token: String,
    pub data_dir: PathBuf,
}

fn default_node_token() -> String {
    random_hex(24)
}

impl LembaraConfig {
    pub fn default_with_dir(data_dir: PathBuf) -> Self {
        let secret = random_hex(32);
        let vault_key = random_hex(32);
        let entrance = format!("/lmb-{}", random_hex(4));
        Self {
            bind: "0.0.0.0".to_string(),
            port: 8443,
            tls_enabled: true,
            tls_cert: data_dir.join("certs").join("lembara.crt"),
            tls_key: data_dir.join("certs").join("lembara.key"),
            entrance_path: entrance,
            jwt_secret: secret,
            vault_key,
            session_ttl_hours: 12,
            allow_ips: vec![],
            trusted_proxies: vec![],
            node_token: default_node_token(),
            data_dir,
        }
    }

    pub fn effective_vault_key(&self) -> &str {
        if self.vault_key.trim().is_empty() {
            &self.jwt_secret
        } else {
            &self.vault_key
        }
    }

    pub fn load_or_create(config_path: &Path, data_dir: PathBuf) -> Result<(Self, bool), String> {
        if config_path.exists() {
            let raw = fs::read_to_string(config_path)
                .map_err(|e| format!("Gagal membaca config {:?}: {}", config_path, e))?;
            let cfg: Self = toml::from_str(&raw)
                .map_err(|e| format!("Format config TOML tidak valid: {}", e))?;
            Ok((cfg, false))
        } else {
            fs::create_dir_all(&data_dir)
                .map_err(|e| format!("Gagal membuat data_dir {:?}: {}", data_dir, e))?;
            if let Some(parent) = config_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Gagal membuat folder config {:?}: {}", parent, e))?;
            }
            let cfg = Self::default_with_dir(data_dir);
            let content = toml::to_string_pretty(&cfg)
                .map_err(|e| format!("Gagal serialize config: {}", e))?;
            fs::write(config_path, content)
                .map_err(|e| format!("Gagal menulis config {:?}: {}", config_path, e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(config_path, fs::Permissions::from_mode(0o600));
            }
            Ok((cfg, true))
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("lembara.db")
    }

    pub fn normalized_entrance(&self) -> String {
        let trimmed = self.entrance_path.trim().trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "/" {
            "/".to_string()
        } else if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{}", trimmed)
        }
    }

    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if self.allow_ips.is_empty() {
            return true;
        }
        Self::ip_matches_list(ip, &self.allow_ips)
    }

    pub fn is_trusted_proxy(&self, peer_ip: IpAddr) -> bool {
        if self.trusted_proxies.is_empty() {
            return false;
        }
        Self::ip_matches_list(peer_ip, &self.trusted_proxies)
    }

    /// Returns client IP: uses `ConnectInfo` peer IP directly unless `trusted_proxies`
    /// is configured AND `peer_ip` matches it, in which case the first valid IP from
    /// `X-Forwarded-For` is returned (anti-spoofing by default).
    pub fn effective_client_ip(&self, peer_ip: IpAddr, x_forwarded_for: Option<&str>) -> IpAddr {
        if !self.is_trusted_proxy(peer_ip) {
            return peer_ip;
        }
        if let Some(xff) = x_forwarded_for {
            if let Some(first) = xff.split(',').next().map(str::trim) {
                if let Ok(parsed) = first.parse::<IpAddr>() {
                    return parsed;
                }
            }
        }
        peer_ip
    }

    fn ip_matches_list(ip: IpAddr, list: &[String]) -> bool {
        let ip_str = ip.to_string();
        for rule in list {
            let rule = rule.trim();
            if rule == ip_str {
                return true;
            }
            if let Some((prefix, bits_str)) = rule.split_once('/') {
                if let (Ok(net_ip), Ok(bits)) = (prefix.parse::<IpAddr>(), bits_str.parse::<u8>()) {
                    if ip_in_cidr(ip, net_ip, bits) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix_len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix_len == 0 {
                return true;
            }
            if prefix_len > 32 {
                return false;
            }
            let mask = u32::MAX.checked_shl(32 - prefix_len as u32).unwrap_or(0);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix_len == 0 {
                return true;
            }
            if prefix_len > 128 {
                return false;
            }
            let mask = u128::MAX.checked_shl(128 - prefix_len as u32).unwrap_or(0);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

pub fn random_hex(bytes: usize) -> String {
    let mut rng = rand::thread_rng();
    let mut out = String::with_capacity(bytes * 2);
    for _ in 0..bytes {
        let b: u8 = rng.r#gen();
        out.push_str(&format!("{:02x}", b));
    }
    out
}

pub fn random_password(len: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%-_";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ip_allowlist_cidr() {
        let mut cfg = LembaraConfig::default_with_dir(PathBuf::from("./tmp"));
        cfg.allow_ips = vec!["10.201.0.0/24".to_string(), "127.0.0.1".to_string()];
        assert!(cfg.is_ip_allowed("10.201.0.5".parse().unwrap()));
        assert!(cfg.is_ip_allowed("127.0.0.1".parse().unwrap()));
        assert!(!cfg.is_ip_allowed("10.201.1.5".parse().unwrap()));
        assert!(!cfg.is_ip_allowed("150.109.5.194".parse().unwrap()));
    }

    #[test]
    fn test_vault_key_separation_and_fallback() {
        let mut cfg = LembaraConfig::default_with_dir(PathBuf::from("./tmp"));
        assert!(!cfg.vault_key.is_empty());
        assert_ne!(cfg.vault_key, cfg.jwt_secret);
        assert_eq!(cfg.effective_vault_key(), cfg.vault_key);

        // Legacy config without vault_key falls back to jwt_secret
        cfg.vault_key = String::new();
        assert_eq!(cfg.effective_vault_key(), cfg.jwt_secret);
    }

    #[test]
    fn test_trusted_proxies_anti_spoofing() {
        let mut cfg = LembaraConfig::default_with_dir(PathBuf::from("./tmp_test"));
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(cfg.effective_client_ip(peer, Some("203.0.113.99")), peer);

        cfg.trusted_proxies = vec!["127.0.0.1".to_string()];
        assert_eq!(
            cfg.effective_client_ip(peer, Some("203.0.113.99, 10.0.0.1")),
            "203.0.113.99".parse::<IpAddr>().unwrap()
        );
        let attacker: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(cfg.effective_client_ip(attacker, Some("10.0.0.1")), attacker);
    }
}
