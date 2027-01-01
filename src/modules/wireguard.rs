use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::fs;
use std::path::Path;
#[cfg(target_os = "linux")]
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct WgPeer {
    pub public_key: String,
    pub endpoint: String,
    pub allowed_ips: String,
    pub latest_handshake: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WgInterface {
    pub name: String,
    pub public_key: String,
    pub listen_port: u16,
    pub peers: Vec<WgPeer>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireGuardOverview {
    pub supported: bool,
    pub interfaces: Vec<WgInterface>,
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct InitWgRequest {
    #[serde(default = "default_iface")]
    pub interface: String,
    #[serde(default = "default_subnet")]
    pub address: String,
    #[serde(default = "default_port")]
    pub listen_port: u16,
}

#[derive(Debug, Deserialize)]
pub struct AddPeerRequest {
    pub interface: String,
    pub peer_name: String,
    pub client_ip: String,
    #[allow(dead_code)]
    pub server_endpoint: String,
}

fn default_iface() -> String {
    "wg0".to_string()
}
fn default_subnet() -> String {
    "10.200.0.1/24".to_string()
}
fn default_port() -> u16 {
    51820
}

pub fn is_valid_iface(name: &str) -> bool {
    let n = name.trim();
    !n.is_empty()
        && !n.starts_with('-')
        && n.len() <= 15
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

pub async fn get_overview() -> WireGuardOverview {
    if !Path::new("/usr/bin/wg").exists() && !Path::new("/sbin/wg").exists() {
        return WireGuardOverview {
            supported: false,
            interfaces: vec![],
            message: Some("WireGuard belum terpasang. Install 'WireGuard VPN' di tab App Store.".to_string()),
        };
    }

    let out = Command::new("wg").args(["show", "all", "dump"]).output().await;
    match out {
        Ok(res) if res.status.success() => {
            let stdout = String::from_utf8_lossy(&res.stdout);
            let mut ifaces: Vec<WgInterface> = Vec::new();
            for line in stdout.lines() {
                let cols: Vec<&str> = line.split('\t').collect();
                if cols.len() == 5 {
                    // Interface line: iface, privkey, pubkey, listen_port, fwmark
                    ifaces.push(WgInterface {
                        name: cols[0].to_string(),
                        public_key: cols[2].to_string(),
                        listen_port: cols[3].parse().unwrap_or(0),
                        peers: vec![],
                    });
                } else if cols.len() >= 9 {
                    // Peer line: iface, pubkey, psk, endpoint, allowed_ips, handshake, rx, tx, keepalive
                    if let Some(iface) = ifaces.iter_mut().find(|i| i.name == cols[0]) {
                        iface.peers.push(WgPeer {
                            public_key: cols[1].to_string(),
                            endpoint: cols[3].to_string(),
                            allowed_ips: cols[4].to_string(),
                            latest_handshake: cols[5].parse().unwrap_or(0),
                            rx_bytes: cols[6].parse().unwrap_or(0),
                            tx_bytes: cols[7].parse().unwrap_or(0),
                        });
                    }
                }
            }
            WireGuardOverview {
                supported: true,
                interfaces: ifaces,
                message: None,
            }
        }
        Ok(res) => WireGuardOverview {
            supported: true,
            interfaces: vec![],
            message: Some(String::from_utf8_lossy(&res.stderr).trim().to_string()),
        },
        Err(e) => WireGuardOverview {
            supported: false,
            interfaces: vec![],
            message: Some(format!("Gagal menjalankan wg: {}", e)),
        },
    }
}

#[cfg(target_os = "linux")]
async fn gen_keypair() -> Result<(String, String), String> {
    let priv_out = Command::new("wg")
        .arg("genkey")
        .output()
        .await
        .map_err(|e| format!("Gagal wg genkey: {}", e))?;
    if !priv_out.status.success() {
        return Err("wg genkey gagal".to_string());
    }
    let priv_key = String::from_utf8_lossy(&priv_out.stdout).trim().to_string();

    let mut child = Command::new("wg")
        .arg("pubkey")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Gagal wg pubkey: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(priv_key.as_bytes()).await;
    }
    let pub_out = child.wait_with_output().await.map_err(|e| e.to_string())?;
    let pub_key = String::from_utf8_lossy(&pub_out.stdout).trim().to_string();
    Ok((priv_key, pub_key))
}

pub async fn init_interface(req: InitWgRequest) -> Result<String, String> {
    if !is_valid_iface(&req.interface) {
        return Err("Nama interface tidak valid (contoh: wg0)".to_string());
    }
    if req.listen_port == 0 {
        return Err("Port harus 1..65535".to_string());
    }

    let addr_clean = req.address.trim();
    if addr_clean.contains('\n') || addr_clean.contains('\r') || !is_valid_cidr_or_ip(addr_clean) {
        return Err("Address WireGuard tidak valid (contoh: 10.200.0.1/24)".to_string());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = req;
        return Err("WireGuard hanya tersedia di Linux".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let conf_path = format!("/etc/wireguard/{}.conf", req.interface.trim());
        if Path::new(&conf_path).exists() {
            return Err(format!("Konfigurasi {} sudah ada.", conf_path));
        }
        fs::create_dir_all("/etc/wireguard").map_err(|e| e.to_string())?;
        let (priv_key, pub_key) = gen_keypair().await?;

        let conf = format!(
            "[Interface]\nAddress = {}\nListenPort = {}\nPrivateKey = {}\nSaveConfig = false\n",
            addr_clean,
            req.listen_port,
            priv_key
        );
        fs::write(&conf_path, conf).map_err(|e| format!("Gagal menulis {}: {}", conf_path, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&conf_path, fs::Permissions::from_mode(0o600));
        }

        let _ = Command::new("sysctl").args(["-w", "net.ipv4.ip_forward=1"]).output().await;
        let up = Command::new("wg-quick")
            .args(["up", req.interface.trim()])
            .output()
            .await
            .map_err(|e| format!("Gagal wg-quick up: {}", e))?;
        if !up.status.success() {
            return Err(String::from_utf8_lossy(&up.stderr).trim().to_string());
        }
        let _ = Command::new("systemctl")
            .args(["enable", &format!("wg-quick@{}", req.interface.trim())])
            .output()
            .await;

        Ok(format!(
            "Interface {} aktif di port {} (Public Key: {})",
            req.interface.trim(),
            req.listen_port,
            pub_key
        ))
    }
}

fn is_valid_cidr_or_ip(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.contains(char::is_whitespace) {
        return false;
    }
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let Ok(ip) = ip_part.parse::<std::net::IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_part.parse::<u8>() else {
            return false;
        };
        match ip {
            std::net::IpAddr::V4(_) => prefix <= 32,
            std::net::IpAddr::V6(_) => prefix <= 128,
        }
    } else {
        s.parse::<std::net::IpAddr>().is_ok()
    }
}

pub async fn add_peer(req: AddPeerRequest) -> Result<String, String> {
    if !is_valid_iface(&req.interface) {
        return Err("Nama interface tidak valid".to_string());
    }
    let ip_clean = req.client_ip.trim();
    if !is_valid_cidr_or_ip(ip_clean) {
        return Err("Client IP tidak valid (contoh: 10.200.0.2/32)".to_string());
    }
    let allowed = if ip_clean.contains('/') {
        ip_clean.to_string()
    } else {
        format!("{}/32", ip_clean)
    };

    #[cfg(not(target_os = "linux"))]
    {
        let _ = allowed;
        return Err("WireGuard hanya tersedia di Linux".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let overview = get_overview().await;
        let iface = overview
            .interfaces
            .into_iter()
            .find(|i| i.name == req.interface.trim())
            .ok_or_else(|| format!("Interface {} tidak aktif", req.interface.trim()))?;

        let (client_priv, client_pub) = gen_keypair().await?;

        // Apply live without interrupting existing peers
        let set = Command::new("wg")
            .args([
                "set",
                req.interface.trim(),
                "peer",
                &client_pub,
                "allowed-ips",
                &allowed,
            ])
            .output()
            .await
            .map_err(|e| format!("Gagal wg set: {}", e))?;
        if !set.status.success() {
            return Err(String::from_utf8_lossy(&set.stderr).trim().to_string());
        }

        // Persist to /etc/wireguard/<iface>.conf
        let conf_path = format!("/etc/wireguard/{}.conf", req.interface.trim());
        if Path::new(&conf_path).exists() {
            let mut existing = fs::read_to_string(&conf_path).unwrap_or_default();
            let clean_name: String = req
                .peer_name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_'))
                .take(40)
                .collect();
            existing.push_str(&format!(
                "\n# Peer: {}\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\n",
                clean_name, client_pub, allowed
            ));
            let _ = fs::write(&conf_path, existing);
        }

        let endpoint = if req.server_endpoint.trim().contains(':') {
            req.server_endpoint.trim().to_string()
        } else {
            format!("{}:{}", req.server_endpoint.trim(), iface.listen_port)
        };

        let client_subnet = if let Ok(raw_conf) = fs::read_to_string(&conf_path) {
            raw_conf
                .lines()
                .find_map(|l| l.trim().strip_prefix("Address").and_then(|r| r.trim().strip_prefix('=')))
                .map(|v| v.trim().to_string())
                .unwrap_or_else(|| "10.200.0.0/24".to_string())
        } else {
            "10.200.0.0/24".to_string()
        };

        let client_conf = format!(
            "[Interface]\nPrivateKey = {client_priv}\nAddress = {allowed}\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = {server_pub}\nEndpoint = {endpoint}\nAllowedIPs = {client_subnet}\nPersistentKeepalive = 25\n",
            client_priv = client_priv,
            allowed = allowed,
            server_pub = iface.public_key,
            endpoint = endpoint,
            client_subnet = client_subnet
        );

        Ok(client_conf)
    }
}

pub async fn remove_peer(interface: &str, pubkey: &str) -> Result<String, String> {
    if !is_valid_iface(interface) || pubkey.trim().len() < 32 || pubkey.contains(char::is_whitespace) {
        return Err("Parameter interface atau public key tidak valid".to_string());
    }

    #[cfg(not(target_os = "linux"))]
    {
        return Err("WireGuard hanya tersedia di Linux".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let out = Command::new("wg")
            .args(["set", interface.trim(), "peer", pubkey.trim(), "remove"])
            .output()
            .await
            .map_err(|e| format!("Gagal menghapus peer: {}", e))?;
        if out.status.success() {
            // Also remove matching [Peer] block from /etc/wireguard/<iface>.conf so it stays removed after reboot
            let conf_path = format!("/etc/wireguard/{}.conf", interface.trim());
            if let Ok(raw) = fs::read_to_string(&conf_path) {
                let mut kept_blocks: Vec<String> = Vec::new();
                let mut current = String::new();
                for line in raw.lines() {
                    let trimmed = line.trim();
                    let starts_new = trimmed.starts_with("# Peer:")
                        || (trimmed == "[Peer]" && !current.trim().starts_with("# Peer:"));
                    if starts_new && !current.trim().is_empty() {
                        if !current.contains(pubkey.trim()) {
                            kept_blocks.push(current.trim_end().to_string());
                        }
                        current = String::new();
                    }
                    current.push_str(line);
                    current.push('\n');
                }
                if !current.trim().is_empty() && !current.contains(pubkey.trim()) {
                    kept_blocks.push(current.trim_end().to_string());
                }
                let _ = fs::write(&conf_path, format!("{}\n", kept_blocks.join("\n\n")));
            }
            let short_key: String = pubkey.chars().take(12).collect();
            Ok(format!("Peer {} dihapus permanen dari {}.", short_key, interface))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}
