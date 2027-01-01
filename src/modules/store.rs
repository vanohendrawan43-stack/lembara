#[cfg(target_os = "linux")]
use chrono::Utc;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
#[cfg(target_os = "linux")]
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct StoreApp {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub packages: Vec<String>,
    pub installed: bool,
    pub custom_managed: bool,
    pub busy_port: Option<u16>,
    pub active_service: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoreJob {
    pub id: String,
    pub app_id: String,
    pub action: String, // install | uninstall
    pub status: String, // running | ok | failed
    pub output: String,
    pub started_at: String,
    pub finished_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoreOverview {
    pub supported: bool,
    pub apps: Vec<StoreApp>,
    pub active_jobs: Vec<StoreJob>,
    pub message: Option<String>,
}

struct AppSpec {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    description: &'static str,
    packages: &'static [&'static str],
    check_bins: &'static [&'static str],
    custom_bins: &'static [&'static str],
    required_ports: &'static [u16],
    service_name: Option<&'static str>,
}

const CATALOG: &[AppSpec] = &[
    AppSpec {
        id: "nginx",
        name: "Nginx Web Server",
        category: "Web Server",
        description: "Web server & reverse proxy performa tinggi untuk website dan microservice.",
        packages: &["nginx"],
        check_bins: &["/www/server/nginx/sbin/nginx", "/usr/sbin/nginx"],
        custom_bins: &["/www/server/nginx/sbin/nginx"],
        required_ports: &[80],
        service_name: Some("nginx"),
    },
    AppSpec {
        id: "mariadb",
        name: "MariaDB Server",
        category: "Database",
        description: "Database relasional MySQL-compatible yang ringan dan stabil.",
        packages: &["mariadb-server", "mariadb-client"],
        check_bins: &["/www/server/mysql/bin/mysql", "/usr/bin/mysql", "/usr/sbin/mariadbd"],
        custom_bins: &["/www/server/mysql/bin/mysql"],
        required_ports: &[3306],
        service_name: Some("mariadb"),
    },
    AppSpec {
        id: "docker",
        name: "Docker Engine & Compose",
        category: "Container",
        description: "Container runtime + Docker Compose untuk menjalankan stack aplikasi terisolasi.",
        packages: &["docker.io", "docker-compose"],
        check_bins: &["/usr/bin/docker"],
        custom_bins: &[],
        required_ports: &[],
        service_name: Some("docker"),
    },
    AppSpec {
        id: "certbot",
        name: "Certbot (Let's Encrypt)",
        category: "SSL / TLS",
        description: "Otomatisasi penerbitan & perpanjangan sertifikat HTTPS gratis Let's Encrypt.",
        packages: &["certbot"],
        check_bins: &["/usr/bin/certbot"],
        custom_bins: &[],
        required_ports: &[],
        service_name: None,
    },
    AppSpec {
        id: "redis",
        name: "Redis Server",
        category: "Cache / DB",
        description: "In-memory key-value store untuk caching, session, dan queue.",
        packages: &["redis-server"],
        check_bins: &["/usr/bin/redis-server"],
        custom_bins: &["/www/server/redis/src/redis-server"],
        required_ports: &[6379],
        service_name: Some("redis-server"),
    },
    AppSpec {
        id: "php-fpm",
        name: "PHP & PHP-FPM",
        category: "Runtime",
        description: "Runtime PHP + PHP-FPM dengan ekstensi umum (mysql, curl, mbstring, xml, zip).",
        packages: &["php-fpm", "php-mysql", "php-curl", "php-mbstring", "php-xml", "php-zip"],
        check_bins: &["/usr/bin/php"],
        custom_bins: &["/www/server/php"],
        required_ports: &[],
        service_name: None,
    },
    AppSpec {
        id: "nodejs",
        name: "Node.js & npm",
        category: "Runtime",
        description: "JavaScript runtime & package manager untuk aplikasi Node.js / frontend build.",
        packages: &["nodejs", "npm"],
        check_bins: &["/usr/bin/node"],
        custom_bins: &[],
        required_ports: &[],
        service_name: None,
    },
    AppSpec {
        id: "fail2ban",
        name: "Fail2Ban IPS",
        category: "Security",
        description: "Proteksi otomatis anti brute-force SSH & layanan server lainnya.",
        packages: &["fail2ban"],
        check_bins: &["/usr/bin/fail2ban-client"],
        custom_bins: &[],
        required_ports: &[],
        service_name: Some("fail2ban"),
    },
    AppSpec {
        id: "wireguard",
        name: "WireGuard VPN",
        category: "Network",
        description: "VPN modern super cepat untuk mengamankan akses internal & cluster antar-VPS.",
        packages: &["wireguard", "wireguard-tools"],
        check_bins: &["/usr/bin/wg"],
        custom_bins: &[],
        required_ports: &[],
        service_name: None,
    },
];

fn jobs_store() -> &'static Arc<Mutex<HashMap<String, StoreJob>>> {
    static STORE: OnceLock<Arc<Mutex<HashMap<String, StoreJob>>>> = OnceLock::new();
    STORE.get_or_init(|| Arc::new(Mutex::new(HashMap::new())))
}

fn find_spec(id: &str) -> Option<&'static AppSpec> {
    CATALOG.iter().find(|s| s.id == id)
}

fn is_installed(spec: &AppSpec) -> bool {
    spec.check_bins.iter().any(|p| Path::new(p).exists())
}

fn is_custom_managed(spec: &AppSpec) -> bool {
    spec.custom_bins.iter().any(|p| Path::new(p).exists())
}

fn find_busy_port(ports: &[u16]) -> Option<u16> {
    for &port in ports {
        if std::net::TcpListener::bind(("0.0.0.0", port)).is_err() {
            return Some(port);
        }
    }
    None
}

async fn detect_version(spec: &AppSpec) -> Option<String> {
    if !is_installed(spec) {
        return None;
    }
    let (bin, arg) = match spec.id {
        "nginx" => (
            if Path::new("/www/server/nginx/sbin/nginx").exists() {
                "/www/server/nginx/sbin/nginx"
            } else {
                "nginx"
            },
            "-v",
        ),
        "mariadb" => ("mysql", "--version"),
        "docker" => ("docker", "--version"),
        "certbot" => ("certbot", "--version"),
        "redis" => ("redis-server", "--version"),
        "php-fpm" => ("php", "-v"),
        "nodejs" => ("node", "-v"),
        "fail2ban" => ("fail2ban-client", "--version"),
        "wireguard" => ("wg", "--version"),
        _ => return None,
    };

    let out = Command::new(bin).arg(arg).output().await.ok()?;
    let raw = if !out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stdout).to_string()
    } else {
        String::from_utf8_lossy(&out.stderr).to_string()
    };
    raw.lines()
        .next()
        .map(|l| l.trim().chars().take(64).collect())
}

pub async fn get_overview() -> StoreOverview {
    let supported = cfg!(target_os = "linux") && Path::new("/usr/bin/apt-get").exists();

    let mut apps = Vec::with_capacity(CATALOG.len());
    for spec in CATALOG {
        let installed = is_installed(spec);
        let custom_managed = is_custom_managed(spec);
        let busy_port = if !installed {
            find_busy_port(spec.required_ports)
        } else {
            None
        };
        let version = if installed {
            detect_version(spec).await
        } else {
            None
        };
        apps.push(StoreApp {
            id: spec.id.to_string(),
            name: spec.name.to_string(),
            category: spec.category.to_string(),
            description: spec.description.to_string(),
            packages: spec.packages.iter().map(|s| s.to_string()).collect(),
            installed,
            custom_managed,
            busy_port,
            active_service: spec.service_name.map(|s| s.to_string()),
            version,
        });
    }

    let active_jobs = jobs_store()
        .lock()
        .map(|m| {
            let mut list: Vec<StoreJob> = m.values().cloned().collect();
            list.sort_by(|a, b| b.started_at.cmp(&a.started_at));
            list.truncate(10);
            list
        })
        .unwrap_or_default();

    StoreOverview {
        supported,
        apps,
        active_jobs,
        message: if supported {
            None
        } else {
            Some("App Store (apt-get) hanya tersedia di Linux Ubuntu/Debian.".to_string())
        },
    }
}

pub fn get_job(job_id: &str) -> Option<StoreJob> {
    jobs_store().lock().ok()?.get(job_id).cloned()
}

pub fn start_job(app_id: &str, uninstall: bool) -> Result<StoreJob, String> {
    let spec = find_spec(app_id).ok_or_else(|| "Aplikasi tidak ditemukan di katalog App Store".to_string())?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (spec, uninstall);
        return Err("App Store hanya dapat dijalankan di server Linux Ubuntu/Debian".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        if !Path::new("/usr/bin/apt-get").exists() {
            return Err("apt-get tidak ditemukan di sistem ini".to_string());
        }

        if is_custom_managed(spec) {
            return Err(format!(
                "{} dikelola dari binary custom (/www/server/*), bukan paket apt. Operasi apt dibatalkan untuk mencegah bentrok.",
                spec.name
            ));
        }

        if !uninstall {
            if let Some(port) = find_busy_port(spec.required_ports) {
                return Err(format!(
                    "Pre-flight check gagal: port {} sudah dipakai layanan/container lain. Instalasi {} dibatalkan agar tidak bentrok.",
                    port, spec.name
                ));
            }
        }

        // Prevent concurrent apt-get locks
        {
            let map = jobs_store().lock().map_err(|_| "Lock error".to_string())?;
            if map.values().any(|j| j.status == "running") {
                return Err("Masih ada proses instalasi/uninstall lain yang sedang berjalan. Tunggu hingga selesai.".to_string());
            }
        }

        let action = if uninstall { "uninstall" } else { "install" };
        let job_id = format!("{}-{}-{}", action, spec.id, Utc::now().timestamp());
        let job = StoreJob {
            id: job_id.clone(),
            app_id: spec.id.to_string(),
            action: action.to_string(),
            status: "running".to_string(),
            output: format!(
                "[LEMBARA Store] Memulai {} {} ({})...\n",
                action,
                spec.name,
                spec.packages.join(" ")
            ),
            started_at: Utc::now().to_rfc3339(),
            finished_at: None,
        };

        if let Ok(mut map) = jobs_store().lock() {
            map.insert(job_id.clone(), job.clone());
        }

        let job_id_bg = job_id.clone();
        tokio::spawn(async move {
            let mut log = String::new();
            let result: Result<(), String> = async {
                if !uninstall {
                    log.push_str("$ apt-get update -qq\n");
                    append_job_log(&job_id_bg, "$ apt-get update -qq\n");
                    let upd = Command::new("apt-get")
                        .env("DEBIAN_FRONTEND", "noninteractive")
                        .args(["update", "-qq"])
                        .output()
                        .await
                        .map_err(|e| format!("Gagal apt-get update: {}", e))?;
                    if !upd.status.success() {
                        let err = String::from_utf8_lossy(&upd.stderr);
                        append_job_log(&job_id_bg, &err);
                        return Err(format!("apt-get update gagal: {}", err.trim()));
                    }
                }

                let mut args: Vec<&str> = if uninstall {
                    vec!["remove", "-y", "-qq"]
                } else {
                    vec!["install", "-y", "-qq"]
                };
                args.extend_from_slice(spec.packages);

                let cmd_line = format!("$ apt-get {}\n", args.join(" "));
                log.push_str(&cmd_line);
                append_job_log(&job_id_bg, &cmd_line);

                let mut child = Command::new("apt-get")
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .args(&args)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("Gagal menjalankan apt-get: {}", e))?;

                let stdout = child.stdout.take();
                let stderr = child.stderr.take();
                let jid_out = job_id_bg.clone();
                let jid_err = job_id_bg.clone();

                let t_out = tokio::spawn(async move {
                    if let Some(s) = stdout {
                        let mut lines = BufReader::new(s).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            append_job_log(&jid_out, &format!("{}\n", line));
                        }
                    }
                });
                let t_err = tokio::spawn(async move {
                    if let Some(s) = stderr {
                        let mut lines = BufReader::new(s).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            append_job_log(&jid_err, &format!("{}\n", line));
                        }
                    }
                });

                let status = child
                    .wait()
                    .await
                    .map_err(|e| format!("Gagal menunggu apt-get: {}", e))?;
                let _ = t_out.await;
                let _ = t_err.await;

                if !status.success() {
                    return Err(format!("apt-get gagal (exit {:?})", status.code()));
                }

                if !uninstall {
                    if let Some(svc) = spec.service_name {
                        append_job_log(&job_id_bg, &format!("$ systemctl enable --now {}\n", svc));
                        let _ = Command::new("systemctl")
                            .args(["enable", "--now", svc])
                            .output()
                            .await;
                    }
                }
                Ok(())
            }
            .await;

            let _ = log;
            if let Ok(mut map) = jobs_store().lock() {
                if let Some(entry) = map.get_mut(&job_id_bg) {
                    match result {
                        Ok(()) => {
                            entry.status = "ok".to_string();
                            entry.output.push_str("\n[SELESAI] Operasi berhasil.\n");
                        }
                        Err(e) => {
                            entry.status = "failed".to_string();
                            entry.output.push_str(&format!("\n[GAGAL] {}\n", e));
                        }
                    }
                    entry.finished_at = Some(Utc::now().to_rfc3339());
                }
            }
        });

        Ok(job)
    }
}

#[cfg(target_os = "linux")]
const MAX_STORE_JOB_OUTPUT_BYTES: usize = 64 * 1024;

#[cfg(target_os = "linux")]
fn append_job_log(job_id: &str, chunk: &str) {
    if let Ok(mut map) = jobs_store().lock() {
        if let Some(entry) = map.get_mut(job_id) {
            entry.output.push_str(chunk);
            if entry.output.len() > MAX_STORE_JOB_OUTPUT_BYTES {
                let mut start = entry.output.len() - MAX_STORE_JOB_OUTPUT_BYTES;
                while start < entry.output.len() && !entry.output.is_char_boundary(start) {
                    start += 1;
                }
                entry.output = format!("...[log awal dipotong]\n{}", &entry.output[start..]);
            }
        }
        // Prune old finished jobs if map exceeds 20 entries
        if map.len() > 20 {
            let mut finished_keys: Vec<(String, String)> = map
                .iter()
                .filter(|(_, j)| j.status != "running")
                .map(|(k, j)| (k.clone(), j.started_at.clone()))
                .collect();
            finished_keys.sort_by(|a, b| a.1.cmp(&b.1));
            let to_remove = map.len().saturating_sub(20);
            for (k, _) in finished_keys.into_iter().take(to_remove) {
                map.remove(&k);
            }
        }
    }
}

pub async fn run_disk_cleanup() -> Result<String, String> {
    #[cfg(not(target_os = "linux"))]
    {
        return Err("Disk Cleaner hanya tersedia di Linux Ubuntu/Debian".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let mut out_log = String::new();
        for (bin, args) in [
            ("apt-get", vec!["autoremove", "-y", "-qq"]),
            ("apt-get", vec!["clean"]),
            ("journalctl", vec!["--vacuum-time=7d"]),
        ] {
            out_log.push_str(&format!("$ {} {}\n", bin, args.join(" ")));
            if let Ok(res) = Command::new(bin)
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(&args)
                .output()
                .await
            {
                let s = String::from_utf8_lossy(&res.stdout);
                let e = String::from_utf8_lossy(&res.stderr);
                if !s.trim().is_empty() {
                    out_log.push_str(&s);
                }
                if !e.trim().is_empty() {
                    out_log.push_str(&e);
                }
            }
        }
        Ok(out_log)
    }
}
