use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct ContainerItem {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
    pub firewall_bypass_warning: bool,
    pub cpu_perc: Option<String>,
    pub mem_usage: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DockerOverview {
    pub supported: bool,
    pub containers: Vec<ContainerItem>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImageItem {
    pub id: String,
    pub repository: String,
    pub tag: String,
    pub size: String,
    pub created: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StackItem {
    pub name: String,
    pub path: String,
    pub yaml: String,
    pub modified: String,
}

#[derive(Debug, Deserialize)]
pub struct DeployStackRequest {
    pub name: String,
    pub yaml: String,
    #[serde(default = "default_true")]
    pub up: bool,
}

fn default_true() -> bool {
    true
}

pub fn is_valid_container_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('-')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

pub fn is_valid_stack_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn has_public_port_binding(ports: &str) -> bool {
    ports.contains("0.0.0.0:") || ports.contains(":::") || ports.contains("[::]:")
}

async fn fetch_stats_map() -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    let Ok(out) = Command::new("docker")
        .args(["stats", "--no-stream", "--format", "{{json .}}"])
        .output()
        .await
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
            let name = v["Name"].as_str().unwrap_or("").to_string();
            let cpu = v["CPUPerc"].as_str().unwrap_or("-").to_string();
            let mem = v["MemUsage"].as_str().unwrap_or("-").to_string();
            if !name.is_empty() {
                map.insert(name, (cpu, mem));
            }
        }
    }
    map
}

pub async fn list_containers() -> DockerOverview {
    let output = Command::new("docker")
        .args(["ps", "-a", "--format", "{{json .}}"])
        .output()
        .await;

    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut containers = Vec::new();
            let mut has_running = false;
            for line in stdout.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    let ports = v["Ports"].as_str().unwrap_or("").to_string();
                    let state = v["State"].as_str().unwrap_or("").to_string();
                    if state == "running" {
                        has_running = true;
                    }
                    containers.push(ContainerItem {
                        id: v["ID"].as_str().unwrap_or("").to_string(),
                        name: v["Names"].as_str().unwrap_or("").to_string(),
                        image: v["Image"].as_str().unwrap_or("").to_string(),
                        state,
                        status: v["Status"].as_str().unwrap_or("").to_string(),
                        firewall_bypass_warning: has_public_port_binding(&ports),
                        ports,
                        cpu_perc: None,
                        mem_usage: None,
                    });
                }
            }

            if has_running {
                let stats = fetch_stats_map().await;
                for c in &mut containers {
                    if let Some((cpu, mem)) = stats.get(&c.name) {
                        c.cpu_perc = Some(cpu.clone());
                        c.mem_usage = Some(mem.clone());
                    }
                }
            }

            DockerOverview {
                supported: true,
                containers,
                message: None,
            }
        }
        Ok(out) => DockerOverview {
            supported: false,
            containers: vec![],
            message: Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
        },
        Err(e) => DockerOverview {
            supported: false,
            containers: vec![],
            message: Some(format!("Docker tidak tersedia atau daemon belum jalan: {}", e)),
        },
    }
}

pub async fn list_images() -> Result<Vec<ImageItem>, String> {
    let out = Command::new("docker")
        .args(["images", "--format", "{{json .}}"])
        .output()
        .await
        .map_err(|e| format!("Docker tidak tersedia: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let mut list = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
            list.push(ImageItem {
                id: v["ID"].as_str().unwrap_or("").to_string(),
                repository: v["Repository"].as_str().unwrap_or("").to_string(),
                tag: v["Tag"].as_str().unwrap_or("").to_string(),
                size: v["Size"].as_str().unwrap_or("").to_string(),
                created: v["CreatedSince"].as_str().unwrap_or("").to_string(),
            });
        }
    }
    Ok(list)
}

pub async fn prune_system() -> Result<String, String> {
    let out = Command::new("docker")
        .args(["system", "prune", "-f"])
        .output()
        .await
        .map_err(|e| format!("Gagal menjalankan docker prune: {}", e))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub async fn control_container(id: &str, action: &str) -> Result<String, String> {
    if !is_valid_container_id(id) {
        return Err("Container ID/nama tidak valid".to_string());
    }
    let cmd = match action {
        "start" | "stop" | "restart" => action,
        _ => return Err("Aksi Docker tidak valid".to_string()),
    };

    let out = Command::new("docker")
        .args([cmd, id])
        .output()
        .await
        .map_err(|e| format!("Gagal menjalankan docker: {}", e))?;

    if out.status.success() {
        Ok(format!("Container {} berhasil di-{}", id, cmd))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub async fn container_logs(id: &str, lines: usize) -> Result<String, String> {
    if !is_valid_container_id(id) {
        return Err("Container ID/nama tidak valid".to_string());
    }
    let tail = lines.clamp(10, 500).to_string();
    let out = Command::new("docker")
        .args(["logs", "--tail", &tail, id])
        .output()
        .await
        .map_err(|e| format!("Gagal menjalankan docker logs: {}", e))?;

    if out.status.success() {
        let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
        let err = String::from_utf8_lossy(&out.stderr);
        if !err.is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(&err);
        }
        Ok(combined)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn stacks_root(data_dir: &Path) -> PathBuf {
    data_dir.join("stacks")
}

pub fn list_stacks(data_dir: &Path) -> Vec<StackItem> {
    let root = stacks_root(data_dir);
    let Ok(rd) = fs::read_dir(&root) else {
        return vec![];
    };
    let mut stacks = Vec::new();
    for entry in rd.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let compose_file = dir.join("docker-compose.yml");
        if !compose_file.is_file() {
            continue;
        }
        let Ok(yaml) = fs::read_to_string(&compose_file) else {
            continue;
        };
        let modified = fs::metadata(&compose_file)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(|t| {
                let dt: DateTime<Utc> = t.into();
                dt.format("%Y-%m-%d %H:%M:%S").to_string()
            })
            .unwrap_or_else(|| "-".to_string());

        stacks.push(StackItem {
            name: entry.file_name().to_string_lossy().to_string(),
            path: compose_file.to_string_lossy().to_string(),
            yaml,
            modified,
        });
    }
    stacks.sort_by(|a, b| a.name.cmp(&b.name));
    stacks
}

async fn run_compose(dir: &Path, sub_args: &[&str]) -> Result<String, String> {
    // Prefer `docker compose` (v2 plugin), fallback to `docker-compose` (v1)
    let mut v2_args = vec!["compose"];
    v2_args.extend_from_slice(sub_args);
    if let Ok(out) = Command::new("docker")
        .args(&v2_args)
        .current_dir(dir)
        .output()
        .await
    {
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            return Ok(combined.trim().to_string());
        }
        // If docker compose plugin is missing, try docker-compose binary
        if !combined.contains("is not a docker command") {
            return Err(combined.trim().to_string());
        }
    }

    let out = Command::new("docker-compose")
        .args(sub_args)
        .current_dir(dir)
        .output()
        .await
        .map_err(|e| format!("docker compose / docker-compose tidak ditemukan: {}", e))?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(combined.trim().to_string())
    } else {
        Err(combined.trim().to_string())
    }
}

pub async fn deploy_stack(data_dir: &Path, req: DeployStackRequest) -> Result<String, String> {
    let name = req.name.trim();
    if !is_valid_stack_name(name) {
        return Err("Nama stack hanya boleh huruf, angka, _ atau - (maks 48 karakter)".to_string());
    }
    if req.yaml.trim().is_empty() || req.yaml.len() > 256 * 1024 {
        return Err("Isi docker-compose.yml kosong atau melebihi 256 KB".to_string());
    }
    let dir = stacks_root(data_dir).join(name);
    fs::create_dir_all(&dir).map_err(|e| format!("Gagal membuat folder stack: {}", e))?;
    let file = dir.join("docker-compose.yml");
    fs::write(&file, &req.yaml).map_err(|e| format!("Gagal menulis docker-compose.yml: {}", e))?;

    if req.up {
        run_compose(&dir, &["up", "-d", "--remove-orphans"]).await
    } else {
        Ok(format!("Stack '{}' disimpan di {}", name, file.display()))
    }
}

pub async fn down_stack(data_dir: &Path, name: &str) -> Result<String, String> {
    if !is_valid_stack_name(name) {
        return Err("Nama stack tidak valid".to_string());
    }
    let dir = stacks_root(data_dir).join(name);
    if !dir.is_dir() {
        return Err("Stack tidak ditemukan".to_string());
    }
    run_compose(&dir, &["down"]).await
}

pub async fn delete_stack(data_dir: &Path, name: &str) -> Result<(), String> {
    if !is_valid_stack_name(name) {
        return Err("Nama stack tidak valid".to_string());
    }
    let dir = stacks_root(data_dir).join(name);
    if !dir.is_dir() {
        return Err("Stack tidak ditemukan".to_string());
    }
    let _ = run_compose(&dir, &["down"]).await;
    fs::remove_dir_all(&dir).map_err(|e| format!("Gagal menghapus folder stack: {}", e))
}
