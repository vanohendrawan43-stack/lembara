use crate::state::AppState;
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize)]
pub struct DiskInfo {
    pub name: String,
    pub mount_point: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub usage_percent: f32,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetInfo {
    pub interface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f32,
    pub mem_bytes: u64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemSnapshot {
    pub timestamp: i64,
    pub hostname: String,
    pub os_name: String,
    pub kernel_version: String,
    pub arch: String,
    pub uptime_secs: u64,
    pub cpu_brand: String,
    pub cpu_cores: usize,
    pub cpu_usage_percent: f32,
    pub load_avg: [f64; 3],
    pub mem_total_bytes: u64,
    pub mem_used_bytes: u64,
    pub mem_available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub disks: Vec<DiskInfo>,
    pub networks: Vec<NetInfo>,
    pub top_processes: Vec<ProcessInfo>,
}

#[derive(Default)]
pub struct TelemetryCache {
    pub disks: Vec<DiskInfo>,
    pub last_disk_refresh: Option<Instant>,
    pub top_processes: Vec<ProcessInfo>,
    pub latest: Option<Arc<SystemSnapshot>>,
}

const DISK_CACHE_TTL: Duration = Duration::from_secs(30);

fn read_disks(state: &AppState, force_refresh: bool) -> Vec<DiskInfo> {
    if !force_refresh {
        if let Ok(cache) = state.telemetry_cache.lock() {
            if let Some(ts) = cache.last_disk_refresh {
                if ts.elapsed() < DISK_CACHE_TTL && !cache.disks.is_empty() {
                    return cache.disks.clone();
                }
            }
        }
    }

    let list: Vec<DiskInfo> = {
        let mut d = state.disks.lock().expect("disks lock");
        d.refresh(true);
        d.iter()
            .filter(|disk| disk.total_space() > 0)
            .map(|disk| {
                let total = disk.total_space();
                let avail = disk.available_space();
                let used = total.saturating_sub(avail);
                let pct = if total > 0 {
                    (used as f64 / total as f64 * 100.0) as f32
                } else {
                    0.0
                };
                DiskInfo {
                    name: disk.name().to_string_lossy().to_string(),
                    mount_point: disk.mount_point().to_string_lossy().to_string(),
                    fs_type: disk.file_system().to_string_lossy().to_string(),
                    total_bytes: total,
                    available_bytes: avail,
                    used_bytes: used,
                    usage_percent: pct,
                }
            })
            .collect()
    };

    if let Ok(mut cache) = state.telemetry_cache.lock() {
        cache.disks = list.clone();
        cache.last_disk_refresh = Some(Instant::now());
    }
    list
}

fn read_networks(state: &AppState) -> Vec<NetInfo> {
    let mut n = state.networks.lock().expect("networks lock");
    n.refresh(true);
    let mut list: Vec<NetInfo> = n
        .iter()
        .map(|(iface, data)| NetInfo {
            interface: iface.clone(),
            rx_bytes: data.received(),
            tx_bytes: data.transmitted(),
            total_rx_bytes: data.total_received(),
            total_tx_bytes: data.total_transmitted(),
        })
        .collect();
    list.sort_by(|a, b| a.interface.cmp(&b.interface));
    list
}

fn collect_snapshot_tiered(
    state: &AppState,
    refresh_procs: bool,
    refresh_disks: bool,
    include_networks: bool,
) -> SystemSnapshot {
    let need_procs = refresh_procs
        || state
            .telemetry_cache
            .lock()
            .map(|c| c.top_processes.is_empty())
            .unwrap_or(true);

    let (
        cpu_brand,
        cpu_cores,
        cpu_usage_percent,
        mem_total_bytes,
        mem_used_bytes,
        mem_available_bytes,
        swap_total_bytes,
        swap_used_bytes,
        fresh_procs,
    ) = {
        let mut sys = state.sys.lock().expect("sys lock");
        sys.refresh_cpu_usage();
        sys.refresh_memory();

        let procs_opt = if need_procs {
            // Minimal ProcessRefreshKind: CPU & memory only (skips cmdline/environ/cwd/exe/disk_usage)
            let kind = ProcessRefreshKind::nothing().with_cpu().with_memory();
            sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);

            let mut procs: Vec<ProcessInfo> = sys
                .processes()
                .values()
                .map(|p| ProcessInfo {
                    pid: p.pid().as_u32(),
                    name: p.name().to_string_lossy().to_string(),
                    cpu_percent: p.cpu_usage(),
                    mem_bytes: p.memory(),
                    status: format!("{:?}", p.status()),
                })
                .collect();

            procs.sort_by(|a, b| b.mem_bytes.cmp(&a.mem_bytes));
            procs.truncate(15);
            Some(procs)
        } else {
            None
        };

        let cpus = sys.cpus();
        let cpu_brand = cpus
            .first()
            .map(|c| c.brand().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Unknown CPU".to_string());
        let cpu_cores = cpus.len();
        let cpu_usage_percent = sys.global_cpu_usage();

        let mem_total_bytes = sys.total_memory();
        let mem_used_bytes = sys.used_memory();
        let mem_available_bytes = sys.available_memory();
        let swap_total_bytes = sys.total_swap();
        let swap_used_bytes = sys.used_swap();

        (
            cpu_brand,
            cpu_cores,
            cpu_usage_percent,
            mem_total_bytes,
            mem_used_bytes,
            mem_available_bytes,
            swap_total_bytes,
            swap_used_bytes,
            procs_opt,
        )
    };

    let top_processes = if let Some(procs) = fresh_procs {
        if let Ok(mut cache) = state.telemetry_cache.lock() {
            cache.top_processes = procs.clone();
        }
        procs
    } else {
        state
            .telemetry_cache
            .lock()
            .map(|c| c.top_processes.clone())
            .unwrap_or_default()
    };

    let disks = read_disks(state, refresh_disks);
    let networks = if include_networks {
        read_networks(state)
    } else {
        vec![]
    };
    let load = System::load_average();

    SystemSnapshot {
        timestamp: chrono::Utc::now().timestamp(),
        hostname: System::host_name().unwrap_or_else(|| "unknown".to_string()),
        os_name: System::long_os_version().unwrap_or_else(|| std::env::consts::OS.to_string()),
        kernel_version: System::kernel_version().unwrap_or_else(|| "-".to_string()),
        arch: std::env::consts::ARCH.to_string(),
        uptime_secs: System::uptime(),
        cpu_brand,
        cpu_cores,
        cpu_usage_percent,
        load_avg: [load.one, load.five, load.fifteen],
        mem_total_bytes,
        mem_used_bytes,
        mem_available_bytes,
        swap_total_bytes,
        swap_used_bytes,
        disks,
        networks,
        top_processes,
    }
}

/// Full on-demand snapshot (used by `/api/system/snapshot`).
pub fn collect_snapshot(state: &AppState) -> SystemSnapshot {
    collect_snapshot_tiered(state, true, true, true)
}

/// Lightweight snapshot for `/api/node/telemetry` and `spawn_alert_monitor`:
/// refreshes CPU, memory, load average, and cached disks ONLY (zero `/proc/<pid>` scans).
pub fn collect_light_snapshot(state: &AppState) -> SystemSnapshot {
    let (
        cpu_brand,
        cpu_cores,
        cpu_usage_percent,
        mem_total_bytes,
        mem_used_bytes,
        mem_available_bytes,
        swap_total_bytes,
        swap_used_bytes,
    ) = {
        let mut sys = state.sys.lock().expect("sys lock");
        sys.refresh_cpu_usage();
        sys.refresh_memory();

        let cpus = sys.cpus();
        let cpu_brand = cpus
            .first()
            .map(|c| c.brand().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Unknown CPU".to_string());
        (
            cpu_brand,
            cpus.len(),
            sys.global_cpu_usage(),
            sys.total_memory(),
            sys.used_memory(),
            sys.available_memory(),
            sys.total_swap(),
            sys.used_swap(),
        )
    };

    let disks = read_disks(state, false);
    let load = System::load_average();

    SystemSnapshot {
        timestamp: chrono::Utc::now().timestamp(),
        hostname: System::host_name().unwrap_or_else(|| "unknown".to_string()),
        os_name: System::long_os_version().unwrap_or_else(|| std::env::consts::OS.to_string()),
        kernel_version: System::kernel_version().unwrap_or_else(|| "-".to_string()),
        arch: std::env::consts::ARCH.to_string(),
        uptime_secs: System::uptime(),
        cpu_brand,
        cpu_cores,
        cpu_usage_percent,
        load_avg: [load.one, load.five, load.fifteen],
        mem_total_bytes,
        mem_used_bytes,
        mem_available_bytes,
        swap_total_bytes,
        swap_used_bytes,
        disks,
        networks: vec![],
        top_processes: vec![],
    }
}

/// Demand-driven shared telemetry broadcaster:
/// - Sleeps with 0 CPU / 0 syscalls when `receiver_count() == 0`.
/// - When >= 1 WS client is connected, publishes 1 shared `Arc<SystemSnapshot>` every 2s:
///   * CPU / Memory / Load / Network: every tick (2s)
///   * Top Processes (minimal CPU+MEM refresh): every 3 ticks (~6s)
///   * Disks: every 15 ticks (~30s)
pub fn spawn_telemetry_broadcaster(state: AppState) {
    tokio::spawn(async move {
        let mut tick_count: u64 = 0;
        loop {
            if state.telemetry_tx.receiver_count() == 0 {
                tick_count = 0;
                state.telemetry_notify.notified().await;
                continue;
            }

            tick_count = tick_count.wrapping_add(1);
            let refresh_procs = tick_count == 1 || tick_count % 3 == 0;
            let refresh_disks = tick_count == 1 || tick_count % 15 == 0;

            let st = state.clone();
            if let Ok(snap) = tokio::task::spawn_blocking(move || {
                Arc::new(collect_snapshot_tiered(&st, refresh_procs, refresh_disks, true))
            })
            .await
            {
                if let Ok(mut cache) = state.telemetry_cache.lock() {
                    cache.latest = Some(snap.clone());
                }
                let _ = state.telemetry_tx.send(snap);
            }

            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
}

#[derive(Debug, Clone, Serialize)]
pub struct OpenPortInfo {
    pub proto: String,
    pub address: String,
    pub port: u16,
    pub public: bool,
    pub process: String,
    pub pid: String,
}

pub async fn list_open_ports() -> Vec<OpenPortInfo> {
    #[cfg(not(target_os = "linux"))]
    {
        vec![]
    }

    #[cfg(target_os = "linux")]
    {
        let Ok(out) = tokio::process::Command::new("ss")
            .args(["-tulnpH"])
            .output()
            .await
        else {
            return vec![];
        };
        if !out.status.success() {
            return vec![];
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut ports = Vec::new();
        for line in stdout.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 5 {
                continue;
            }
            let proto = cols[0].to_string();
            let local = cols[4];
            let Some((addr, port_str)) = local.rsplit_once(':') else {
                continue;
            };
            let Ok(port) = port_str.parse::<u16>() else {
                continue;
            };
            let proc_col = cols.get(6).copied().unwrap_or("");
            let process = proc_col.split('"').nth(1).unwrap_or("-").to_string();
            let pid = proc_col
                .split("pid=")
                .nth(1)
                .and_then(|s| s.split(',').next())
                .unwrap_or("-")
                .to_string();
            let public = matches!(addr, "0.0.0.0" | "*" | "[::]" | "::");
            ports.push(OpenPortInfo {
                proto,
                address: addr.to_string(),
                port,
                public,
                process,
                pid,
            });
        }
        ports.sort_by_key(|p| (p.port, p.proto.clone()));
        ports
    }
}

pub fn kill_process(state: &AppState, pid: u32) -> Result<String, String> {
    if pid <= 1 || pid == std::process::id() {
        return Err("Tidak diizinkan mematikan PID sistem atau proses LEMBARA sendiri".to_string());
    }
    let mut sys = state.sys.lock().map_err(|_| "sys lock".to_string())?;
    let target = sysinfo::Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing(),
    );
    if let Some(proc) = sys.process(target) {
        let name = proc.name().to_string_lossy().to_string();
        if proc.kill() {
            Ok(format!("Proses {} (PID {}) dihentikan.", name, pid))
        } else {
            Err(format!("Gagal menghentikan PID {}", pid))
        }
    } else {
        Err(format!("PID {} tidak ditemukan", pid))
    }
}
