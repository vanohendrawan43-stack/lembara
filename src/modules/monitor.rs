use crate::db::Database;
use crate::state::AppState;
use rusqlite::params;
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

// =========================================================================
// Historical Time-Series Metrics (SQLite, 0 /proc/<pid> scans, 30d pruning)
// =========================================================================

#[derive(Debug, Clone, Serialize)]
pub struct MetricSample {
    pub ts: i64,
    pub cpu_pct: f32,
    pub mem_pct: f32,
    pub load_1m: f64,
    pub disk_pct: f32,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricSummary {
    pub avg_cpu: f32,
    pub max_cpu: f32,
    pub avg_mem: f32,
    pub max_mem: f32,
    pub max_load: f64,
    pub peak_net_rx_bps: u64,
    pub peak_net_tx_bps: u64,
    pub peak_disk_read_bps: u64,
    pub peak_disk_write_bps: u64,
    pub sample_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricHistoryResponse {
    pub range: String,
    pub from_ts: i64,
    pub to_ts: i64,
    pub summary: MetricSummary,
    pub points: Vec<MetricSample>,
}

/// Sums total (rx_bytes, tx_bytes) from `/proc/net/dev`, excluding loopback `lo`.
pub fn parse_proc_net_dev(content: &str) -> (u64, u64) {
    let mut rx_total: u64 = 0;
    let mut tx_total: u64 = 0;
    for line in content.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() >= 9 {
            let rx = cols[0].parse::<u64>().unwrap_or(0);
            let tx = cols[8].parse::<u64>().unwrap_or(0);
            rx_total = rx_total.saturating_add(rx);
            tx_total = tx_total.saturating_add(tx);
        }
    }
    (rx_total, tx_total)
}

fn is_whole_block_device(dev: &str) -> bool {
    let b = dev.as_bytes();
    // sd[a-z], vd[a-z] (not sda1, vda2)
    if (dev.starts_with("sd") || dev.starts_with("vd")) && b.len() == 3 && b[2].is_ascii_lowercase() {
        return true;
    }
    // nvme[0-9]+n[0-9]+ (not nvme0n1p1)
    if let Some(rest) = dev.strip_prefix("nvme") {
        if let Some((ctrl, ns)) = rest.split_once('n') {
            return !ctrl.is_empty()
                && ctrl.chars().all(|c| c.is_ascii_digit())
                && !ns.is_empty()
                && ns.chars().all(|c| c.is_ascii_digit());
        }
    }
    // mmcblk[0-9]+ (not mmcblk0p1, mmcblk0boot0)
    if let Some(rest) = dev.strip_prefix("mmcblk") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    false
}

/// Sums total (read_bytes, write_bytes) from `/proc/diskstats` for whole block devices only.
pub fn parse_proc_diskstats(content: &str) -> (u64, u64) {
    let mut read_bytes: u64 = 0;
    let mut write_bytes: u64 = 0;
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let dev = cols[2];
        if !is_whole_block_device(dev) {
            continue;
        }
        // Field 6 (index 5): sectors read; Field 10 (index 9): sectors written (512 bytes/sector)
        let sectors_read = cols[5].parse::<u64>().unwrap_or(0);
        let sectors_written = cols[9].parse::<u64>().unwrap_or(0);
        read_bytes = read_bytes.saturating_add(sectors_read.saturating_mul(512));
        write_bytes = write_bytes.saturating_add(sectors_written.saturating_mul(512));
    }
    (read_bytes, write_bytes)
}

fn read_net_counters() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/net/dev")
            .map(|c| parse_proc_net_dev(&c))
            .unwrap_or((0, 0))
    }
    #[cfg(not(target_os = "linux"))]
    {
        (0, 0)
    }
}

fn read_disk_io_counters() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/diskstats")
            .map(|c| parse_proc_diskstats(&c))
            .unwrap_or((0, 0))
    }
    #[cfg(not(target_os = "linux"))]
    {
        (0, 0)
    }
}

pub fn insert_metric_sample(db: &Database, s: &MetricSample) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO metric_samples \
             (ts, cpu_pct, mem_pct, load_1m, disk_pct, net_rx_bps, net_tx_bps, disk_read_bps, disk_write_bps) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                s.ts,
                s.cpu_pct as f64,
                s.mem_pct as f64,
                s.load_1m,
                s.disk_pct as f64,
                s.net_rx_bps as i64,
                s.net_tx_bps as i64,
                s.disk_read_bps as i64,
                s.disk_write_bps as i64,
            ],
        )
        .map_err(|e| format!("Gagal menyimpan metric sample: {}", e))?;
        Ok(())
    })
}

pub fn prune_old_metrics(db: &Database, cutoff_ts: i64) -> Result<usize, String> {
    db.with_conn(|conn| {
        conn.execute("DELETE FROM metric_samples WHERE ts < ?1", params![cutoff_ts])
            .map_err(|e| e.to_string())
    })
}

pub fn spawn_metrics_recorder(state: AppState) {
    tokio::spawn(async move {
        // Wait 5s after startup for baseline sample
        tokio::time::sleep(Duration::from_secs(5)).await;

        let mut prev_net = read_net_counters();
        let mut prev_disk = read_disk_io_counters();
        let mut prev_instant = Instant::now();
        let mut tick: u64 = 0;

        loop {
            let st = state.clone();
            let now_instant = Instant::now();
            let elapsed_secs = now_instant.duration_since(prev_instant).as_secs().max(1);
            let cur_net = read_net_counters();
            let cur_disk = read_disk_io_counters();

            let (net_rx_bps, net_tx_bps, disk_read_bps, disk_write_bps) = if tick == 0 {
                (0, 0, 0, 0)
            } else {
                (
                    cur_net.0.saturating_sub(prev_net.0) / elapsed_secs,
                    cur_net.1.saturating_sub(prev_net.1) / elapsed_secs,
                    cur_disk.0.saturating_sub(prev_disk.0) / elapsed_secs,
                    cur_disk.1.saturating_sub(prev_disk.1) / elapsed_secs,
                )
            };

            prev_net = cur_net;
            prev_disk = cur_disk;
            prev_instant = now_instant;

            let db_clone = state.db.clone();
            let do_prune = tick > 0 && tick % 60 == 0;
            let _ = tokio::task::spawn_blocking(move || {
                let snap = collect_light_snapshot(&st);
                let mem_pct = if snap.mem_total_bytes > 0 {
                    (snap.mem_used_bytes as f64 / snap.mem_total_bytes as f64 * 100.0) as f32
                } else {
                    0.0
                };
                let disk_pct = snap
                    .disks
                    .iter()
                    .map(|d| d.usage_percent)
                    .fold(0.0_f32, f32::max);
                let sample = MetricSample {
                    ts: snap.timestamp,
                    cpu_pct: snap.cpu_usage_percent,
                    mem_pct,
                    load_1m: snap.load_avg[0],
                    disk_pct,
                    net_rx_bps,
                    net_tx_bps,
                    disk_read_bps,
                    disk_write_bps,
                };
                let _ = insert_metric_sample(&db_clone, &sample);
                if do_prune {
                    let cutoff = chrono::Utc::now().timestamp() - (30 * 86_400);
                    let _ = prune_old_metrics(&db_clone, cutoff);
                }
            })
            .await;

            tick = tick.wrapping_add(1);
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

pub fn query_metrics_history(db: &Database, range: &str) -> Result<MetricHistoryResponse, String> {
    let (norm_range, window_secs): (&str, i64) = match range.trim().to_ascii_lowercase().as_str() {
        "1h" => ("1h", 3_600),
        "6h" => ("6h", 21_600),
        "7d" => ("7d", 604_800),
        "30d" => ("30d", 2_592_000),
        _ => ("24h", 86_400),
    };
    let to_ts = chrono::Utc::now().timestamp();
    let from_ts = to_ts - window_secs;

    let raw: Vec<MetricSample> = db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT ts, cpu_pct, mem_pct, load_1m, disk_pct, net_rx_bps, net_tx_bps, disk_read_bps, disk_write_bps \
                 FROM metric_samples WHERE ts >= ?1 ORDER BY ts ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![from_ts], |r| {
                Ok(MetricSample {
                    ts: r.get(0)?,
                    cpu_pct: r.get::<_, f64>(1)? as f32,
                    mem_pct: r.get::<_, f64>(2)? as f32,
                    load_1m: r.get(3)?,
                    disk_pct: r.get::<_, f64>(4)? as f32,
                    net_rx_bps: r.get::<_, i64>(5)?.max(0) as u64,
                    net_tx_bps: r.get::<_, i64>(6)?.max(0) as u64,
                    disk_read_bps: r.get::<_, i64>(7)?.max(0) as u64,
                    disk_write_bps: r.get::<_, i64>(8)?.max(0) as u64,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    })?;

    // Compute exact summary from RAW rows before downsampling
    let sample_count = raw.len();
    let summary = if sample_count == 0 {
        MetricSummary {
            avg_cpu: 0.0,
            max_cpu: 0.0,
            avg_mem: 0.0,
            max_mem: 0.0,
            max_load: 0.0,
            peak_net_rx_bps: 0,
            peak_net_tx_bps: 0,
            peak_disk_read_bps: 0,
            peak_disk_write_bps: 0,
            sample_count: 0,
        }
    } else {
        let mut sum_cpu = 0.0_f64;
        let mut max_cpu = 0.0_f32;
        let mut sum_mem = 0.0_f64;
        let mut max_mem = 0.0_f32;
        let mut max_load = 0.0_f64;
        let mut peak_rx = 0_u64;
        let mut peak_tx = 0_u64;
        let mut peak_dr = 0_u64;
        let mut peak_dw = 0_u64;
        for s in &raw {
            sum_cpu += s.cpu_pct as f64;
            if s.cpu_pct > max_cpu { max_cpu = s.cpu_pct; }
            sum_mem += s.mem_pct as f64;
            if s.mem_pct > max_mem { max_mem = s.mem_pct; }
            if s.load_1m > max_load { max_load = s.load_1m; }
            if s.net_rx_bps > peak_rx { peak_rx = s.net_rx_bps; }
            if s.net_tx_bps > peak_tx { peak_tx = s.net_tx_bps; }
            if s.disk_read_bps > peak_dr { peak_dr = s.disk_read_bps; }
            if s.disk_write_bps > peak_dw { peak_dw = s.disk_write_bps; }
        }
        MetricSummary {
            avg_cpu: (sum_cpu / sample_count as f64) as f32,
            max_cpu,
            avg_mem: (sum_mem / sample_count as f64) as f32,
            max_mem,
            max_load,
            peak_net_rx_bps: peak_rx,
            peak_net_tx_bps: peak_tx,
            peak_disk_read_bps: peak_dr,
            peak_disk_write_bps: peak_dw,
            sample_count,
        }
    };

    // Deterministic bucket downsampling to <= 120 points
    const MAX_POINTS: usize = 120;
    let points = if raw.len() <= MAX_POINTS {
        raw
    } else {
        let bucket_size = raw.len().div_ceil(MAX_POINTS);
        raw.chunks(bucket_size)
            .map(|chunk| {
                let n = chunk.len() as f64;
                let nu = chunk.len() as u64;
                MetricSample {
                    ts: chunk[chunk.len() / 2].ts,
                    cpu_pct: (chunk.iter().map(|c| c.cpu_pct as f64).sum::<f64>() / n) as f32,
                    mem_pct: (chunk.iter().map(|c| c.mem_pct as f64).sum::<f64>() / n) as f32,
                    load_1m: chunk.iter().map(|c| c.load_1m).sum::<f64>() / n,
                    disk_pct: (chunk.iter().map(|c| c.disk_pct as f64).sum::<f64>() / n) as f32,
                    net_rx_bps: chunk.iter().map(|c| c.net_rx_bps).sum::<u64>() / nu,
                    net_tx_bps: chunk.iter().map(|c| c.net_tx_bps).sum::<u64>() / nu,
                    disk_read_bps: chunk.iter().map(|c| c.disk_read_bps).sum::<u64>() / nu,
                    disk_write_bps: chunk.iter().map(|c| c.disk_write_bps).sum::<u64>() / nu,
                }
            })
            .collect()
    };

    Ok(MetricHistoryResponse {
        range: norm_range.to_string(),
        from_ts,
        to_ts,
        summary,
        points,
    })
}

pub fn clear_metrics_history(db: &Database) -> Result<usize, String> {
    db.with_conn(|conn| {
        conn.execute("DELETE FROM metric_samples", [])
            .map_err(|e| e.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_net_dev() {
        let sample = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999999    100    0    0    0     0          0         0  8888888    100    0    0    0     0       0          0
  eth0: 1000000     50    0    0    0     0          0         0  2000000     40    0    0    0     0       0          0
   wg0:  500000     20    0    0    0     0          0         0   250000     15    0    0    0     0       0          0
";
        assert_eq!(parse_proc_net_dev(sample), (1_500_000, 2_250_000));
    }

    #[test]
    fn test_parse_proc_diskstats() {
        let sample = "\
   7       0 loop0 100 0 800 0 0 0 0 0 0 0 0
   8       0 sda 10 0 100 0 20 0 200 0 0 0 0
   8       1 sda1 10 0 100 0 20 0 200 0 0 0 0
 179       0 mmcblk0 5 0 50 0 10 0 60 0 0 0 0
 179       1 mmcblk0p1 5 0 50 0 10 0 60 0 0 0 0
 259       0 nvme0n1 1 0 10 0 2 0 20 0 0 0 0
 259       1 nvme0n1p1 1 0 10 0 2 0 20 0 0 0 0
";
        // Only sda (100,200) + mmcblk0 (50,60) + nvme0n1 (10,20) = (160, 280) sectors * 512
        assert_eq!(parse_proc_diskstats(sample), (160 * 512, 280 * 512));
    }

    #[test]
    fn test_metrics_history_summary_downsampling_and_clear() {
        let base = std::env::temp_dir().join(format!("lembara_metrics_test_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&base).unwrap();
        let db = Database::open(&base.join("metrics.db")).unwrap();

        let now = chrono::Utc::now().timestamp();
        for i in 0..240_i64 {
            let s = MetricSample {
                ts: now - (240 - i) * 60,
                cpu_pct: if i == 100 { 95.5 } else { 20.0 },
                mem_pct: if i == 50 { 88.0 } else { 40.0 },
                load_1m: if i == 100 { 3.5 } else { 0.5 },
                disk_pct: 55.0,
                net_rx_bps: if i == 120 { 5_000_000 } else { 10_000 },
                net_tx_bps: 5_000,
                disk_read_bps: 100_000,
                disk_write_bps: 200_000,
            };
            insert_metric_sample(&db, &s).unwrap();
        }

        let hist = query_metrics_history(&db, "24h").unwrap();
        assert_eq!(hist.summary.sample_count, 240);
        assert!(hist.points.len() <= 120);
        assert!((hist.summary.max_cpu - 95.5).abs() < 0.01);
        assert!((hist.summary.max_mem - 88.0).abs() < 0.01);
        assert_eq!(hist.summary.peak_net_rx_bps, 5_000_000);

        let cleared = clear_metrics_history(&db).unwrap();
        assert_eq!(cleared, 240);
        assert_eq!(query_metrics_history(&db, "24h").unwrap().summary.sample_count, 0);

        let _ = std::fs::remove_dir_all(&base);
    }
}
