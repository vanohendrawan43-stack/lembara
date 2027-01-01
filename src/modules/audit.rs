use crate::modules::{docker, firewall, monitor, systemd};
use crate::state::AppState;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub id: String,
    pub category: String,
    pub severity: String, // ok | warn | critical
    pub title: String,
    pub detail: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityAuditReport {
    pub score: u8,
    pub checked_at: String,
    pub findings: Vec<AuditFinding>,
}

pub async fn run_security_audit(state: &AppState) -> SecurityAuditReport {
    let mut findings = Vec::new();
    let mut deductions: i32 = 0;

    // 1. Panel TLS check
    if state.config.tls_enabled {
        findings.push(AuditFinding {
            id: "panel_tls".into(),
            category: "Panel".into(),
            severity: "ok".into(),
            title: "HTTPS / TLS Panel Aktif".into(),
            detail: "Komunikasi panel dienkripsi menggunakan rustls.".into(),
            recommendation: "Pertahankan TLS aktif di produksi.".into(),
        });
    } else {
        deductions += 20;
        findings.push(AuditFinding {
            id: "panel_tls".into(),
            category: "Panel".into(),
            severity: "critical".into(),
            title: "Panel Berjalan Tanpa TLS (HTTP)".into(),
            detail: "Kredensial login dapat disadap jika tidak berada di belakang HTTPS reverse proxy.".into(),
            recommendation: "Aktifkan tls_enabled = true di lembara.toml.".into(),
        });
    }

    // 2. Secret entrance path check
    let ent = state.config.normalized_entrance();
    if ent != "/" && ent.len() >= 6 {
        findings.push(AuditFinding {
            id: "panel_entrance".into(),
            category: "Panel".into(),
            severity: "ok".into(),
            title: "Secret Entrance Path Aktif".into(),
            detail: format!("Panel tersembunyi di path {} (root / mengembalikan 404).", ent),
            recommendation: "Jangan bagikan entrance path ke publik.".into(),
        });
    } else {
        deductions += 10;
        findings.push(AuditFinding {
            id: "panel_entrance".into(),
            category: "Panel".into(),
            severity: "warn".into(),
            title: "Secret Entrance Path Belum Diatur".into(),
            detail: "Panel diakses di root path '/' sehingga mudah ditemukan scanner.".into(),
            recommendation: "Set entrance_path acak di lembara.toml.".into(),
        });
    }

    // 3. IP Allowlist check (WireGuard-only recommendation)
    if !state.config.allow_ips.is_empty() {
        findings.push(AuditFinding {
            id: "panel_ip_allowlist".into(),
            category: "Network".into(),
            severity: "ok".into(),
            title: "IP Allowlist Panel Aktif".into(),
            detail: format!("Akses panel dibatasi ke: {:?}", state.config.allow_ips),
            recommendation: "Pastikan IP WireGuard / kantor selalu terdaftar.".into(),
        });
    } else {
        deductions += 10;
        findings.push(AuditFinding {
            id: "panel_ip_allowlist".into(),
            category: "Network".into(),
            severity: "warn".into(),
            title: "IP Allowlist Panel Kosong (Akses dari Semua IP)".into(),
            detail: "Panel menerima koneksi dari semua IP (masih dilindungi entrance path & rate limiter).".into(),
            recommendation: "Tambahkan allow_ips = [\"10.201.0.0/24\"] di lembara.toml untuk akses khusus WireGuard.".into(),
        });
    }

    // 4. Docker firewall bypass check
    let dock = docker::list_containers().await;
    if dock.supported {
        let exposed: Vec<String> = dock
            .containers
            .iter()
            .filter(|c| c.firewall_bypass_warning)
            .map(|c| format!("{} ({})", c.name, c.ports))
            .collect();
        if exposed.is_empty() {
            findings.push(AuditFinding {
                id: "docker_exposure".into(),
                category: "Docker".into(),
                severity: "ok".into(),
                title: "Tidak Ada Container Docker yang Mem-bypass UFW".into(),
                detail: "Semua port container terikat aman atau tidak terekspos 0.0.0.0.".into(),
                recommendation: "Selalu gunakan 127.0.0.1:PORT:PORT saat publish container internal.".into(),
            });
        } else {
            deductions += 20;
            findings.push(AuditFinding {
                id: "docker_exposure".into(),
                category: "Docker".into(),
                severity: "critical".into(),
                title: format!("{} Container Docker Mengekspos Port 0.0.0.0 (Bypass UFW)", exposed.len()),
                detail: exposed.join("; "),
                recommendation: "Ubah port mapping container menjadi 127.0.0.1:<port>:<port> agar tidak dapat diakses dari internet publik.".into(),
            });
        }
    }

    // 5. Firewall UFW status check
    let fw = firewall::get_overview().await;
    if fw.supported {
        if fw.active {
            findings.push(AuditFinding {
                id: "ufw_active".into(),
                category: "Firewall".into(),
                severity: "ok".into(),
                title: format!("Firewall UFW Aktif ({} rules)", fw.rules.len()),
                detail: "Firewall host aktif menyaring koneksi masuk.".into(),
                recommendation: "Hapus rule port lama yang sudah tidak dipakai (mis. 22/tcp jika SSH di 2626).".into(),
            });
        } else {
            deductions += 25;
            findings.push(AuditFinding {
                id: "ufw_active".into(),
                category: "Firewall".into(),
                severity: "critical".into(),
                title: "Firewall UFW Tidak Aktif".into(),
                detail: "Semua port server terbuka tanpa penyaringan UFW.".into(),
                recommendation: "Aktifkan UFW setelah memastikan port SSH & panel sudah di-ALLOW.".into(),
            });
        }
    }

    // 6. Failed systemd services check
    let svcs = systemd::list_services().await;
    if svcs.supported {
        let failed: Vec<String> = svcs
            .services
            .iter()
            .filter(|s| s.active == "failed")
            .map(|s| s.unit.clone())
            .collect();
        if failed.is_empty() {
            findings.push(AuditFinding {
                id: "systemd_health".into(),
                category: "Services".into(),
                severity: "ok".into(),
                title: "Semua Service Systemd Sehat".into(),
                detail: format!("{} service diperiksa, 0 dalam status failed.", svcs.services.len()),
                recommendation: "Pantau berkala melalui tab Services.".into(),
            });
        } else {
            deductions += 10;
            findings.push(AuditFinding {
                id: "systemd_health".into(),
                category: "Services".into(),
                severity: "warn".into(),
                title: format!("{} Service Systemd Gagal (failed)", failed.len()),
                detail: failed.join(", "),
                recommendation: "Periksa log journalctl pada tab Services untuk perbaikan.".into(),
            });
        }
    }

    // 7. Resource pressure check (RAM & Disk) — lightweight snapshot without scanning /proc/<pid> (PERF-03)
    let st = state.clone();
    if let Ok(snap) = tokio::task::spawn_blocking(move || monitor::collect_light_snapshot(&st)).await {
        let ram_pct = if snap.mem_total_bytes > 0 {
            snap.mem_used_bytes as f64 / snap.mem_total_bytes as f64 * 100.0
        } else {
            0.0
        };
        if ram_pct >= 90.0 {
            deductions += 10;
            findings.push(AuditFinding {
                id: "ram_pressure".into(),
                category: "Resource".into(),
                severity: "warn".into(),
                title: format!("Pemakaian RAM Tinggi ({:.1}%)", ram_pct),
                detail: "Server mendekati batas memori fisik dan berisiko OOM.".into(),
                recommendation: "Cek proses teratas di Overview atau atur limit memori service.".into(),
            });
        }
        let max_disk = snap
            .disks
            .iter()
            .map(|d| d.usage_percent)
            .fold(0.0_f32, f32::max);
        if max_disk >= 85.0 {
            deductions += 15;
            findings.push(AuditFinding {
                id: "disk_pressure".into(),
                category: "Resource".into(),
                severity: "critical".into(),
                title: format!("Pemakaian Disk Kritis ({:.1}%)", max_disk),
                detail: "Salah satu partisi disk terpakai lebih dari 85%.".into(),
                recommendation: "Bersihkan log lama, image Docker tak terpakai, atau backup lama.".into(),
            });
        }
    }

    let score = (100 - deductions).clamp(0, 100) as u8;
    SecurityAuditReport {
        score,
        checked_at: chrono::Utc::now().to_rfc3339(),
        findings,
    }
}
