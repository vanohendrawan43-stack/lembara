# LEMBARA v2

**LEMBARA v2** adalah server control panel modern berbasis **Rust native** (*single binary*, ~6–11 MB RSS) dengan antarmuka **Svelte 5** ter-embed (`rust-embed`). Dirancang untuk ringan, aman secara default, dan siap produksi untuk server Linux x86_64 maupun ARM64 (Ubuntu, Debian, Armbian) — melampaui fitur Pro aaPanel tanpa lisensi berbayar.

---

## Fitur Lengkap LEMBARA v2 (Fase A – D)

### Monitor & Observability
- **Real-Time Telemetry (WebSocket) & Historical Monitoring (1j / 6j / 24j / 7h / 30h)**: Shared demand-driven broadcaster (0% CPU saat idle) + recorder time-series SQLite ultra-ringan (CPU, RAM, Load, Net I/O, Disk I/O, retensi 30 hari, server-side downsampling 120 titik, grafik pure SVG).
- **System Log Explorer**: Inspeksi log `journalctl` / `lembara` / Nginx / syslog secara instan dengan filter kata kunci.
- **Multi-VPS Cluster & Remote Control**: Pantau & **kontrol langsung Systemd Services + Docker Containers** di beberapa server LEMBARA dari 1 Master dengan enkripsi `node_token` dan **TLS Certificate SHA-256 Fingerprint Pinning**.
- **Global Task Queue Drawer**: Pantau progres & log background task (Cloud Upload, instalasi ekstensi PHP, dll.) secara real-time dari topbar.

### Infrastruktur & Runtime
- **LEMBARA App Store, Config Tuner & Multi-PHP Manager**:
  - Instalasi 1-klik paket resmi (`nginx`, `mariadb`, `docker`, `certbot`, `redis`, `php-fpm`, `nodejs`, `fail2ban`, `wireguard`) dengan Pre-Flight Port Check & Disk Cleaner.
  - **App Config Tuner**: tuning in-place `nginx.conf`, MariaDB (`99-lembara-tuning.cnf`), dan `redis.conf` lengkap dengan **Auto-Preset RAM (`1GB` / `2GB` / `4GB` / `8GB`)** & auto-rollback.
  - **Multi-PHP Manager**: deteksi banyak versi PHP-FPM, 1-klik install ekstensi via Task Queue, editor `php.ini`, dan kontrol service PHP-FPM.
- **Website Manager Pro**: Wizard 4 tipe (**Reverse Proxy Node/Go/Rust + multi-upstream load balancing**, **SPA**, **Static**, **PHP-FPM**), modal Settings 5-tab (Force HTTPS, `{SHA}` Basic Auth, URL Rewrite Presets, Redirect 301/302, Anti-Hotlink, Per-Site Access/Error Logs, Raw Config **CodeMirror 6**), serta SSL Certbot & Traffic Monitor.
- **Systemd App / Daemon Wizard (Pengganti PM2 & Supervisor)**: Buat, edit, dan kelola unit `lembara-app-<slug>.service` untuk Node.js / Go / Rust / Python dengan env vars & cgroups v2 (`MemoryMax`, `CPUQuota`).
- **Docker, Compose Stacks & 1-Click App Catalog**: Manajemen container, live stats, deteksi bypass UFW, editor Compose YAML (**CodeMirror 6**), serta **8 template 1-Klik siap produksi** (Uptime Kuma, n8n, MinIO S3, Gitea, Redis 7, PostgreSQL+Adminer, WordPress, Umami) yang seluruhnya terikat aman ke `127.0.0.1`.
- **LEMBARA DB Studio Multi-Engine + Off-Site Cloud Backup (S3/R2/MinIO)**:
  - **MariaDB / MySQL**: Vault Kredensial (`ring` ChaCha20-Poly1305 AEAD), DB Explorer pengganti phpMyAdmin (Browse, Structure/DDL, SQL Console, Import/Export, Processlist), Arsip Backup streaming.
  - **PostgreSQL Manager**: Overview DB & roles, create/drop DB, streaming `pg_dump` `.sql.gz`, dan SQL Console (**CodeMirror 6**).
  - **Redis Key Explorer**: Client TCP RESP native (0 crate eksternal), support port lokal custom, `SCAN` keys + `TYPE`/`TTL`, inspeksi String/List/Set/Hash/ZSet, hapus key, dan `FLUSHDB`.
  - **Off-Site Cloud Backup (S3 / Cloudflare R2 / MinIO)**: Implementasi AWS Signature V4 native (`ring` + streaming `UNSIGNED-PAYLOAD`), upload 1-klik via Task Queue, hapus objek remote, dan auto-upload + rotasi otomatis dari Cron.

### Operasi & UX Beyond aaPanel
- **File Manager Pro + Multi-Tab IDE (CodeMirror 6)**: Breadcrumb, drag & drop upload, Recycle Bin (Trash + Restore), Copy/Cut/Paste/Batch Compress/Rename/Dir-Size, Search nama & isi file, Remote URL Download anti-SSRF, safe inline preview (Gambar & PDF), dan proteksi **Zip/Tar Slip**.
- **Floating Bottom Terminal Drawer + Web Terminal (PTY)**: Terminal interaktif `xterm.js` + `portable-pty` yang bisa dibuka kapan saja dari topbar (Normal `320px` / Lebar `60vh`).
- **Super Command Palette (`Ctrl+K`) & Light/Dark Theme Switcher**: Lompat instan ke modul, domain, database, container, atau cluster node + toggle tema Terang/Gelap persisten.
- **Git Auto-Deploy** & **Cron Visual Builder (6 Native Presets)**: Jadwal visual tanpa hafal sintaks cron + preset `backup_db`, `backup_site` (dengan auto-upload S3/R2), `http_ping`, `log_rotate`, `free_cache`, dan `shell`.

### Keamanan & Tata Kelola
- **Unified Firewall & WAF Pro**: UFW Rules, **Active Nginx WAF Pro** (CC rate limit, SQLi/XSS, bad bots, sensitive paths, IP blacklist/whitelist), **Fail2Ban IPS GUI** (status jail, unban 1-klik, preset SSH+Nginx), dan **Website Tamper-Proof Anti-Deface** (`chattr +i` + whitelist folder writable).
- **WireGuard VPN Peer Manager**, **Security Posture Audit & Alerting** (WhatsApp/Telegram/Webhook), **RBAC Multi-User + 2FA TOTP (RFC 6238)**, **SFTP Chroot Account Manager**, dan **Immutable Audit Log**.

---

## Security Hardening Produksi

1. **Batasi Akses Panel via `allow_ips` (WireGuard / LAN)**:
   Edit `/etc/lembara/lembara.toml` dan aktifkan whitelist IP/CIDR agar panel tidak terbuka ke internet publik:
   ```toml
   allow_ips = ["10.200.0.0/24", "192.168.1.0/24"]
   ```
2. **Pisahkan `vault_key` dari `jwt_secret`**:
   Pastikan `vault_key` terisi nilai acak 64-hex terpisah di `lembara.toml` (otomatis dibuat pada instalasi baru). Jaga permission file konfigurasi tetap `0600`:
   ```bash
   chmod 600 /etc/lembara/lembara.toml /root/.my.cnf
   ```
3. **Kunci Direktori Source & Data**:
   ```bash
   chmod 750 /opt/lembara-src /var/lib/lembara
   ```
4. **Larangan Publish Port Docker ke `0.0.0.0`**:
   Docker mem-bypass rule UFW secara default. Selalu bind port container ke loopback (`127.0.0.1:PORT:PORT`) lalu expose melalui **Websites & Reverse Proxy (Nginx + SSL)** di LEMBARA.
5. **Aktifkan TLS Fingerprint Pinning untuk Cluster Node**:
   Saat menambahkan node baru di menu **Cluster**, masukkan SHA-256 fingerprint sertifikat TLS node target agar koneksi antar-VPS terlindungi dari MITM.
6. **Gunakan Header untuk Deploy Webhook**:
   Kirim token webhook melalui header `X-Webhook-Token: <token>` (atau `Authorization: Bearer <token>`), hindari mengirim token di URL query string `?token=`.

---

## Alur Build Hybrid (Frontend Lokal/CI + Rust di Server Target)

Karena build Svelte/Vite membutuhkan Node.js sementara binary Rust ideal dikompilasi sesuai arsitektur target (`x86_64` atau `aarch64`/Armbian):

### 1. Build Frontend di Lokal / CI
```bash
cd web
npm install
npm run build   # menghasilkan web/dist/ yang akan di-embed ke binary Rust
```

### 2. Kemas Source + `web/dist` & Transfer ke Server Target
```bash
tar -czf lembara-release.tar.gz Cargo.toml Cargo.lock src web/dist
scp lembara-release.tar.gz root@<SERVER_IP>:/tmp/
```

### 3. Compile Native di Server Linux / ARM64
```bash
mkdir -p /opt/lembara-src && tar -xzf /tmp/lembara-release.tar.gz -C /opt/lembara-src
cd /opt/lembara-src

# Untuk VPS 1 vCPU / RAM < 1 GB:
CARGO_BUILD_JOBS=1 CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 cargo build --release

# Untuk Armbian 4-core ARM64:
CARGO_BUILD_JOBS=2 CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 cargo build --release

sudo systemctl stop lembara 2>/dev/null || true
sudo cp target/release/lembara /usr/local/bin/lembara
sudo systemctl start lembara
```

### 4. Inisialisasi Awal (Instalasi Baru)
```bash
sudo lembara --config /etc/lembara/lembara.toml --data-dir /var/lib/lembara init
sudo lembara --config /etc/lembara/lembara.toml --data-dir /var/lib/lembara serve
```

---

## Pengujian Lokal
```bash
cargo test --offline
```
