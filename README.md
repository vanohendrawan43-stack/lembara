# LEMBARA

**LEMBARA** adalah server control panel modern berbasis **Rust native** (*single binary*, ~6–11 MB RSS) dengan antarmuka **Svelte 5** ter-embed (`rust-embed`). Dirancang untuk ringan, aman secara default, dan siap produksi untuk server Linux x86_64 maupun ARM64 (Ubuntu, Debian, Armbian).

---

## Fitur Lengkap (16+ Modul Terintegrasi)

### Monitor & Observability
- **Real-Time Telemetry (WebSocket)**: Shared demand-driven broadcaster (0% CPU saat idle, refresh bertingkat CPU/RAM/Net 2s, Top Processes minimal 6s, Disk 30s) + live Open Ports & Kill PID.
- **System Log Explorer**: Inspeksi log `journalctl` / `lembara` / Nginx / syslog secara instan dengan filter kata kunci.
- **Multi-VPS Cluster Mode**: Pantau beberapa server LEMBARA sekaligus dengan enkripsi `node_token` di SQLite dan opsi **TLS Certificate SHA-256 Fingerprint Pinning**.

### Infrastruktur
- **LEMBARA App Store**: Instalasi 1-klik paket resmi (`nginx`, `mariadb`, `docker`, `certbot`, `redis`, `php-fpm`, `nodejs`, `fail2ban`, `wireguard`) dengan Pre-Flight Port Check, proteksi `Custom (/www)`, live log streaming, dan Disk Cleaner.
- **Websites & Reverse Proxy**: Buat reverse proxy Nginx dengan auto-validation `nginx -t` & auto-rollback, Vhost Editor Pro, **SSL Expiry Monitor (Let's Encrypt Certbot)**, serta **Traffic & WAF Monitor** + 1-klik Ban IP ke UFW.
- **Systemd Services & cgroups v2 Guard**: Kontrol `start`/`stop`/`restart`/`reload`, live `journalctl` log viewer, dan pembatasan `MemoryMax` & `CPUQuota` per service.
- **Docker & Compose Stacks**: Manajemen container, live stats, images, system prune, dan deploy/down/delete Docker Compose stacks.
- **LEMBARA DB Studio (Pengganti phpMyAdmin Terintegrasi)**:
  - **Vault Kredensial Terenkripsi** (`ring` ChaCha20-Poly1305 AEAD): kelola password global MariaDB root (`/root/.my.cnf`) & password per-database secara aman.
  - **DB Explorer**: Browse data (paginasi, sort, search, Insert/Edit/Delete row), Structure (kolom, index, DDL whitelist ketat, Rename/Optimize/Truncate/Drop), SQL Console, Streaming Import/Export (`.sql`/`.sql.gz`), dan Live Processlist + Kill Query.
  - **Arsip Backup**: Backup `.sql.gz`, streaming download, dan 1-klik restore.

### Operasi
- **File Manager Pro**: Browse direktori, editor teks (maks 5 MB), streaming download (`ReaderStream`), chunked atomic upload (maks 100 MB), `chmod`, compress `.tar.gz`, dan extract `.tar.gz`/`.zip` dengan proteksi **Zip/Tar Slip**, symlink escape, dan batas archive bomb (500 MB / 10.000 file).
- **Web Terminal (PTY)**: Terminal interaktif penuh berbasis `portable-pty` + `xterm.js` (khusus role `admin`).
- **Git Auto-Deploy**: Pull/build/restart otomatis + rollback ke commit sebelumnya + webhook endpoint (prioritas header `X-Webhook-Token` / `Authorization: Bearer`).
- **Native Cron Scheduler**: Penjadwalan job mandiri di dalam binary LEMBARA dengan log eksekusi dan manual trigger.

### Keamanan & Tata Kelola
- **Firewall (UFW)** & **WireGuard VPN Peer Manager**: Kelola rule port/IP, 1-klik ban, inisialisasi interface WireGuard, dan manajemen peer persisten.
- **Security Posture Audit & Native Alerting**: Skor audit keamanan otomatis + notifikasi threshold CPU/RAM/Disk via WhatsApp Gateway, Telegram, atau Generic Webhook.
- **RBAC Multi-User (`admin` / `operator` / `viewer`) & 2FA TOTP (RFC 6238)**: Password Argon2id, HttpOnly + SameSite=Strict JWT cookie, login rate limiter (5x gagal → ban 15 menit), dan verifikasi TOTP berbasis `ring::hmac`.
- **Immutable Audit Log & Panel Export/Import JSON**: Seluruh aksi tercatat di SQLite (WAL mode + auto-checkpoint tiap 6 jam). Export panel secara default meredaksi seluruh secret (kecuali `?include_secrets=true`).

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
