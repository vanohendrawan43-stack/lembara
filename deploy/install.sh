#!/usr/bin/env bash
set -euo pipefail

# LEMBARA Installer untuk Ubuntu / Debian Server
# Jalankan sebagai root dari root folder proyek lembara: sudo bash deploy/install.sh

if [ "$(id -u)" -ne 0 ]; then
  echo "Harap jalankan sebagai root (sudo bash deploy/install.sh)"
  exit 1
fi

echo "=== [1/5] Cek toolchain Node.js & Rust ==="
if ! command -v npm >/dev/null 2>&1; then
  echo "Error: npm tidak ditemukan. Install Node.js 20+ terlebih dahulu."
  exit 1
fi
if ! command -v cargo >/dev/null 2>&1; then
  echo "Error: cargo tidak ditemukan. Install Rust (https://rustup.rs) terlebih dahulu."
  exit 1
fi

echo "=== [2/5] Build Frontend Svelte 5 ==="
(cd web && npm install && npm run build)

echo "=== [3/5] Compile Release Binary Rust ==="
cargo build --release

echo "=== [4/5] Install Binary & Systemd Service ==="
install -m 755 target/release/lembara /usr/local/bin/lembara
mkdir -p /etc/lembara /var/lib/lembara
chmod 700 /etc/lembara /var/lib/lembara
install -m 644 deploy/lembara.service /etc/systemd/system/lembara.service

echo "=== [5/5] Inisialisasi & Jalankan LEMBARA ==="
/usr/local/bin/lembara --config /etc/lembara/lembara.toml --data-dir /var/lib/lembara init

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 8443/tcp comment 'LEMBARA Panel' || true
fi

systemctl daemon-reload
systemctl enable --now lembara.service
systemctl status lembara.service --no-pager -l
echo ""
echo "Selesai! Jalankan 'sudo lembara --config /etc/lembara/lembara.toml --data-dir /var/lib/lembara info' kapan saja untuk melihat URL panel."
