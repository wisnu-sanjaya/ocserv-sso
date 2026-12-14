#!/usr/bin/env bash
# Install Keycloak + Postgres + GUI vpn-admin. TANPA input dan TANPA edit file.
# Setelah selesai, semua setup dilakukan lewat wizard di GUI (browser).
# Pakai: sudo ./install.sh        (opsional: INSTALL_DIR=/opt/docker/ocserv-sso NPM_IP=192.168.x.x)
# Mode Docker Hub (tanpa build):  sudo REGISTRY=wisnusanjaya ./install.sh      (TAG=2.11.4 opsional, default latest)
set -euo pipefail
DIR="${INSTALL_DIR:-/opt/docker/ocserv-sso}"
SRC="$(cd "$(dirname "$0")" && pwd)"
[ "$(id -u)" -eq 0 ] || { echo "Jalankan sebagai root: sudo ./install.sh"; exit 1; }

if ! command -v docker >/dev/null 2>&1; then
  echo ">> Docker belum ada, install via script resmi get.docker.com"
  curl -fsSL https://get.docker.com | sh
fi
docker compose version >/dev/null 2>&1 || { echo "Plugin 'docker compose' tidak ditemukan."; exit 1; }

mkdir -p "$DIR/ocserv-config"
if [ "$SRC" != "$DIR" ]; then
  # Dijalankan dari folder lain: salin ke $DIR (backup dulu jika sudah ada instalasi)
  if [ -f "$DIR/docker-compose.yml" ]; then
    BK="${DIR}.bak-$(date +%F-%H%M%S)"
    echo ">> Folder $DIR sudah ada, backup ke $BK"
    cp -a "$DIR" "$BK"
  fi
  cp "$SRC/docker-compose.yml" "$SRC/backup.sh" "$SRC/update.sh" "$SRC/push.sh" "$SRC/.env.example" "$DIR/"
  rm -rf "$DIR/vpn-admin/templates" "$DIR/ocserv-build"
  mkdir -p "$DIR/vpn-admin"
  cp -r "$SRC/vpn-admin/." "$DIR/vpn-admin/"
  cp -r "$SRC/ocserv-build" "$DIR/ocserv-build"
fi
chmod +x "$DIR/backup.sh" "$DIR/update.sh" "$DIR/push.sh" 2>/dev/null || true

if [ ! -f "$DIR/.env" ]; then
  cp "$DIR/.env.example" "$DIR/.env"
  chmod 600 "$DIR/.env"
fi
rand() { head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "${1:-24}"; }
setv() { grep -q "^$1=.\+" "$DIR/.env" || sed -i "s|^$1=.*|$1=$2|" "$DIR/.env"; }
setv HOST_DIR "$DIR"
setv KC_ADMIN_PASSWORD "$(rand 24)"
setv KC_DB_PASSWORD "$(rand 24)"
setv ADMIN_SECRET_KEY "$(rand 48)"
setv SETUP_TOKEN "$(rand 12)"
[ -n "${NPM_IP:-}" ] && sed -i "s|^NPM_IP=.*|NPM_IP=$NPM_IP|" "$DIR/.env"
if [ -n "${REGISTRY:-}" ]; then
  sed -i '/^#\? \?VPN_ADMIN_IMAGE=/d;/^#\? \?OCSERV_IMAGE=/d' "$DIR/.env"
  echo "VPN_ADMIN_IMAGE=$REGISTRY/ocserv-sso-admin:${TAG:-latest}" >> "$DIR/.env"
  echo "OCSERV_IMAGE=$REGISTRY/ocserv-sso-ocserv:${TAG:-latest}" >> "$DIR/.env"
fi

set -a; . "$DIR/.env"; set +a
if [ -n "${NPM_IP:-}" ] && command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow from "$NPM_IP" to any port "${KC_PORT:-18080}" proto tcp || true
  ufw allow from "$NPM_IP" to any port "${ADMIN_PORT:-8444}" proto tcp || true
  echo ">> ufw: port ${KC_PORT:-18080} dan ${ADMIN_PORT:-8444} dibuka hanya untuk $NPM_IP"
fi

cd "$DIR"
if grep -q "^VPN_ADMIN_IMAGE=.\+" .env && grep -q "^OCSERV_IMAGE=.\+" .env; then
  echo ">> Mode registry: image dari Docker Hub, tanpa build"
  docker compose pull postgres keycloak vpn-admin
  OCS="$(sed -n 's/^OCSERV_IMAGE=//p' .env | tail -1)"
  docker pull "$OCS"
  docker tag "$OCS" ocserv-saml:local
  docker compose up -d
else
  docker compose pull postgres keycloak
  docker compose up -d --build
fi

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
echo "================ SELESAI ================"
echo "Buka GUI untuk wizard setup:  http://${IP:-IP-SERVER}:${ADMIN_PORT:-8444}"
echo "Token setup (dipakai sekali di wizard):  ${SETUP_TOKEN}"
echo
echo "Tips: buat dulu Proxy Host NPM untuk domain GUI dan domain SSO (README, bagian NPM),"
echo "lalu buka wizard lewat https domain GUI supaya password tidak lewat HTTP polos."
echo "Semua rahasia ada di $DIR/.env (chmod 600). Kamu tidak perlu mengeditnya."
