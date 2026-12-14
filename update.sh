#!/usr/bin/env bash
# Update. Dua mode:
#  - Build lokal (default): build vpn-admin dan image ocserv dari kode di folder ini.
#  - Registry: jika .env berisi VPN_ADMIN_IMAGE dan OCSERV_IMAGE, image di-pull dari Docker Hub (tanpa build).
# Pakai (dari folder ocserv-sso, setelah unzip -o ocserv-sso.zip -x .env):  ./update.sh
set -euo pipefail
cd "$(dirname "$0")"
envv() { sed -n "s/^$1=//p" .env 2>/dev/null | tail -1; }
OCS_IMG="$(envv OCSERV_IMAGE)"; ADM_IMG="$(envv VPN_ADMIN_IMAGE)"
if [ -n "$OCS_IMG" ] && [ -n "$ADM_IMG" ]; then
  echo "Mode registry: pull $ADM_IMG dan $OCS_IMG"
  docker compose pull vpn-admin
  docker compose up -d vpn-admin
  docker pull "$OCS_IMG"
  docker tag "$OCS_IMG" ocserv-saml:local
else
  docker compose up -d --build vpn-admin
  docker build -t ocserv-saml:local ocserv-build
fi
if docker compose exec -T vpn-admin python -c "import app,sys; sys.exit(0 if app.load_setup().get('done') else 1)"; then
  docker compose exec -T vpn-admin python -c "import app; app.ensure_ocserv(); print('container ocserv dibuat ulang')"
else
  echo "Setup wizard belum selesai: image sudah siap, container ocserv dibuat saat wizard dijalankan."
fi
