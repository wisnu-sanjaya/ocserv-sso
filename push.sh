#!/usr/bin/env bash
# Build dan push image ke Docker Hub. Jalankan di server tempat kamu membuild (sudah docker login).
# Pakai:  ./push.sh NAMA_DOCKERHUB [TAG]     (TAG default: versi GUI, mis. 2.11.3; tag latest ikut diperbarui)
set -euo pipefail
cd "$(dirname "$0")"
U="${1:-${DOCKERHUB_USER:-}}"
[ -n "$U" ] || { echo "Pakai: ./push.sh NAMA_DOCKERHUB [TAG]"; exit 1; }
TAG="${2:-$(sed -n 's/^APP_VERSION = "\(.*\)"/\1/p' vpn-admin/app.py | head -1)}"
[ -n "$TAG" ] || { echo "Versi tidak terbaca, isi TAG manual."; exit 1; }
ADMIN="$U/ocserv-sso-admin"; OCS="$U/ocserv-sso-ocserv"
docker build -t "$ADMIN:$TAG" -t "$ADMIN:latest" vpn-admin
docker build -t "$OCS:$TAG" -t "$OCS:latest" ocserv-build
for i in "$ADMIN:$TAG" "$ADMIN:latest" "$OCS:$TAG" "$OCS:latest"; do docker push "$i"; done
echo
echo "Selesai. Di server tujuan, isi .env:"
echo "  VPN_ADMIN_IMAGE=$ADMIN:$TAG"
echo "  OCSERV_IMAGE=$OCS:$TAG"
echo "lalu jalankan ./update.sh"
