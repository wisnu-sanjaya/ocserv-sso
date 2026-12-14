#!/usr/bin/env bash
# Backup database Keycloak + .env. Jalankan sebelum upgrade.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"
TS=$(date +%F-%H%M%S)
docker compose exec -T postgres pg_dump -U keycloak keycloak | gzip > "keycloak-db-$TS.sql.gz"
tar czf "keycloak-files-$TS.tgz" .env docker-compose.yml vpn-admin-data ocserv-config
chmod 600 "keycloak-db-$TS.sql.gz" "keycloak-files-$TS.tgz"
echo "Backup: keycloak-db-$TS.sql.gz dan keycloak-files-$TS.tgz (berisi password, simpan aman)"
