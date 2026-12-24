#!/usr/bin/env bash
set -euo pipefail
# Automated PostgreSQL 16 Backup Script for Control Plane
BACKUP_DIR="${BACKUP_DIR:-./backups}"
CONTAINER="${PG_CONTAINER:-control-plane-cp-postgres-1}"
DB_USER="${POSTGRES_USER:-cp}"
DB_NAME="${POSTGRES_DB:-control_plane}"
TS="$(date +%Y%m%d_%H%M%S)"
mkdir -p "$BACKUP_DIR"
OUT="$BACKUP_DIR/control_plane_${TS}.sql.gz"
echo "[backup] Dumping $DB_NAME from $CONTAINER -> $OUT"
docker exec "$CONTAINER" pg_dump -U "$DB_USER" -d "$DB_NAME" --no-owner --format=plain | gzip -9 > "$OUT"
echo "[backup] Complete: $(du -h "$OUT" | awk '{print $1}')"
echo "[backup] REMINDER: Back up CP_MASTER_KEK separately in KMS/1Password (never store next to DB dump)."
