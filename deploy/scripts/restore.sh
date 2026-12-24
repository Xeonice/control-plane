#!/usr/bin/env bash
set -euo pipefail
# Restore PostgreSQL 16 Backup for Control Plane
if [ $# -lt 1 ]; then
  echo "Usage: $0 <backup_file.sql.gz>"
  exit 1
fi
BACKUP_FILE="$1"
CONTAINER="${PG_CONTAINER:-control-plane-cp-postgres-1}"
DB_USER="${POSTGRES_USER:-cp}"
DB_NAME="${POSTGRES_DB:-control_plane}"
echo "[restore] Restoring $BACKUP_FILE into $CONTAINER ($DB_NAME)..."
gunzip -c "$BACKUP_FILE" | docker exec -i "$CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -v ON_ERROR_STOP=1
echo "[restore] Done. Restart cp-server and cp-worker to clear in-memory caches."
