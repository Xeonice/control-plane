#!/usr/bin/env bash
set -euo pipefail
# Air-gapped / Private-Cloud Offline Bundle Builder
OUT_DIR="${OUT_DIR:-./dist-offline}"
mkdir -p "$OUT_DIR"
echo "[offline-pack] Building control-plane:latest image..."
docker build -t control-plane:latest "$(cd "$(dirname "$0")/../.." && pwd)"
echo "[offline-pack] Pulling pinned runtime dependencies..."
docker pull postgres:16-alpine
docker pull redis:7-alpine
echo "[offline-pack] Exporting multi-image tarball..."
docker save control-plane:latest postgres:16-alpine redis:7-alpine | gzip -9 > "$OUT_DIR/control-plane-images.tar.gz"
cp -R "$(cd "$(dirname "$0")/.." && pwd)/docker-compose" "$OUT_DIR/"
cp -R "$(cd "$(dirname "$0")/.." && pwd)/helm" "$OUT_DIR/"
echo "[offline-pack] Bundle ready in $OUT_DIR"
