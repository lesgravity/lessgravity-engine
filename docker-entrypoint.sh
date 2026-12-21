#!/usr/bin/env bash
set -euo pipefail

mkdir -p "${DATA_DIR:-/data}" "${SANDBOX_ROOT:-/data/workspaces}"

MAX_HEAP_MB="${ENGINE_MAX_OLD_SPACE_MB:-192}"
exec node --max-old-space-size="${MAX_HEAP_MB}" --optimize-for-size /app/engine/dist/index.js
