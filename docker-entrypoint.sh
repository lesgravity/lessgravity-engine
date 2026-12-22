#!/usr/bin/env bash
set -euo pipefail

mkdir -p "${DATA_DIR:-/data}" "${SANDBOX_ROOT:-/data/workspaces}"

# Generous V8 old-space ceiling (768 MB default; V8 does not pre-allocate, so idle RSS stays ~140 MB
# for Raspberry Pi 4 4GB while large 15K+ message sessions and imports never hit Fatal V8 OOM).
MAX_HEAP_MB="${ENGINE_MAX_OLD_SPACE_MB:-768}"
exec node --max-old-space-size="${MAX_HEAP_MB}" /app/engine/dist/index.js
