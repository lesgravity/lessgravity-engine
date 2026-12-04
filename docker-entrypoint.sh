#!/usr/bin/env bash
set -euo pipefail

mkdir -p "${DATA_DIR:-/data}" "${SANDBOX_ROOT:-/data/workspaces}"

exec node /app/engine/dist/index.js
