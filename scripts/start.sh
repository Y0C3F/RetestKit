#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${1:-8095}"
echo "Starting RetestKit v1.0.0 on http://0.0.0.0:${PORT}"
uvicorn retestkit.api.main:app --host 0.0.0.0 --port "$PORT" --reload
