#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${REMOTE_ASSIST_PYTHON:-python3}"
exec "$PY" "$SCRIPT_DIR/server.py" "$@"
