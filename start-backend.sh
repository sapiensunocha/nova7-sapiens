#!/usr/bin/env bash
# =============================================================================
# start-backend.sh — Canonical way to run the Nova7/Xeltis Flask backend locally.
#
# Usage:  ./start-backend.sh
#
# Venv preference order (most to least preferred):
#   1. venv312 — Python 3.12 from homebrew; Blender-independent (preferred)
#   2. venv311 — Python 3.11 from Blender; works if Blender is installed
#
# Prerequisites:
#   - venv312 OR venv311 must exist
#   - packages must be installed (see README)
#   - .env must exist with the required secrets
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── 1. Load environment variables ──────────────────────────────────────────
ENV_FILE="$SCRIPT_DIR/.env"
if [[ -f "$ENV_FILE" ]]; then
    echo "[start-backend] Loading environment from $ENV_FILE"
    set -o allexport
    # shellcheck source=/dev/null
    source "$ENV_FILE"
    set +o allexport
else
    echo "[start-backend] WARNING: No .env file found at $ENV_FILE — continuing without it."
fi

# ── 2. Activate the best available venv ───────────────────────────────────
if [[ -f "$SCRIPT_DIR/venv312/bin/activate" ]]; then
    echo "[start-backend] Activating venv312 (Python 3.12 — Blender-independent)"
    # shellcheck source=/dev/null
    source "$SCRIPT_DIR/venv312/bin/activate"
elif [[ -f "$SCRIPT_DIR/venv311/bin/activate" ]]; then
    echo "[start-backend] Activating venv311 (Python 3.11 — Blender-dependent fallback)"
    # shellcheck source=/dev/null
    source "$SCRIPT_DIR/venv311/bin/activate"
else
    echo "[start-backend] ERROR: Neither venv312 nor venv311 found."
    echo "  Create venv312: /opt/homebrew/bin/python3.12 -m venv venv312"
    echo "  Then: venv312/bin/pip install -r requirements.txt"
    exit 1
fi

# ── 3. Start the Flask app ─────────────────────────────────────────────────
export PORT="${PORT:-5001}"
echo "[start-backend] Starting app.py on PORT=$PORT ($(python --version))"
exec python "$SCRIPT_DIR/app.py"
