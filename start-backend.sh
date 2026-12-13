#!/usr/bin/env bash
# =============================================================================
# start-backend.sh — Canonical way to run the Nova7/Xeltis Flask backend locally.
#
# Usage:  ./start-backend.sh
#
# What it does:
#   1. Loads environment variables from .env in the project root (never committed).
#   2. Activates the Python 3.11 virtual environment at ./venv311.
#      That venv was created from:
#        /Applications/Blender.app/Contents/Resources/4.5/python/bin/python3.11
#      and has all packages from requirements.txt installed.
#   3. Starts app.py on PORT=5001 (avoids conflict with macOS AirPlay on 5000).
#
# Prerequisites:
#   - venv311 must exist: python3.11 -m venv venv311
#   - packages must be installed: venv311/bin/pip install -r requirements.txt
#   - .env must exist with the required secrets (ANTHROPIC_API_KEY, etc.)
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

# ── 2. Activate the venv311 virtual environment ────────────────────────────
VENV_DIR="$SCRIPT_DIR/venv311"
if [[ ! -f "$VENV_DIR/bin/activate" ]]; then
    echo "[start-backend] ERROR: venv311 not found at $VENV_DIR"
    echo "  Run: /Applications/Blender.app/Contents/Resources/4.5/python/bin/python3.11 -m venv venv311"
    echo "  Then: venv311/bin/pip install -r requirements.txt"
    exit 1
fi

echo "[start-backend] Activating venv311 (Python 3.11)"
# shellcheck source=/dev/null
source "$VENV_DIR/bin/activate"

# ── 3. Start the Flask app ─────────────────────────────────────────────────
export PORT="${PORT:-5001}"
echo "[start-backend] Starting app.py on PORT=$PORT"
exec python "$SCRIPT_DIR/app.py"
