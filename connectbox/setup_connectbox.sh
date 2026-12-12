#!/bin/bash
# XELTIS Connect Box — one-command setup
# Generates ENCRYPTION_KEY, writes .env, pulls images, starts all services.
set -e

echo "=== XELTIS Connect Box Setup ==="
echo ""

# Check dependencies
command -v docker >/dev/null 2>&1 || { echo "ERROR: Docker is not installed or not in PATH."; exit 1; }
command -v docker-compose >/dev/null 2>&1 || { echo "ERROR: docker-compose is not installed."; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required to generate the encryption key."; exit 1; }

# Generate a fresh Fernet key (AES-256-based, URL-safe base64)
echo "Generating encryption key..."
ENCRYPTION_KEY=$(python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" 2>/dev/null)
if [ -z "$ENCRYPTION_KEY" ]; then
    # Fallback: use openssl if cryptography not installed in host
    ENCRYPTION_KEY=$(python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())")
fi

DEVICE_ID="connectbox-$(hostname)-001"

# Write .env
cat > .env <<EOF
# XELTIS Connect Box — environment configuration
# Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)
# IMPORTANT: Keep this file private — it contains your encryption key.

ENCRYPTION_KEY=${ENCRYPTION_KEY}
DEVICE_ID=${DEVICE_ID}
CLOUD_ENDPOINT=https://nova7-backend-382117221028.us-central1.run.app
PROJECT_ID=

# Optional MQTT broker (leave blank to disable)
MQTT_BROKER=
MQTT_PORT=1883

# Sync interval in seconds (default: 300 = 5 minutes)
SYNC_INTERVAL_SECONDS=300
EOF

echo ".env written."
echo ""
echo "ACTION REQUIRED: Edit .env and set your PROJECT_ID before the first sync."
echo ""

# Create data directory
mkdir -p ./data

# Pull and start
echo "Starting Connect Box services..."
docker-compose pull --quiet
docker-compose up -d

echo ""
echo "=== Connect Box started ==="
echo "Local API:     http://localhost:7778/status"
echo "Device ID:     ${DEVICE_ID}"
echo "Data directory: $(pwd)/data"
echo ""
echo "To view logs:  docker-compose logs -f"
echo "To stop:       docker-compose down"
