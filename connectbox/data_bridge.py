"""
data_bridge.py — XELTIS Connect Box local API (Flask, port 7778).

Receives instrument readings, validates, encrypts, stores locally.
Exposes sync and device management endpoints.
"""

import os
import uuid
import logging
from datetime import datetime, timezone

from flask import Flask, request, jsonify

from local_db import LocalDB
from cloud_sync import CloudSync

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [data-bridge] %(levelname)s %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Config from environment
# ---------------------------------------------------------------------------
ENCRYPTION_KEY = os.environ.get("ENCRYPTION_KEY", "")
DEVICE_ID = os.environ.get("DEVICE_ID", "connectbox-001")
PROJECT_ID = os.environ.get("PROJECT_ID", "")
CLOUD_ENDPOINT = os.environ.get(
    "CLOUD_ENDPOINT",
    "https://nova7-backend-382117221028.us-central1.run.app",
)
SYNC_INTERVAL_SECONDS = int(os.environ.get("SYNC_INTERVAL_SECONDS", "300"))
DB_PATH = os.environ.get("DB_PATH", "/data/connectbox.db")

if not ENCRYPTION_KEY:
    raise RuntimeError("ENCRYPTION_KEY environment variable must be set.")

# ---------------------------------------------------------------------------
# Singleton DB and sync objects
# ---------------------------------------------------------------------------
db = LocalDB(db_path=DB_PATH, encryption_key=ENCRYPTION_KEY)
syncer = CloudSync(
    cloud_endpoint=CLOUD_ENDPOINT,
    device_id=DEVICE_ID,
    project_id=PROJECT_ID,
    db=db,
)

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

SENSOR_RANGES = {
    "temperature": (-80.0, 500.0),      # °C
    "pressure": (0.0, 100_000.0),       # kPa
    "humidity": (0.0, 100.0),           # %
    "ph": (0.0, 14.0),
    "conductivity": (0.0, 200_000.0),   # µS/cm
    "iron_oxide": (0.0, 1.0),           # spectral index
    "silica": (0.0, 1.0),
    "turbidity": (0.0, 10_000.0),       # NTU
    "depth": (0.0, 10_000.0),           # m
}


def validate_reading(reading: dict) -> dict:
    """
    Returns {valid: bool, errors: [], warnings: []}.
    Performs range checks based on sensor_type.
    """
    errors = []
    warnings = []

    if not reading.get("device_id"):
        errors.append("device_id is required")
    if not reading.get("sensor_type"):
        errors.append("sensor_type is required")
    if reading.get("value") is None:
        errors.append("value is required")
    if not reading.get("timestamp"):
        warnings.append("timestamp missing; server time will be used")

    sensor_type = reading.get("sensor_type", "")
    value = reading.get("value")

    if value is not None and sensor_type in SENSOR_RANGES:
        lo, hi = SENSOR_RANGES[sensor_type]
        if not (lo <= value <= hi):
            errors.append(
                f"value {value} out of valid range [{lo}, {hi}] for {sensor_type}"
            )

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/status")
def status():
    """System status: connected devices, readings count, last sync, storage."""
    stats = db.get_storage_stats()
    last_sync = db.get_last_sync()
    devices = db.get_device_registry()
    return jsonify(
        {
            "device_id": DEVICE_ID,
            "project_id": PROJECT_ID,
            "cloud_endpoint": CLOUD_ENDPOINT,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "storage": stats,
            "last_sync": last_sync,
            "connected_devices": devices,
            "status": "ok",
        }
    )


@app.post("/readings")
def post_reading():
    """Accept a reading from a local device adapter."""
    payload = request.get_json(force=True, silent=True)
    if not payload:
        return jsonify({"error": "Invalid JSON"}), 400

    # Inject defaults
    payload.setdefault("device_id", DEVICE_ID)
    payload.setdefault("project_id", PROJECT_ID)
    payload.setdefault("timestamp", datetime.now(timezone.utc).isoformat())

    validation = validate_reading(payload)
    payload["validated"] = validation["valid"]
    payload["validation"] = validation

    reading_id = db.store_reading(payload)

    # Register device
    db.upsert_device(
        device_id=payload["device_id"],
        device_type=payload.get("device_type", "unknown"),
        status="active",
        calibration_date=payload.get("calibration_date"),
    )

    logger.info(
        "Reading stored: id=%s sensor=%s valid=%s",
        reading_id,
        payload.get("sensor_type"),
        validation["valid"],
    )

    return jsonify(
        {
            "accepted": validation["valid"],
            "reading_id": reading_id,
            "validation": validation,
        }
    ), 201 if validation["valid"] else 422


@app.post("/submit/manual")
def submit_manual():
    """Manually submit a field observation."""
    payload = request.get_json(force=True, silent=True)
    if not payload:
        return jsonify({"error": "Invalid JSON"}), 400

    payload.setdefault("device_id", DEVICE_ID)
    payload.setdefault("project_id", PROJECT_ID)
    payload.setdefault("sensor_type", "manual_observation")
    payload.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    payload["validated"] = True
    payload["validation"] = {"valid": True, "errors": [], "warnings": ["manual entry"]}

    reading_id = db.store_reading(payload)
    return jsonify({"accepted": True, "reading_id": reading_id}), 201


@app.get("/readings/pending")
def readings_pending():
    """Return readings not yet synced to cloud."""
    limit = int(request.args.get("limit", 100))
    readings = db.get_pending_readings(limit=limit)
    return jsonify({"count": len(readings), "readings": readings})


@app.get("/readings/synced")
def readings_synced():
    """Return count of synced readings."""
    count = db.get_synced_count()
    return jsonify({"synced_count": count})


@app.post("/sync/trigger")
def sync_trigger():
    """Manually trigger a cloud sync."""
    result = syncer.sync()
    return jsonify(result), 200 if result["success"] else 503


@app.get("/devices")
def list_devices():
    """List locally registered devices."""
    devices = db.get_device_registry()
    return jsonify({"devices": devices, "count": len(devices)})


@app.post("/workflow/checkpoint")
def workflow_checkpoint():
    """Record a workflow checkpoint locally."""
    payload = request.get_json(force=True, silent=True)
    if not payload:
        return jsonify({"error": "Invalid JSON"}), 400

    payload.setdefault("project_id", PROJECT_ID)
    payload.setdefault("timestamp", datetime.now(timezone.utc).isoformat())

    if not payload.get("stage"):
        return jsonify({"error": "stage is required"}), 400

    cp_id = db.store_checkpoint(payload)
    return jsonify({"checkpoint_id": cp_id, "stored": True}), 201


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    logger.info("XELTIS Connect Box data-bridge starting on port 7778")
    logger.info("Device: %s | Project: %s", DEVICE_ID, PROJECT_ID)
    app.run(host="0.0.0.0", port=7778, debug=False)
