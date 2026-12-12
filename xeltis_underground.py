"""
Xeltis Underground Intelligence — Software simulation layer for underground mine tracking.

IMPORTANT NOTICE: All positioning, gas readings, and device tracking in this module
operate in SIMULATION MODE. Physical UWB anchors, IMU sensors, and LiDAR hardware
are NOT connected. No real underground measurements are captured by this software layer.
When UWB/IMU/LiDAR hardware drivers become available, replace POSITIONING_METHOD and
the position-submission logic accordingly.
"""

import uuid
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify

underground_app = Blueprint('underground', __name__)

# ── Simulation mode constants ─────────────────────────────────────────────────
SIMULATION_MODE = True        # Physical UWB/IMU hardware not connected
POSITIONING_METHOD = "SIMULATION"  # Options: UWB, IMU, LiDAR_SLAM, GPS_DENIED (when hardware available)

# ── Safety thresholds (ACGIH / industry standards) ───────────────────────────
GAS_THRESHOLDS = {
    "co_ppm":    25,     # ACGIH TWA for carbon monoxide
    "co2_pct":   0.5,    # CO2 percent by volume
    "ch4_pct_lel": 10,   # 10% of Lower Explosive Limit for methane
    "o2_pct_low": 19.5,  # Minimum safe oxygen level
    "h2s_ppm":   1,      # ACGIH TWA for hydrogen sulphide
}

# ── In-memory stores ──────────────────────────────────────────────────────────
_maps = {}           # project_id -> list of mine maps
_positions = {}      # device_id  -> list of position records (latest last)
_gas_readings = {}   # project_id -> list of gas readings (capped at 500)
_zones = {}          # project_id -> list of restricted zones


# ── Helpers ───────────────────────────────────────────────────────────────────

def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _point_in_polygon(x, y, polygon):
    """
    Ray-casting algorithm to test whether (x, y) lies inside a polygon.
    polygon is a list of dicts with 'x' and 'y' keys.
    """
    n = len(polygon)
    inside = False
    if n < 3:
        return False
    px, py = x, y
    j = n - 1
    for i in range(n):
        xi, yi = polygon[i]['x'], polygon[i]['y']
        xj, yj = polygon[j]['x'], polygon[j]['y']
        if ((yi > py) != (yj > py)) and (px < (xj - xi) * (py - yi) / (yj - yi) + xi):
            inside = not inside
        j = i
    return inside


def _check_gas_alerts(reading):
    """
    Evaluate a gas reading dict against GAS_THRESHOLDS.
    Returns (alert_triggered: bool, alerts: list of dicts).
    """
    alerts = []
    checks = [
        ("co_ppm",      reading.get("co_ppm", 0),      GAS_THRESHOLDS["co_ppm"],      "ppm",  "above"),
        ("co2_pct",     reading.get("co2_pct", 0),      GAS_THRESHOLDS["co2_pct"],     "%",    "above"),
        ("ch4_pct_lel", reading.get("ch4_pct_lel", 0),  GAS_THRESHOLDS["ch4_pct_lel"], "% LEL","above"),
        ("h2s_ppm",     reading.get("h2s_ppm", 0),      GAS_THRESHOLDS["h2s_ppm"],     "ppm",  "above"),
    ]
    for gas, value, threshold, unit, direction in checks:
        if value is not None and value > threshold:
            alerts.append({
                "gas":       gas,
                "value":     value,
                "threshold": threshold,
                "unit":      unit,
                "direction": direction,
            })

    # Oxygen: alert when BELOW threshold
    o2 = reading.get("o2_pct")
    if o2 is not None and o2 < GAS_THRESHOLDS["o2_pct_low"]:
        alerts.append({
            "gas":       "o2_pct",
            "value":     o2,
            "threshold": GAS_THRESHOLDS["o2_pct_low"],
            "unit":      "%",
            "direction": "below",
        })

    return bool(alerts), alerts


# ── Mine Map Endpoints ────────────────────────────────────────────────────────

@underground_app.route('/api/underground/map', methods=['POST'])
def register_map():
    """Register a mine map for a project."""
    body = request.get_json(silent=True) or {}
    project_id        = (body.get('project_id') or '').strip()
    mine_name         = (body.get('mine_name') or '').strip()
    coordinate_system = (body.get('coordinate_system') or 'local_grid').strip()
    origin            = body.get('origin') or {}
    levels            = body.get('levels') or []

    if not project_id:
        return jsonify({"error": "project_id is required"}), 400
    if not mine_name:
        return jsonify({"error": "mine_name is required"}), 400
    if coordinate_system not in ('local_grid', 'UTM'):
        return jsonify({"error": "coordinate_system must be 'local_grid' or 'UTM'"}), 400

    mine_id = str(uuid.uuid4())
    record = {
        "mine_id":           mine_id,
        "project_id":        project_id,
        "mine_name":         mine_name,
        "coordinate_system": coordinate_system,
        "origin":            origin,
        "levels":            levels,
        "registered_at":     _now_iso(),
        "simulation_mode":   SIMULATION_MODE,
    }
    _maps.setdefault(project_id, []).append(record)
    return jsonify({"mine_id": mine_id, "mine_name": mine_name, "registered_at": record["registered_at"]}), 201


@underground_app.route('/api/underground/map/<project_id>', methods=['GET'])
def get_maps(project_id):
    """Retrieve all mine maps for a project."""
    maps = _maps.get(project_id, [])
    return jsonify({
        "project_id":    project_id,
        "maps":          maps,
        "total":         len(maps),
        "simulation_mode": SIMULATION_MODE,
    })


# ── Position Endpoints ────────────────────────────────────────────────────────

@underground_app.route('/api/underground/position', methods=['POST'])
def submit_position():
    """
    Submit a position update for a device.
    Always marked as SIMULATED — physical UWB/IMU hardware is not connected.
    """
    body = request.get_json(silent=True) or {}
    device_id  = (body.get('device_id') or '').strip()
    project_id = (body.get('project_id') or '').strip()
    x          = body.get('x')
    y          = body.get('y')
    z          = body.get('z', 0.0)
    accuracy_m = body.get('accuracy_m')

    if not device_id:
        return jsonify({"error": "device_id is required"}), 400
    if not project_id:
        return jsonify({"error": "project_id is required"}), 400
    if x is None or y is None:
        return jsonify({"error": "x and y coordinates are required"}), 400

    position_id = str(uuid.uuid4())
    record = {
        "position_id":   position_id,
        "device_id":     device_id,
        "project_id":    project_id,
        "x":             x,
        "y":             y,
        "z":             z,
        "accuracy_m":    accuracy_m,
        "method":        "SIMULATED",
        "timestamp":     _now_iso(),
        "last_known_position": False,
        "simulation_disclaimer": (
            "Physical UWB/IMU hardware not connected. "
            "This position is simulated."
        ),
    }

    history = _positions.setdefault(device_id, [])
    # Clear last_known_position flag on previous entry
    if history:
        history[-1]['last_known_position'] = False
    record['last_known_position'] = True
    history.append(record)

    return jsonify({
        "position_id":           position_id,
        "method":                "SIMULATED",
        "simulation_disclaimer": record["simulation_disclaimer"],
        "timestamp":             record["timestamp"],
    }), 201


@underground_app.route('/api/underground/position/<device_id>', methods=['GET'])
def get_position(device_id):
    """Return the latest position for a device, plus the last known position if offline."""
    history = _positions.get(device_id, [])
    if not history:
        return jsonify({"error": "No position records found for this device"}), 404

    latest = history[-1]
    last_known = next((p for p in reversed(history) if p.get('last_known_position')), latest)

    return jsonify({
        "device_id":             device_id,
        "latest_position":       latest,
        "last_known_position":   last_known,
        "total_records":         len(history),
        "positioning_method":    "SIMULATED",
        "simulation_disclaimer": (
            "Physical UWB/IMU hardware not connected. "
            "All positions are simulated."
        ),
    })


# ── Gas Reading Endpoints ─────────────────────────────────────────────────────

@underground_app.route('/api/underground/gas', methods=['POST'])
def submit_gas():
    """Submit a gas reading; evaluate against safety thresholds."""
    body = request.get_json(silent=True) or {}
    position_id  = (body.get('position_id') or '').strip()
    project_id   = (body.get('project_id') or '').strip()
    co_ppm       = body.get('co_ppm')
    co2_pct      = body.get('co2_pct')
    ch4_pct_lel  = body.get('ch4_pct_lel')
    o2_pct       = body.get('o2_pct')
    h2s_ppm      = body.get('h2s_ppm')

    if not project_id:
        return jsonify({"error": "project_id is required"}), 400

    reading = {
        "co_ppm":      co_ppm,
        "co2_pct":     co2_pct,
        "ch4_pct_lel": ch4_pct_lel,
        "o2_pct":      o2_pct,
        "h2s_ppm":     h2s_ppm,
    }
    alert_triggered, alerts = _check_gas_alerts(reading)

    reading_id = str(uuid.uuid4())
    record = {
        "reading_id":      reading_id,
        "position_id":     position_id or None,
        "project_id":      project_id,
        "co_ppm":          co_ppm,
        "co2_pct":         co2_pct,
        "ch4_pct_lel":     ch4_pct_lel,
        "o2_pct":          o2_pct,
        "h2s_ppm":         h2s_ppm,
        "timestamp":       _now_iso(),
        "alert_triggered": alert_triggered,
        "alerts":          alerts,
        "thresholds_used": GAS_THRESHOLDS,
        "simulation_mode": SIMULATION_MODE,
    }

    readings = _gas_readings.setdefault(project_id, [])
    readings.append(record)
    if len(readings) > 500:
        _gas_readings[project_id] = readings[-500:]

    return jsonify({
        "reading_id":      reading_id,
        "alert_triggered": alert_triggered,
        "alerts":          alerts,
        "timestamp":       record["timestamp"],
    }), 201


@underground_app.route('/api/underground/gas/<project_id>', methods=['GET'])
def get_gas(project_id):
    """Return the last 100 gas readings for a project."""
    readings = _gas_readings.get(project_id, [])
    recent = readings[-100:]
    return jsonify({
        "project_id":    project_id,
        "readings":      recent,
        "total":         len(readings),
        "returned":      len(recent),
        "simulation_mode": SIMULATION_MODE,
    })


# ── Status Endpoint ───────────────────────────────────────────────────────────

@underground_app.route('/api/underground/status', methods=['GET'])
def status():
    """Return the current positioning system status and hardware connectivity."""
    return jsonify({
        "positioning_method": "SIMULATED",
        "simulation_mode":    True,
        "supported_hardware": [
            "UWB (not connected)",
            "IMU (not connected)",
            "LiDAR SLAM (not connected)",
        ],
        "integration_note": (
            "Connect UWB anchors and configure hardware drivers to enable "
            "real positioning. Set POSITIONING_METHOD to 'UWB', 'IMU', "
            "'LiDAR_SLAM', or 'GPS_DENIED' once hardware is active."
        ),
        "gas_thresholds": GAS_THRESHOLDS,
        "ledger_note": (
            "Gas readings and position records are stored in-memory. "
            "Integrate with a persistent database for production use."
        ),
    })


# ── Restricted Zone Endpoints ─────────────────────────────────────────────────

@underground_app.route('/api/underground/zone', methods=['POST'])
def register_zone():
    """Register a restricted zone (polygon) for a project."""
    body = request.get_json(silent=True) or {}
    project_id = (body.get('project_id') or '').strip()
    zone_id    = (body.get('zone_id') or str(uuid.uuid4())).strip()
    name       = (body.get('name') or '').strip()
    reason     = (body.get('reason') or '').strip()
    polygon    = body.get('polygon') or []

    if not project_id:
        return jsonify({"error": "project_id is required"}), 400
    if not name:
        return jsonify({"error": "name is required"}), 400
    if len(polygon) < 3:
        return jsonify({"error": "polygon must have at least 3 vertices (list of {x, y})"}), 400

    zone = {
        "zone_id":    zone_id,
        "project_id": project_id,
        "name":       name,
        "reason":     reason,
        "polygon":    polygon,
        "created_at": _now_iso(),
    }
    _zones.setdefault(project_id, []).append(zone)
    return jsonify({"zone_id": zone_id, "name": name, "created_at": zone["created_at"]}), 201


@underground_app.route('/api/underground/zone-check', methods=['GET'])
def zone_check():
    """
    Check whether a position (x, y) falls inside any restricted zone for a project.
    Query params: x, y, project_id
    """
    project_id = (request.args.get('project_id') or '').strip()
    try:
        x = float(request.args.get('x', ''))
        y = float(request.args.get('y', ''))
    except (TypeError, ValueError):
        return jsonify({"error": "x and y must be numeric query parameters"}), 400

    if not project_id:
        return jsonify({"error": "project_id is required"}), 400

    zones = _zones.get(project_id, [])
    matched = []
    for zone in zones:
        if _point_in_polygon(x, y, zone['polygon']):
            matched.append({
                "zone_id": zone['zone_id'],
                "name":    zone['name'],
                "reason":  zone['reason'],
            })

    return jsonify({
        "x":                x,
        "y":                y,
        "project_id":       project_id,
        "inside_restricted": bool(matched),
        "zones":            matched,
        "simulation_mode":  SIMULATION_MODE,
    })
