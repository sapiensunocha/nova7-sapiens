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

# ── Safety thresholds — multi-standard, multi-jurisdiction ───────────────────
# Sources: ACGIH TLVs 2024; OSHA 29 CFR 1910/1926/1053; NIOSH Pocket Guide 2024;
#          MSHA 30 CFR 57/75; Safe Work Australia WHS/HSIS; ILO; AS/NZS 60079.
# Alarm levels follow the MSHA/industry convention:
#   warning  = first alarm (increase ventilation / investigate)
#   danger   = second alarm (immediate corrective action / evacuate non-essential)
#   emergency = evacuate immediately
GAS_THRESHOLDS = {
    "co": {
        "name": "Carbon Monoxide",
        "formula": "CO",
        "acgih_twa_ppm": 25,          # ACGIH TLV-TWA 2024
        "osha_pel_ppm": 50,            # OSHA PEL 29 CFR 1910.1000
        "niosh_idlh_ppm": 1200,        # NIOSH IDLH
        "niosh_rel_ppm": 35,           # NIOSH REL-TWA
        "alarm_warning_ppm": 35,       # First alarm (OSHA PEL)
        "alarm_danger_ppm": 100,       # Second alarm (immediate action)
        "alarm_emergency_ppm": 400,    # Evacuate (1/3 IDLH per MSHA)
        "lel_pct": None,               # CO is not classified as a flammable gas at mining concentrations
        "jurisdictions": {
            "us_msha": {"action_level_ppm": 35, "reference": "30 CFR 57.5001"},
            "australia_whs": {"twa_ppm": 20, "stel_ppm": 400, "reference": "Safe Work Australia HSIS"},
            "drc_itpr": {"note": "DRC applies ILO/WHO standards as reference", "twa_ppm": 25},
            "zambia_mineral_regs": {"note": "Zambia Mines Safety Act Cap 403, adopts ILO standards", "twa_ppm": 50},
        },
        "source": "ACGIH TLVs 2024; OSHA 29 CFR 1910.1000; NIOSH Pocket Guide 2024; MSHA 30 CFR 57",
    },
    "co2": {
        "name": "Carbon Dioxide",
        "formula": "CO2",
        "acgih_twa_ppm": 5000,
        "osha_pel_ppm": 5000,
        "niosh_idlh_ppm": 40000,
        "alarm_warning_ppm": 5000,
        "alarm_danger_ppm": 15000,
        "alarm_emergency_ppm": 30000,
        "lel_pct": None,
        "jurisdictions": {
            "us_msha": {"action_level_ppm": 5000, "reference": "30 CFR 57.5005"},
            "australia_whs": {"twa_ppm": 5000, "stel_ppm": 30000, "reference": "Safe Work Australia"},
        },
        "source": "ACGIH TLVs 2024; OSHA; NIOSH Pocket Guide 2024",
    },
    "ch4": {
        "name": "Methane (Firedamp)",
        "formula": "CH4",
        "acgih_twa_ppm": None,         # Simple asphyxiant, no TLV — LEL-based control
        "lel_pct": 5.0,                # LEL = 5.0 vol% (50,000 ppm)
        "uel_pct": 15.0,               # UEL = 15.0 vol%
        "alarm_warning_pct_lel": 10,   # 10% LEL = 0.5 vol% (industry standard first alarm)
        "alarm_danger_pct_lel": 25,    # 25% LEL (second alarm, reduce ignition sources)
        "alarm_emergency_pct_lel": 50, # 50% LEL (evacuate — MSHA, Australian Mining Regs)
        "jurisdictions": {
            "us_msha": {"warning_pct_lel": 10, "evacuation_pct_lel": 50, "reference": "30 CFR 75.323"},
            "australia_whs": {"warning_pct_lel": 10, "evacuation_pct_lel": 25, "reference": "AS/NZS 60079"},
            "drc_itpr": {"note": "DRC: ILO/MHSL standards applied; 10% LEL first alarm"},
        },
        "source": "ACGIH TLVs 2024; MSHA 30 CFR 75; IEC 60079; AS/NZS 60079",
    },
    "o2": {
        "name": "Oxygen",
        "formula": "O2",
        "normal_pct": 20.9,
        "deficiency_warning_pct": 19.5,  # OSHA / ACGIH oxygen-deficient atmosphere threshold
        "deficiency_danger_pct": 18.0,   # Immediate danger, evacuate
        "deficiency_idlh_pct": 16.0,     # NIOSH IDLH equivalent
        "enrichment_warning_pct": 23.5,  # Oxygen-enriched fire hazard threshold (OSHA)
        "enrichment_danger_pct": 25.0,
        # Named alarm keys required by XELTIS gas alarm interface (map to deficiency levels)
        "alarm_warning_pct": 19.5,       # same as deficiency_warning_pct
        "alarm_danger_pct": 18.0,        # same as deficiency_danger_pct
        "alarm_emergency_pct": 16.0,     # same as deficiency_idlh_pct
        "jurisdictions": {
            "us_osha": {"deficiency_pct": 19.5, "reference": "29 CFR 1910.146"},
            "us_msha": {"deficiency_pct": 19.5, "reference": "30 CFR 57.5005"},
            "australia_whs": {"deficiency_pct": 19.5, "reference": "AS 2865-2009"},
        },
        "source": "OSHA 29 CFR 1910.146; MSHA 30 CFR 57; ACGIH TLVs 2024",
    },
    "h2s": {
        "name": "Hydrogen Sulfide (Stinkdamp)",
        "formula": "H2S",
        "acgih_twa_ppm": 1,
        "acgih_stel_ppm": 5,
        "osha_ceiling_ppm": 20,       # OSHA ceiling (not 8-hr TWA)
        "niosh_idlh_ppm": 50,
        "alarm_warning_ppm": 1,       # First alarm (ACGIH TLV — 8hr exposure concern)
        "alarm_danger_ppm": 10,       # OSHA action level / olfactory paralysis threshold
        "alarm_emergency_ppm": 20,    # Evacuate (OSHA ceiling / 50% IDLH logic)
        "lel_pct": 4.3,
        "jurisdictions": {
            "us_osha": {"ceiling_ppm": 20, "reference": "29 CFR 1910.1000"},
            "us_msha": {"action_level_ppm": 1, "reference": "30 CFR 57.5005"},
            "australia_whs": {"twa_ppm": 1, "stel_ppm": 5, "reference": "Safe Work Australia HSIS"},
            "drc_itpr": {"note": "DRC: H2S extremely hazardous in mining contexts; ILO standards applied"},
        },
        "source": "ACGIH TLVs 2024; OSHA 29 CFR 1910.1000; NIOSH Pocket Guide 2024; MSHA 30 CFR 57",
    },
    "no2": {
        "name": "Nitrogen Dioxide (diesel exhaust component)",
        "formula": "NO2",
        "acgih_twa_ppm": 0.2,         # ACGIH TLV-TWA (ceiling)
        "osha_ceiling_ppm": 5,
        "niosh_idlh_ppm": 20,
        "alarm_warning_ppm": 0.5,
        "alarm_danger_ppm": 2,
        "alarm_emergency_ppm": 10,
        "source": "ACGIH TLVs 2024; NIOSH Pocket Guide 2024 — common in underground diesel operations",
    },
    "dust_respirable": {
        "name": "Respirable Dust (silica-containing)",
        "formula": "SiO2_RD",
        "unit": "mg/m³",
        "acgih_twa_mg_m3": 0.025,     # ACGIH TLV for respirable crystalline silica (quartz)
        "osha_pel_mg_m3": 0.05,       # OSHA PEL for respirable crystalline silica
        "alarm_warning_mg_m3": 0.025,
        "alarm_danger_mg_m3": 0.1,
        "source": "ACGIH TLVs 2024; OSHA 29 CFR 1910.1053; NIOSH 2002 criteria",
    },
}

# Legacy flat-key aliases for backward compatibility with existing gas reading code
# (the submit_gas endpoint uses co_ppm, co2_pct, ch4_pct_lel, o2_pct, h2s_ppm keys)
_LEGACY_GAS_KEYS = ["co_ppm", "co2_pct", "ch4_pct_lel", "o2_pct_low", "h2s_ppm"]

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
    polygon is a list of dicts {'x': v, 'y': v} or lists [x, y].
    """
    n = len(polygon)
    inside = False
    if n < 3:
        return False

    def _xy(pt):
        if isinstance(pt, dict):
            return float(pt['x']), float(pt['y'])
        return float(pt[0]), float(pt[1])

    px, py = x, y
    j = n - 1
    for i in range(n):
        xi, yi = _xy(polygon[i])
        xj, yj = _xy(polygon[j])
        if ((yi > py) != (yj > py)) and (px < (xj - xi) * (py - yi) / (yj - yi) + xi):
            inside = not inside
        j = i
    return inside


def _evaluate_gas_reading(gas_type, value):
    """
    Evaluate a single gas reading against the full multi-level GAS_THRESHOLDS.
    Returns a structured result with status (normal/warning/danger/emergency) and alerts.

    Alarm priority hierarchy:
        emergency > danger > warning > normal

    Gas-specific logic:
        CH4  — alarms based on % of LEL (not raw ppm) per MSHA 30 CFR 75.323
        O2   — checks both deficiency (low) and enrichment (high)
        all others — sequential check: emergency → danger → warning (highest wins)
    """
    threshold = GAS_THRESHOLDS.get(gas_type)
    if not threshold:
        return {"status": "unknown_gas", "alerts": []}

    alerts = []
    status = "normal"

    # For CH4, check LEL percentage
    if gas_type == "ch4" and threshold.get("alarm_emergency_pct_lel"):
        lel = threshold["lel_pct"]  # 5.0 vol%
        # value assumed in ppm; LEL = 5.0 vol% = 50,000 ppm
        pct_of_lel = (value / (lel * 10000)) * 100  # value in ppm
        if pct_of_lel >= threshold["alarm_emergency_pct_lel"]:
            status = "emergency"
            alerts.append({
                "level": "EMERGENCY",
                "message": f"CH4 at {pct_of_lel:.0f}% LEL — EVACUATE IMMEDIATELY",
                "regulatory": "MSHA 30 CFR 75.323",
            })
        elif pct_of_lel >= threshold["alarm_danger_pct_lel"]:
            status = "danger"
            alerts.append({
                "level": "DANGER",
                "message": f"CH4 at {pct_of_lel:.0f}% LEL — Remove ignition sources",
            })
        elif pct_of_lel >= threshold["alarm_warning_pct_lel"]:
            status = "warning"
            alerts.append({
                "level": "WARNING",
                "message": f"CH4 at {pct_of_lel:.0f}% LEL — Increase ventilation",
            })

    # For O2, check both deficiency and enrichment
    elif gas_type == "o2":
        if value <= threshold["deficiency_idlh_pct"]:
            status = "emergency"
            alerts.append({
                "level": "EMERGENCY",
                "message": f"O2 critically low ({value:.1f}%) — EVACUATE",
                "regulatory": "OSHA 29 CFR 1910.146",
            })
        elif value <= threshold["deficiency_danger_pct"]:
            status = "danger"
            alerts.append({
                "level": "DANGER",
                "message": f"O2 deficiency ({value:.1f}%) — Immediate egress",
            })
        elif value <= threshold["deficiency_warning_pct"]:
            status = "warning"
            alerts.append({
                "level": "WARNING",
                "message": f"O2 below normal ({value:.1f}%)",
            })
        elif value >= threshold["enrichment_danger_pct"]:
            status = "danger"
            alerts.append({
                "level": "DANGER",
                "message": f"Oxygen-enriched atmosphere ({value:.1f}%) — Fire hazard",
            })
        elif value >= threshold["enrichment_warning_pct"]:
            status = "warning"
            alerts.append({
                "level": "WARNING",
                "message": f"Elevated O2 ({value:.1f}%)",
            })

    else:
        # Standard sequential alarm check using alarm_warning/alarm_danger/alarm_emergency
        for alarm_level, threshold_key, msg_suffix in [
            ("emergency", "alarm_emergency_ppm", "EVACUATE IMMEDIATELY"),
            ("danger", "alarm_danger_ppm", "Immediate action required"),
            ("warning", "alarm_warning_ppm", "Increase ventilation"),
        ]:
            if threshold.get(threshold_key) and value >= threshold[threshold_key]:
                status = alarm_level
                alerts.append({
                    "level": alarm_level.upper(),
                    "message": f"{threshold['name']} at {value} ppm — {msg_suffix}",
                    "regulatory": threshold.get("source", ""),
                })
                break  # only highest alarm

    return {
        "gas": gas_type,
        "value": value,
        "unit": "ppm" if gas_type != "o2" else "%",
        "status": status,
        "alerts": alerts,
        "thresholds_used": threshold,
    }


def _check_gas_alerts(reading):
    """
    Evaluate a gas reading dict against GAS_THRESHOLDS.
    Returns (alert_triggered: bool, alerts: list of dicts).

    Accepts the legacy flat reading dict format used by the /api/underground/gas endpoint:
        {co_ppm, co2_pct, ch4_pct_lel, o2_pct, h2s_ppm}

    Maps keys to the new GAS_THRESHOLDS structure and uses _evaluate_gas_reading internally.
    """
    alerts = []

    # CO — convert from ppm flat key
    co_val = reading.get("co_ppm")
    if co_val is not None:
        result = _evaluate_gas_reading("co", float(co_val))
        if result["status"] != "normal":
            for a in result["alerts"]:
                alerts.append({
                    "gas": "co_ppm",
                    "value": co_val,
                    "threshold": GAS_THRESHOLDS["co"]["alarm_warning_ppm"],
                    "unit": "ppm",
                    "direction": "above",
                    "level": a.get("level"),
                    "message": a.get("message"),
                })

    # CO2 — legacy key is co2_pct (percent), new threshold in ppm; 1% = 10,000 ppm
    co2_val = reading.get("co2_pct")
    if co2_val is not None:
        co2_ppm = float(co2_val) * 10000.0
        result = _evaluate_gas_reading("co2", co2_ppm)
        if result["status"] != "normal":
            for a in result["alerts"]:
                alerts.append({
                    "gas": "co2_pct",
                    "value": co2_val,
                    "threshold": GAS_THRESHOLDS["co2"]["alarm_warning_ppm"] / 10000.0,
                    "unit": "%",
                    "direction": "above",
                    "level": a.get("level"),
                    "message": a.get("message"),
                })

    # CH4 — legacy key is ch4_pct_lel (% of LEL directly), new threshold also in % LEL
    ch4_lel_val = reading.get("ch4_pct_lel")
    if ch4_lel_val is not None:
        # Convert % LEL back to ppm for _evaluate_gas_reading (which converts internally)
        # 1% LEL = 0.01 * 50000 ppm = 500 ppm
        lel_pct = GAS_THRESHOLDS["ch4"]["lel_pct"]  # 5.0
        ch4_ppm = float(ch4_lel_val) * lel_pct * 10000 / 100.0
        result = _evaluate_gas_reading("ch4", ch4_ppm)
        if result["status"] != "normal":
            for a in result["alerts"]:
                alerts.append({
                    "gas": "ch4_pct_lel",
                    "value": ch4_lel_val,
                    "threshold": GAS_THRESHOLDS["ch4"]["alarm_warning_pct_lel"],
                    "unit": "% LEL",
                    "direction": "above",
                    "level": a.get("level"),
                    "message": a.get("message"),
                })

    # O2 — percent directly
    o2_val = reading.get("o2_pct")
    if o2_val is not None:
        result = _evaluate_gas_reading("o2", float(o2_val))
        if result["status"] != "normal":
            for a in result["alerts"]:
                alerts.append({
                    "gas": "o2_pct",
                    "value": o2_val,
                    "threshold": GAS_THRESHOLDS["o2"]["deficiency_warning_pct"],
                    "unit": "%",
                    "direction": "below" if float(o2_val) < GAS_THRESHOLDS["o2"]["normal_pct"] else "above",
                    "level": a.get("level"),
                    "message": a.get("message"),
                })

    # H2S — ppm
    h2s_val = reading.get("h2s_ppm")
    if h2s_val is not None:
        result = _evaluate_gas_reading("h2s", float(h2s_val))
        if result["status"] != "normal":
            for a in result["alerts"]:
                alerts.append({
                    "gas": "h2s_ppm",
                    "value": h2s_val,
                    "threshold": GAS_THRESHOLDS["h2s"]["alarm_warning_ppm"],
                    "unit": "ppm",
                    "direction": "above",
                    "level": a.get("level"),
                    "message": a.get("message"),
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


# ═══════════════════════════════════════════════════════════════════════════════
# HARDWARE INTEGRATION INTERFACES
# Structured catalogue of hardware integration specifications.
# Physical hardware is NOT connected — these are interface definitions only.
# implementation_status values:
#   "simulator_active"  — software simulation layer is running
#   "interface_defined" — API contract defined; physical driver not yet integrated
# ═══════════════════════════════════════════════════════════════════════════════
HARDWARE_INTEGRATION_INTERFACES = {
    "uwb_positioning": {
        "description": "Ultra-wideband ranging for underground personnel positioning",
        "vendors": ["Pozyx", "Sewio", "Ubisense", "Decawave DW1000"],
        "protocol": "proprietary SDK or REST API over local network",
        "precision_typical_m": 0.1,
        "environment": "requires anchors installed in drifts every 30-50m",
        "implementation_status": "interface_defined",
        "integration_endpoint": "/api/underground/position",
        "data_format": {
            "device_id": "str",
            "x": "float_m",
            "y": "float_m",
            "z": "float_m",
            "accuracy_m": "float",
        },
    },
    "inertial_navigation": {
        "description": "IMU-based dead reckoning for GPS-denied environments",
        "vendors": ["SBG Systems", "VectorNav", "Xsens MTi"],
        "protocol": "serial RS-232/RS-422 or Ethernet",
        "drift_typical_pct": 0.5,  # % of distance travelled per 100m
        "implementation_status": "interface_defined",
        "integration_endpoint": "/api/underground/position",
        "note": "Requires periodic UWB or survey fix to correct drift",
    },
    "lidar_slam": {
        "description": "LiDAR Simultaneous Localisation and Mapping",
        "vendors": ["Leica BLK2GO", "Trimble X7", "Velodyne VLP-16"],
        "protocol": "ROS2 topic subscription or proprietary SDK",
        "implementation_status": "interface_defined",
        "data_format": "PointCloud2 (ROS2) or E57 format for static scans",
        "note": "Real-time SLAM requires compute unit co-located with scanner",
    },
    "gas_monitoring": {
        "description": "Multi-gas detector array for atmospheric monitoring",
        "vendors": ["MSA ALTAIR", "Dräger X-am", "Industrial Scientific MX6"],
        "protocol": "RS-485 Modbus RTU, or BLE (newer models)",
        "implementation_status": "simulator_active",  # This one is implemented in simulation
        "integration_endpoint": "/api/underground/gas",
        "data_format": {
            "device_id": "str",
            "co_ppm": "float",
            "co2_ppm": "float",
            "ch4_pct": "float",
            "o2_pct": "float",
            "h2s_ppm": "float",
        },
    },
    "ventilation_monitoring": {
        "description": "Airflow measurement across ventilation circuits",
        "vendors": ["Siemens SITRANS P200", "Dwyer Series 616C"],
        "protocol": "4-20mA analog loop, Modbus TCP, or BACnet",
        "implementation_status": "interface_defined",
        "data_format": {
            "sensor_id": "str",
            "airflow_m3_per_s": "float",
            "direction": "str",
            "pressure_pa": "float",
        },
    },
    "ground_stability": {
        "description": "Microseismic and extensometer monitoring",
        "vendors": ["ESG Solutions MicroSeismic", "Rocscience RocSupport"],
        "protocol": "proprietary TCP/IP or SMSPro API",
        "implementation_status": "interface_defined",
    },
    "equipment_telemetry": {
        "description": "Machine health data from underground equipment (LHDs, drills, trucks)",
        "protocol": "ISO 15143-3 (AEMP 2.0), OPC-UA, or proprietary fleet management API",
        "implementation_status": "interface_defined",
    },
}


# ── In-memory coordinate system store ────────────────────────────────────────
_coordinate_systems = {}   # project_id -> coordinate system record


# ── Hardware Interface Endpoints ──────────────────────────────────────────────

@underground_app.route('/api/underground/hardware-interfaces', methods=['GET'])
def hardware_interfaces():
    """
    Return the HARDWARE_INTEGRATION_INTERFACES catalogue.
    Lists all defined hardware integration specs with their implementation status.
    """
    return jsonify({
        "status": "ok",
        "simulation_mode": SIMULATION_MODE,
        "interfaces": HARDWARE_INTEGRATION_INTERFACES,
        "summary": {
            "total": len(HARDWARE_INTEGRATION_INTERFACES),
            "simulator_active": sum(
                1 for v in HARDWARE_INTEGRATION_INTERFACES.values()
                if v.get("implementation_status") == "simulator_active"
            ),
            "interface_defined": sum(
                1 for v in HARDWARE_INTEGRATION_INTERFACES.values()
                if v.get("implementation_status") == "interface_defined"
            ),
        },
        "note": (
            "Physical hardware is NOT connected. "
            "interface_defined = API contract defined, driver not yet integrated. "
            "simulator_active = software simulation is running."
        ),
    })


@underground_app.route('/api/underground/integration-guide/<interface_name>', methods=['GET'])
def integration_guide(interface_name):
    """
    Return specific integration guidance for a named hardware interface.
    interface_name: one of uwb_positioning, inertial_navigation, lidar_slam,
                    gas_monitoring, ventilation_monitoring, ground_stability,
                    equipment_telemetry
    """
    spec = HARDWARE_INTEGRATION_INTERFACES.get(interface_name)
    if not spec:
        available = list(HARDWARE_INTEGRATION_INTERFACES.keys())
        return jsonify({
            "error": f"Interface '{interface_name}' not found.",
            "available_interfaces": available,
        }), 404

    # Build integration guidance
    status = spec.get("implementation_status", "unknown")
    next_steps = {
        "simulator_active": [
            "Integration endpoint is active — submit readings via the documented data_format.",
            "Gas thresholds and alarm logic are implemented in simulation mode.",
            "To connect physical hardware: replace simulated reading submission with "
            "a hardware driver that polls the device and POSTs to the endpoint.",
        ],
        "interface_defined": [
            "API contract is defined — data_format and endpoint are specified.",
            "Physical hardware driver must be implemented to connect real devices.",
            "Recommended steps: (1) Acquire hardware, (2) Implement protocol driver, "
            "(3) Configure driver to POST to integration_endpoint, (4) Update "
            "implementation_status to 'driver_active'.",
        ],
    }.get(status, ["No specific guidance available. Review implementation_status."])

    return jsonify({
        "interface_name": interface_name,
        "specification": spec,
        "implementation_status": status,
        "next_steps": next_steps,
        "simulation_mode": SIMULATION_MODE,
    })


# ── Local Coordinate System Endpoints ────────────────────────────────────────

@underground_app.route('/api/underground/coordinate-system', methods=['POST'])
def define_coordinate_system():
    """
    Define a local mine coordinate system for a project.

    Request body (JSON):
        project_id        – string (required)
        origin_lat        – float, WGS84 latitude of local origin (required)
        origin_lng        – float, WGS84 longitude of local origin (required)
        origin_elevation_m – float, elevation of local origin in metres (required)
        rotation_deg      – float, clockwise rotation of local X-axis from True North (default 0)
        datum             – string, e.g. "WGS84", "GDA2020", "ITRF2014" (default "WGS84")

    The local grid is a right-handed system:
        X → East (before rotation)
        Y → North (before rotation)
        Z → Up (metres)
    """
    body = request.get_json(silent=True) or {}
    project_id = (body.get('project_id') or '').strip()
    if not project_id:
        return jsonify({"error": "project_id is required"}), 400

    try:
        origin_lat = float(body['origin_lat'])
        origin_lng = float(body['origin_lng'])
        origin_elevation_m = float(body['origin_elevation_m'])
    except (KeyError, TypeError, ValueError):
        return jsonify({"error": "origin_lat, origin_lng, and origin_elevation_m are required floats"}), 400

    if not (-90 <= origin_lat <= 90):
        return jsonify({"error": "origin_lat must be between -90 and 90"}), 400
    if not (-180 <= origin_lng <= 180):
        return jsonify({"error": "origin_lng must be between -180 and 180"}), 400

    rotation_deg = float(body.get('rotation_deg', 0.0))
    datum = (body.get('datum') or 'WGS84').strip()

    import math as _math
    # Approximate metres per degree at the origin latitude
    # (used for local ↔ WGS84 transformation approximation)
    lat_rad = _math.radians(origin_lat)
    metres_per_deg_lat = 111132.954 - 559.822 * _math.cos(2 * lat_rad) + 1.175 * _math.cos(4 * lat_rad)
    metres_per_deg_lng = 111412.84 * _math.cos(lat_rad) - 93.5 * _math.cos(3 * lat_rad)
    rotation_rad = _math.radians(rotation_deg)

    record = {
        "project_id": project_id,
        "origin_lat": origin_lat,
        "origin_lng": origin_lng,
        "origin_elevation_m": origin_elevation_m,
        "rotation_deg": rotation_deg,
        "datum": datum,
        "created_at": _now_iso(),
        "_transform": {
            "metres_per_deg_lat": round(metres_per_deg_lat, 4),
            "metres_per_deg_lng": round(metres_per_deg_lng, 4),
            "rotation_rad": round(rotation_rad, 8),
            "note": (
                "Local↔WGS84 transformation uses flat-earth approximation. "
                "For high-accuracy surveying (>500m extent), use a projected CRS (UTM/GDA/etc.)."
            ),
        },
        "transformation_functions": {
            "local_to_wgs84": (
                "lng = origin_lng + (x*cos(rotation_rad) - y*sin(rotation_rad)) / metres_per_deg_lng; "
                "lat = origin_lat + (x*sin(rotation_rad) + y*cos(rotation_rad)) / metres_per_deg_lat; "
                "elev = origin_elevation_m + z"
            ),
            "wgs84_to_local": (
                "dx_m = (lng - origin_lng) * metres_per_deg_lng; "
                "dy_m = (lat - origin_lat) * metres_per_deg_lat; "
                "x = dx_m*cos(rotation_rad) + dy_m*sin(rotation_rad); "
                "y = -dx_m*sin(rotation_rad) + dy_m*cos(rotation_rad); "
                "z = elev - origin_elevation_m"
            ),
        },
    }

    _coordinate_systems[project_id] = record
    return jsonify({
        "project_id": project_id,
        "datum": datum,
        "origin_lat": origin_lat,
        "origin_lng": origin_lng,
        "origin_elevation_m": origin_elevation_m,
        "rotation_deg": rotation_deg,
        "created_at": record["created_at"],
        "transformation_note": record["_transform"]["note"],
    }), 201


@underground_app.route('/api/underground/coordinate-system/<project_id>', methods=['GET'])
def get_coordinate_system(project_id):
    """
    Return the local mine coordinate system for a project, including
    the flat-earth transformation functions to/from WGS84.
    """
    cs = _coordinate_systems.get(project_id)
    if not cs:
        return jsonify({
            "error": f"No coordinate system defined for project '{project_id}'.",
            "hint": "POST to /api/underground/coordinate-system to define one.",
        }), 404

    return jsonify({
        "project_id": project_id,
        "coordinate_system": cs,
    })
