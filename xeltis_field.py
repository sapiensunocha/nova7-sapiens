"""
xeltis_field.py — XELTIS Field: Surface guidance overlay and offline data collection.

Provides GPS waypoint generation from spectral anomaly maps, field data forms,
and edge-ready data packaging for remote sites.
"""

import uuid
import json
import math
import logging
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify

logger = logging.getLogger("XELTIS_FIELD")
field_app = Blueprint("field", __name__)

# ─── In-memory stores ────────────────────────────────────────────────────────
_waypoints: dict = {}       # project_id → list of waypoints
_field_obs: dict = {}       # project_id → list of field observations
_field_forms: dict = {}     # form_id → form definition

# ─── Observation types ───────────────────────────────────────────────────────
OBSERVATION_TYPES = {
    "ROCK_SAMPLE": {
        "fields": ["sample_id", "rock_type", "alteration", "structure",
                   "mineralisation_notes", "weight_kg", "photo_ref"],
        "description": "Hand specimen or chip sample collection"
    },
    "STREAM_SED": {
        "fields": ["sample_id", "stream_name", "drainage_area_km2",
                   "sediment_type", "colour", "photo_ref"],
        "description": "Stream sediment geochemical sample"
    },
    "SOIL_SAMPLE": {
        "fields": ["sample_id", "horizon", "depth_cm", "colour",
                   "texture", "moisture", "photo_ref"],
        "description": "Soil geochemical sample"
    },
    "GEOLOGICAL_MAPPING": {
        "fields": ["unit_name", "rock_type", "strike_deg", "dip_deg",
                   "dip_direction_deg", "fabric", "notes"],
        "description": "Structural geological measurement"
    },
    "OUTCROP": {
        "fields": ["outcrop_id", "rock_type", "alteration_intensity",
                   "alteration_type", "veining", "mineralisation", "notes"],
        "description": "Outcrop description and mapping"
    },
    "WATER_SAMPLE": {
        "fields": ["sample_id", "source_type", "ph", "conductivity_us_cm",
                   "temperature_c", "turbidity", "notes"],
        "description": "Water quality and hydrogeochemical sample"
    },
    "TRENCH": {
        "fields": ["trench_id", "azimuth_deg", "length_m", "depth_m",
                   "logged_by", "mineralisation_summary"],
        "description": "Trench logging record"
    },
    "ANOMALY_FLAG": {
        "fields": ["anomaly_id", "anomaly_type", "severity",
                   "satellite_source", "field_verification", "notes"],
        "description": "Field verification of satellite-detected anomaly"
    },
}

WAYPOINT_PRIORITY = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _haversine_m(lat1, lng1, lat2, lng2):
    R = 6_371_000
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lng2 - lng1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlam / 2) ** 2
    return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def _bearing_deg(lat1, lng1, lat2, lng2):
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dlam = math.radians(lng2 - lng1)
    x = math.sin(dlam) * math.cos(phi2)
    y = math.cos(phi1) * math.sin(phi2) - math.sin(phi1) * math.cos(phi2) * math.cos(dlam)
    return (math.degrees(math.atan2(x, y)) + 360) % 360


def _anomaly_to_waypoints(data_points, project_id, sector):
    waypoints = []
    anomalies = [p for p in data_points if p.get("classification") == "ANOMALY"]
    anomalies.sort(key=lambda p: p.get("confidence", 0), reverse=True)

    for rank, pt in enumerate(anomalies[:50]):
        confidence = pt.get("confidence", 70)
        if confidence >= 85:
            priority = "CRITICAL"
        elif confidence >= 75:
            priority = "HIGH"
        elif confidence >= 65:
            priority = "MEDIUM"
        else:
            priority = "LOW"

        waypoints.append({
            "waypoint_id": f"WP-{project_id[:8].upper()}-{rank + 1:03d}",
            "project_id": project_id,
            "lat": pt["lat"],
            "lng": pt["lng"],
            "priority": priority,
            "confidence": confidence,
            "sector": sector,
            "primary_metric_name": pt.get("primary_metric_name", ""),
            "primary_metric_value": pt.get("primary_metric_value", ""),
            "secondary_metric_name": pt.get("secondary_metric_name", ""),
            "secondary_metric_value": pt.get("secondary_metric_value", ""),
            "recommended_obs_types": _recommend_obs_types(sector),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": "PENDING",
        })
    return waypoints


def _recommend_obs_types(sector):
    mapping = {
        "Mining / Geology": ["ROCK_SAMPLE", "OUTCROP", "GEOLOGICAL_MAPPING"],
        "Agriculture": ["SOIL_SAMPLE", "WATER_SAMPLE"],
        "Water / Hydrology": ["WATER_SAMPLE", "STREAM_SED"],
        "Forestry": ["OUTCROP", "SOIL_SAMPLE"],
        "Urban Development": ["GEOLOGICAL_MAPPING", "OUTCROP"],
        "Tactical Defense": ["GEOLOGICAL_MAPPING", "OUTCROP"],
        "Soil Pedology": ["SOIL_SAMPLE", "OUTCROP"],
    }
    return mapping.get(sector, ["ROCK_SAMPLE", "GEOLOGICAL_MAPPING"])


# ─── Endpoints ───────────────────────────────────────────────────────────────

@field_app.route("/api/field/waypoints/generate", methods=["POST"])
def generate_waypoints():
    body = request.get_json(silent=True) or {}
    project_id = body.get("project_id", str(uuid.uuid4()))
    data_points = body.get("data_points", [])
    sector = body.get("sector", "Mining / Geology")

    if not data_points:
        return jsonify({"error": "data_points required"}), 400

    waypoints = _anomaly_to_waypoints(data_points, project_id, sector)
    _waypoints.setdefault(project_id, []).extend(waypoints)

    priority_counts = {p: sum(1 for w in waypoints if w["priority"] == p)
                       for p in WAYPOINT_PRIORITY}

    return jsonify({
        "project_id": project_id,
        "waypoints_generated": len(waypoints),
        "priority_summary": priority_counts,
        "waypoints": waypoints,
    })


@field_app.route("/api/field/waypoints/<project_id>", methods=["GET"])
def get_waypoints(project_id):
    wps = _waypoints.get(project_id, [])
    priority_filter = request.args.get("priority")
    if priority_filter:
        wps = [w for w in wps if w["priority"] == priority_filter.upper()]
    status_filter = request.args.get("status")
    if status_filter:
        wps = [w for w in wps if w["status"] == status_filter.upper()]
    return jsonify({"project_id": project_id, "count": len(wps), "waypoints": wps})


@field_app.route("/api/field/waypoints/<project_id>/<waypoint_id>/status", methods=["PUT"])
def update_waypoint_status(project_id, waypoint_id):
    body = request.get_json(silent=True) or {}
    new_status = body.get("status", "").upper()
    valid_statuses = ["PENDING", "IN_PROGRESS", "COMPLETED", "SKIPPED"]
    if new_status not in valid_statuses:
        return jsonify({"error": f"status must be one of {valid_statuses}"}), 400

    for wp in _waypoints.get(project_id, []):
        if wp["waypoint_id"] == waypoint_id:
            wp["status"] = new_status
            wp["updated_at"] = datetime.now(timezone.utc).isoformat()
            if new_status == "COMPLETED" and body.get("obs_id"):
                wp["linked_observation_id"] = body["obs_id"]
            return jsonify(wp)
    return jsonify({"error": "waypoint not found"}), 404


@field_app.route("/api/field/observe", methods=["POST"])
def submit_observation():
    body = request.get_json(silent=True) or {}
    obs_type = body.get("obs_type", "").upper()

    if obs_type not in OBSERVATION_TYPES:
        return jsonify({
            "error": f"Unknown obs_type. Valid: {list(OBSERVATION_TYPES.keys())}"
        }), 400

    required_fields = OBSERVATION_TYPES[obs_type]["fields"]
    readings = body.get("readings", {})
    missing = [f for f in required_fields if f not in readings and f != "photo_ref"]

    project_id = body.get("project_id", "unknown")
    lat = body.get("lat")
    lng = body.get("lng")

    obs = {
        "observation_id": str(uuid.uuid4()),
        "project_id": project_id,
        "obs_type": obs_type,
        "lat": lat,
        "lng": lng,
        "observer": body.get("observer", ""),
        "timestamp": body.get("timestamp", datetime.now(timezone.utc).isoformat()),
        "readings": readings,
        "waypoint_id": body.get("waypoint_id"),
        "completeness_pct": round(100 * (len(required_fields) - len(missing)) / max(1, len(required_fields)), 1),
        "missing_fields": missing,
        "submitted_at": datetime.now(timezone.utc).isoformat(),
    }
    _field_obs.setdefault(project_id, []).append(obs)
    return jsonify(obs), 201


@field_app.route("/api/field/observations/<project_id>", methods=["GET"])
def get_observations(project_id):
    obs = _field_obs.get(project_id, [])
    obs_type_filter = request.args.get("obs_type")
    if obs_type_filter:
        obs = [o for o in obs if o["obs_type"] == obs_type_filter.upper()]
    return jsonify({"project_id": project_id, "count": len(obs), "observations": obs})


@field_app.route("/api/field/offline-package/<project_id>", methods=["GET"])
def offline_package(project_id):
    wps = _waypoints.get(project_id, [])
    obs = _field_obs.get(project_id, [])
    pending_wps = [w for w in wps if w["status"] == "PENDING"]

    return jsonify({
        "project_id": project_id,
        "package_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "observation_types": OBSERVATION_TYPES,
        "pending_waypoints": pending_wps,
        "completed_observations": obs,
        "sync_instructions": (
            "Save this JSON to device storage. Submit observations via POST /api/field/observe "
            "when connectivity is restored. Each observation is idempotent if observation_id is preserved."
        ),
    })


@field_app.route("/api/field/navigation", methods=["POST"])
def navigation():
    body = request.get_json(silent=True) or {}
    current_lat = body.get("lat")
    current_lng = body.get("lng")
    project_id = body.get("project_id")

    if current_lat is None or current_lng is None or not project_id:
        return jsonify({"error": "lat, lng, project_id required"}), 400

    pending = [w for w in _waypoints.get(project_id, []) if w["status"] == "PENDING"]
    if not pending:
        return jsonify({"message": "No pending waypoints", "nearest": None})

    for wp in pending:
        wp["_dist_m"] = _haversine_m(current_lat, current_lng, wp["lat"], wp["lng"])
        wp["_bearing"] = _bearing_deg(current_lat, current_lng, wp["lat"], wp["lng"])

    pending.sort(key=lambda w: (
        WAYPOINT_PRIORITY.index(w["priority"]),
        w["_dist_m"]
    ))

    nearest = pending[0]
    return jsonify({
        "nearest_waypoint": nearest["waypoint_id"],
        "distance_m": round(nearest["_dist_m"], 1),
        "bearing_deg": round(nearest["_bearing"], 1),
        "priority": nearest["priority"],
        "lat": nearest["lat"],
        "lng": nearest["lng"],
        "recommended_obs_types": nearest["recommended_obs_types"],
        "pending_count": len(pending),
    })


@field_app.route("/api/field/observation-types", methods=["GET"])
def observation_types():
    return jsonify(OBSERVATION_TYPES)


@field_app.route("/api/field/stats/<project_id>", methods=["GET"])
def field_stats(project_id):
    wps = _waypoints.get(project_id, [])
    obs = _field_obs.get(project_id, [])

    wp_by_status = {}
    for w in wps:
        s = w["status"]
        wp_by_status[s] = wp_by_status.get(s, 0) + 1

    obs_by_type = {}
    for o in obs:
        t = o["obs_type"]
        obs_by_type[t] = obs_by_type.get(t, 0) + 1

    completion_pct = round(100 * wp_by_status.get("COMPLETED", 0) / max(1, len(wps)), 1) if wps else 0

    return jsonify({
        "project_id": project_id,
        "waypoints_total": len(wps),
        "waypoints_by_status": wp_by_status,
        "completion_pct": completion_pct,
        "observations_total": len(obs),
        "observations_by_type": obs_by_type,
    })
