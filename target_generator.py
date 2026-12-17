"""
NOVA7 Target Generator
======================
Generates evidence-based exploration targets from satellite scan results.

A target is only generated where real spectral evidence exists.
Targets are never invented from geological inference alone.

Evidence thresholds (all from published satellite mineral-mapping literature):
  Iron_Oxide_Index    > 0.5   — iron oxide / gossanous alteration (Testa et al. 2018)
  Hydroxyl_Index      > 0.5   — clay / phyllosilicate alteration (B11/B12 proxy)
  Silica_Index        > 0.5   — silicification (inverse of Hydroxyl)
  Structure (SAR)     > 0.5   — structural complexity / lineament density
  ML_Rank_Score_Uncalibrated > 0.65 — ML-flagged zone (E0 screening)
  Thermal_Anomaly     > 0.4   — elevated surface radiance
  NDVI_Anomaly        < -0.1  — vegetation suppression / exposed geology

At least 2 anomalous indicators are required to generate a target.

Flask blueprint: target_gen
  POST /api/targets/generate        — {project_id}
  GET  /api/targets/<project_id>    — get existing targets
  PUT  /api/targets/<project_id>/<target_id> — update target status
"""

from __future__ import annotations

import logging
import math
import uuid
from typing import Optional

from flask import Blueprint, jsonify, request

logger = logging.getLogger("TARGET_GENERATOR")

# ---------------------------------------------------------------------------
# Flask blueprint
# ---------------------------------------------------------------------------
target_gen_app = Blueprint("target_gen", __name__)

# ---------------------------------------------------------------------------
# In-memory target store (mirrors project_engine._MEM pattern)
# Keys: project_id -> list[target dict]
# ---------------------------------------------------------------------------
_TARGET_STORE: dict[str, list] = {}

# ---------------------------------------------------------------------------
# Indicator thresholds (all published E0 literature values)
# ---------------------------------------------------------------------------
_THRESHOLDS: dict[str, dict] = {
    "Iron_Oxide": {
        "field":     "Iron_Oxide_Index",
        "indicator": "Iron Oxide Index",
        "direction": "above",
        "value":     0.5,
        "note":      "Iron oxide / gossanous alteration proxy (B4/B2). Testa et al. 2018.",
    },
    "Hydroxyl": {
        "field":     "Hydroxyl_Index",
        "indicator": "Hydroxyl / Clay Alteration Index",
        "direction": "above",
        "value":     0.5,
        "note":      "Phyllosilicate / clay alteration proxy (SWIR1/SWIR2).",
    },
    "Silica": {
        "field":     "Silica_Index",
        "indicator": "Silica Index",
        "direction": "above",
        "value":     0.5,
        "note":      "Silicification proxy (SWIR2/SWIR1, inverse of Hydroxyl).",
    },
    "Structure": {
        "field":     "Structure",
        "indicator": "SAR Structural Complexity",
        "direction": "above",
        "value":     0.5,
        "note":      "SAR-derived structural lineament density / radar roughness.",
    },
    "ML_Rank": {
        "field":     "ML_Rank_Score_Uncalibrated",
        "indicator": "ML Prospectivity Rank Score",
        "direction": "above",
        "value":     0.65,
        "note":      "Uncalibrated ML rank. E0 screening only — not an absolute probability.",
    },
    "Thermal": {
        "field":     "Thermal_Anomaly",
        "indicator": "Thermal Anomaly",
        "direction": "above",
        "value":     0.4,
        "note":      "Elevated surface radiance relative to local background.",
    },
    "NDVI_Anomaly": {
        "field":     "NDVI_Anomaly",
        "indicator": "NDVI Vegetation Suppression",
        "direction": "below",
        "value":     -0.1,
        "note":      "Negative NDVI anomaly: vegetation suppression may indicate exposed geology.",
    },
}

# Minimum number of anomalous indicators required to generate a target
_MIN_ANOMALIES = 2

# ---------------------------------------------------------------------------
# Commodity inference: map indicator patterns to likely commodities
# ---------------------------------------------------------------------------
def _infer_commodity_from_indicators(
    anomalous_keys: list[str],
    project_commodities: list[str],
) -> str:
    """
    Given the set of anomalous indicator keys and the project's commodity list,
    return the most likely target commodity.

    Priority: project commodities first; then indicator-pattern heuristics.
    Never invents commodities not plausible from the evidence.
    """
    # Normalise project commodities
    proj_comm = [c.lower() for c in (project_commodities or [])]

    # Indicator-pattern heuristics (derived from MCDA literature)
    # Key sets that are diagnostic of specific deposit types
    has_iron_oxide  = "Iron_Oxide"  in anomalous_keys
    has_hydroxyl    = "Hydroxyl"    in anomalous_keys
    has_silica      = "Silica"      in anomalous_keys
    has_structure   = "Structure"   in anomalous_keys
    has_thermal     = "Thermal"     in anomalous_keys
    has_ndvi        = "NDVI_Anomaly" in anomalous_keys
    has_ml          = "ML_Rank"     in anomalous_keys

    # Priority 1: return first matching project commodity
    if proj_comm:
        # Pattern: iron oxide + silica → gold / copper / epithermal
        if has_iron_oxide and has_silica:
            for c in proj_comm:
                if c in ("gold", "silver", "copper", "molybdenum"):
                    return c
        # Pattern: hydroxyl + silica → gold / silver / copper / VMS
        if has_hydroxyl and has_silica:
            for c in proj_comm:
                if c in ("gold", "silver", "copper", "zinc", "lead"):
                    return c
        # Pattern: iron oxide + structure → iron ore / gold / structurally-controlled
        if has_iron_oxide and has_structure:
            for c in proj_comm:
                if c in ("gold", "iron", "manganese"):
                    return c
        # Pattern: thermal + structure → porphyry / epithermal
        if has_thermal and has_structure:
            for c in proj_comm:
                if c in ("copper", "molybdenum", "gold"):
                    return c
        # Default: return first project commodity
        return proj_comm[0]

    # Priority 2: derive from indicator pattern alone (no project commodities)
    if has_iron_oxide and has_silica:
        return "gold"
    if has_hydroxyl and has_silica:
        return "copper"
    if has_iron_oxide and has_structure:
        return "iron"
    if has_thermal:
        return "porphyry_cu"
    if has_ml:
        return "gold"  # ML model is gold-focused by default

    return "unknown"


# ---------------------------------------------------------------------------
# Priority calculation
# ---------------------------------------------------------------------------
def _calculate_priority(anomaly_count: int, ml_score: Optional[float]) -> str:
    """Assign HIGH / MEDIUM / LOW priority from anomaly count and ML score."""
    effective_count = anomaly_count + (1 if ml_score and ml_score > 0.75 else 0)
    if effective_count >= 4 or (ml_score and ml_score > 0.75 and anomaly_count >= 2):
        return "HIGH"
    elif effective_count >= 2:
        return "MEDIUM"
    else:
        return "LOW"


# ---------------------------------------------------------------------------
# 1 km radius circle polygon around a centroid
# ---------------------------------------------------------------------------
def _circle_polygon(lat: float, lng: float, radius_km: float = 1.0, n_pts: int = 32) -> dict:
    """
    Return a GeoJSON Polygon representing a circle of radius_km around (lat, lng).
    Uses equirectangular approximation — accurate to <0.1% at mineral-exploration scale.
    """
    lat_deg_per_km = 1.0 / 111.32
    lng_deg_per_km = 1.0 / (111.32 * math.cos(math.radians(lat)))

    coords = []
    for i in range(n_pts + 1):
        angle = 2 * math.pi * i / n_pts
        d_lat = radius_km * lat_deg_per_km * math.sin(angle)
        d_lng = radius_km * lng_deg_per_km * math.cos(angle)
        coords.append([round(lng + d_lng, 7), round(lat + d_lat, 7)])

    return {
        "type":        "Polygon",
        "coordinates": [coords],
    }


# ---------------------------------------------------------------------------
# Environmental constraint assessment
# ---------------------------------------------------------------------------
def _assess_environmental_constraints(scan_result: dict) -> list[str]:
    """
    Return a list of environmental constraint strings derived from scan data.
    Never hardcodes country-specific regulations.
    """
    constraints: list[str] = []

    dense_veg = float(scan_result.get("Dense_Vegetation_Fraction", 0) or 0)
    water     = float(
        scan_result.get("Water_Fraction", 0)
        or scan_result.get("Water_Fraction_NDWI", 0)
        or scan_result.get("WC_Water_Fraction", 0)
        or 0
    )
    wc_tree   = float(scan_result.get("WC_Tree_Cover", 0) or 0)
    wc_built  = float(scan_result.get("WC_Built_Up", 0) or 0)

    # Vegetation
    total_veg = max(dense_veg, wc_tree)
    if total_veg > 0.70:
        constraints.append(
            f"Dense forest cover ({total_veg:.0%}): environmental permit likely required; "
            "signal attenuation high"
        )
    elif total_veg > 0.40:
        constraints.append(
            f"Moderate vegetation cover ({total_veg:.0%}): spectral signal partially attenuated"
        )

    # Water
    if water > 0.20:
        constraints.append(
            f"Significant surface water fraction ({water:.0%}): aquatic buffer zones may apply"
        )
    elif water > 0.05:
        constraints.append(f"Water bodies present ({water:.0%}): drainage setbacks apply")

    # Built-up / urban
    if wc_built > 0.20:
        constraints.append(
            f"Built-up area fraction ({wc_built:.0%}): urban land use; access and permitting complex"
        )
    elif wc_built > 0.05:
        constraints.append(
            f"Peri-urban land use ({wc_built:.0%}): community consultation required"
        )

    if not constraints:
        constraints.append("No major environmental constraints identified from satellite data")

    return constraints


# ---------------------------------------------------------------------------
# Alternative explanation assessment
# ---------------------------------------------------------------------------
def _assess_alternative_explanations(scan_result: dict, anomalous_keys: list[str]) -> list[str]:
    """
    Return plausible non-mineral explanations for the observed anomaly pattern,
    derived from scan data. Avoids false confidence.
    """
    explanations: list[str] = []

    wc_built  = float(scan_result.get("WC_Built_Up", 0) or 0)
    wc_crops  = float(scan_result.get("WC_Cropland", 0) or 0)
    wc_tree   = float(scan_result.get("WC_Tree_Cover", 0) or 0)
    dense_veg = float(scan_result.get("Dense_Vegetation_Fraction", 0) or 0)
    ndvi_val  = float(scan_result.get("NDVI_Anomaly", 0) or 0)

    if wc_built > 0.10:
        explanations.append("Urban heat island or industrial site (elevated thermal, iron oxide from construction material)")

    if wc_crops > 0.15:
        explanations.append("Agricultural land (bare soil iron oxide signal; not geological)")

    if max(dense_veg, wc_tree) > 0.50:
        explanations.append("Dense vegetation: spectral signal may represent canopy chemistry, not bedrock")

    if "Iron_Oxide" in anomalous_keys and "Structure" not in anomalous_keys:
        explanations.append("Laterite or ferricrete surface (pedogenic iron oxide, not mineralisation)")

    if ndvi_val < -0.3:
        explanations.append("Disturbed land / cleared forest (exposed bare soil, not necessarily mineralised)")

    if not explanations:
        explanations.append("Background geological noise (requires ground verification to rule out)")

    return explanations


# ---------------------------------------------------------------------------
# Core target generation function
# ---------------------------------------------------------------------------
def generate_targets(project: dict) -> list:
    """
    Generate evidence-based exploration targets from a project dict.

    Args:
        project: project dict from project_engine (must include scan_results)

    Returns:
        List of target dicts. Empty list if no anomalous zones found.
        Never raises.
    """
    try:
        return _generate_targets_inner(project)
    except Exception as exc:
        logger.error(f"Target generation failed for project {project.get('id','?')}: {exc}", exc_info=True)
        return []


def _generate_targets_inner(project: dict) -> list:
    project_id  = project.get("id", str(uuid.uuid4()))
    commodities = project.get("commodities") or []
    scan_results = project.get("scan_results") or []
    geo_context  = project.get("geo_context") or {}

    geological_environment = (
        geo_context.get("geological_environment")
        or geo_context.get("geo_env")
        or "unknown"
    )

    targets: list[dict] = []
    counter = 0

    for scan in scan_results:
        if not isinstance(scan, dict):
            continue

        # Extract indicators — scan may nest them under "Indicators" or at top level
        indicators = scan.get("Indicators") or scan
        analysis   = scan.get("analysis") or {}

        # Merge analysis sub-dict if present (from /api/analyze response shape)
        if analysis:
            indicators = {**indicators, **analysis.get("Indicators", {})}

        # Derive lat / lng from scan centroid
        centroid = scan.get("centroid") or scan.get("geo_context", {})
        if isinstance(centroid, dict):
            lat = centroid.get("lat") or centroid.get("latitude")
            lng = centroid.get("lng") or centroid.get("longitude")
        else:
            lat = scan.get("lat") or scan.get("latitude")
            lng = scan.get("lng") or scan.get("longitude")

        if lat is None or lng is None:
            # Try depth estimate fallback
            depth = scan.get("Depth_Estimate") or {}
            if isinstance(depth, dict):
                lat = depth.get("lat")
                lng = depth.get("lng")

        try:
            lat = float(lat)
            lng = float(lng)
        except (TypeError, ValueError):
            logger.debug(f"Skipping scan without valid coordinates: {list(scan.keys())[:5]}")
            continue

        # Evaluate each indicator threshold
        anomalous: list[dict] = []
        for key, threshold in _THRESHOLDS.items():
            field   = threshold["field"]
            # Indicators may be in nested dict or top-level (try both)
            raw_val = (
                indicators.get(field)
                if isinstance(indicators, dict)
                else None
            )
            if raw_val is None:
                raw_val = scan.get(field)
            if raw_val is None:
                continue
            try:
                val = float(raw_val)
            except (TypeError, ValueError):
                continue

            if threshold["direction"] == "above":
                is_anomalous = val > threshold["value"]
            else:  # below
                is_anomalous = val < threshold["value"]

            if is_anomalous:
                anomalous.append({
                    "indicator":  threshold["indicator"],
                    "field":      field,
                    "value":      round(val, 4),
                    "threshold":  threshold["value"],
                    "direction":  threshold["direction"],
                    "note":       threshold["note"],
                })

        if len(anomalous) < _MIN_ANOMALIES:
            continue

        # Anomaly set qualifies — generate a target
        counter += 1
        target_id = f"TGT-{project_id[:6].upper()}-{counter:02d}"

        anomalous_keys = [
            k for k, t in _THRESHOLDS.items()
            if any(a["field"] == t["field"] for a in anomalous)
        ]

        inferred_commodity = _infer_commodity_from_indicators(anomalous_keys, commodities)

        ml_score = None
        ml_raw   = scan.get("ML_Rank_Score_Uncalibrated")
        if ml_raw is not None:
            try:
                ml_score = float(ml_raw)
            except (TypeError, ValueError):
                pass

        priority = _calculate_priority(len(anomalous), ml_score)

        env_constraints = _assess_environmental_constraints(scan)
        alt_explanations = _assess_alternative_explanations(scan, anomalous_keys)

        # Geological setting: prefer scan-level context, then project-level
        scan_geo_ctx = scan.get("geo_context") or {}
        geo_setting  = (
            scan_geo_ctx.get("geological_environment")
            or geological_environment
            or "unknown"
        )

        target = {
            "id":             target_id,
            "commodity":      inferred_commodity,
            "lat":            round(lat, 6),
            "lng":            round(lng, 6),
            "geometry":       _circle_polygon(lat, lng, radius_km=1.0),
            "area_km2":       round(math.pi * 1.0 ** 2, 2),  # pi * r^2 = 3.14 km^2
            "geological_setting":           geo_setting,
            "supporting_observations":      anomalous,
            "ml_rank":                      ml_score,
            "evidence_quality":             "E0",
            "alternative_explanations":     alt_explanations,
            "data_gaps": [
                "No geophysics data",
                "No geochemical sampling",
                "No field validation",
                "No drillhole data",
            ],
            "recommended_verification": [
                "Ground truthing and geological mapping",
                "Geochemical soil/stream-sediment sampling",
                "IP (induced polarisation) or EM geophysical survey",
                "Structural analysis and fault mapping",
            ],
            "priority":                 priority,
            "status":                   "IDENTIFIED",
            "environmental_constraints": env_constraints,
            # Provenance / metadata
            "_anomaly_count":           len(anomalous),
            "_anomalous_indicator_keys": anomalous_keys,
            "_project_commodities":      commodities,
        }

        targets.append(target)
        logger.info(
            f"Target {target_id}: {len(anomalous)} anomalies, commodity={inferred_commodity}, "
            f"priority={priority}, lat={lat:.4f}, lng={lng:.4f}"
        )

    logger.info(f"Target generation complete: {len(targets)} targets from {len(scan_results)} scans")
    return targets


# ---------------------------------------------------------------------------
# Persistent store helpers (in-memory, same pattern as project_engine)
# ---------------------------------------------------------------------------
def _store_targets(project_id: str, targets: list) -> None:
    _TARGET_STORE[project_id] = targets


def _load_targets(project_id: str) -> list:
    return _TARGET_STORE.get(project_id, [])


def _update_target(project_id: str, target_id: str, updates: dict) -> Optional[dict]:
    targets = _TARGET_STORE.get(project_id)
    if not targets:
        return None
    for t in targets:
        if t["id"] == target_id:
            # Only allow status and notes updates to protect evidence integrity
            allowed = {"status", "notes", "field_notes", "assigned_to", "follow_up_date"}
            for k, v in updates.items():
                if k in allowed:
                    t[k] = v
            return t
    return None


# ---------------------------------------------------------------------------
# Project store helper (try project_engine, fall back gracefully)
# ---------------------------------------------------------------------------
def _get_project(project_id: str) -> Optional[dict]:
    try:
        from project_engine import _load
        return _load(project_id)
    except Exception as exc:
        logger.warning(f"Could not load project from project_engine: {exc}")
        return None


# ---------------------------------------------------------------------------
# Flask endpoints
# ---------------------------------------------------------------------------
@target_gen_app.route("/api/targets/generate", methods=["POST", "OPTIONS"])
def endpoint_generate():
    """
    POST /api/targets/generate
    Body: {"project_id": "<uuid>"}

    Fetches the project from project_engine, runs target generation,
    caches results, and returns the target list.
    """
    if request.method == "OPTIONS":
        return jsonify({}), 200

    try:
        body = request.get_json(force=True, silent=True) or {}
    except Exception:
        body = {}

    project_id = body.get("project_id") or body.get("id")
    if not project_id:
        return jsonify({"error": "project_id is required"}), 400

    project = _get_project(project_id)
    if not project:
        return jsonify({"error": f"Project {project_id!r} not found"}), 404

    scan_count = len(project.get("scan_results") or [])
    if scan_count == 0:
        return jsonify({
            "project_id":   project_id,
            "targets":      [],
            "count":        0,
            "message":      "No scan results available. Run /api/project/<id>/analyze first.",
        })

    targets = generate_targets(project)
    _store_targets(project_id, targets)

    # Also persist back to project if project_engine supports it
    try:
        from project_engine import _save
        project["targets"] = targets
        _save(project)
    except Exception as exc:
        logger.warning(f"Could not persist targets to project_engine: {exc}")

    return jsonify({
        "project_id":   project_id,
        "scan_count":   scan_count,
        "targets":      targets,
        "count":        len(targets),
        "evidence_quality": "E0",
        "note": (
            "Targets are based on satellite spectral evidence only (E0). "
            "All targets require ground verification before resource estimation."
        ),
    })


@target_gen_app.route("/api/targets/<project_id>", methods=["GET", "OPTIONS"])
def endpoint_get_targets(project_id: str):
    """
    GET /api/targets/<project_id>
    Returns stored targets for the given project.
    """
    if request.method == "OPTIONS":
        return jsonify({}), 200

    # Try in-memory store first, then project_engine
    targets = _load_targets(project_id)
    if not targets:
        project = _get_project(project_id)
        if project:
            targets = project.get("targets") or []
            if targets:
                _store_targets(project_id, targets)

    if not targets and not _get_project(project_id):
        return jsonify({"error": f"Project {project_id!r} not found"}), 404

    return jsonify({
        "project_id": project_id,
        "targets":    targets,
        "count":      len(targets),
    })


@target_gen_app.route("/api/targets/<project_id>/<target_id>", methods=["PUT", "OPTIONS"])
def endpoint_update_target(project_id: str, target_id: str):
    """
    PUT /api/targets/<project_id>/<target_id>
    Body: {"status": "FIELD_VERIFIED" | "REJECTED" | "IN_PROGRESS" | ..., "notes": "..."}

    Updates mutable fields on a target. Evidence fields (supporting_observations,
    ml_rank, etc.) cannot be updated via this endpoint to protect data integrity.
    """
    if request.method == "OPTIONS":
        return jsonify({}), 200

    try:
        body = request.get_json(force=True, silent=True) or {}
    except Exception:
        body = {}

    updated = _update_target(project_id, target_id, body)
    if updated is None:
        # Try loading from project_engine first
        project = _get_project(project_id)
        if project:
            targets = project.get("targets") or []
            _store_targets(project_id, targets)
            updated = _update_target(project_id, target_id, body)

    if updated is None:
        return jsonify({"error": f"Target {target_id!r} not found in project {project_id!r}"}), 404

    # Persist back
    try:
        from project_engine import _load, _save
        project = _load(project_id)
        if project:
            project["targets"] = _load_targets(project_id)
            _save(project)
    except Exception as exc:
        logger.warning(f"Could not persist target update: {exc}")

    return jsonify({
        "project_id": project_id,
        "target":     updated,
        "updated":    True,
    })


# ---------------------------------------------------------------------------
# Module-level alias
# ---------------------------------------------------------------------------
app = target_gen_app
