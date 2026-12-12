"""
xeltis_drillhole.py — Drillhole Database Engine (Priority 4)
Industry-standard COLLAR / SURVEY / ASSAY / LITHOLOGY in-memory store.
Flask Blueprint exposed as `app` for _try_import() compatibility.
"""

import uuid
import logging
from flask import Blueprint, jsonify, request

logger = logging.getLogger("XELTIS_DRILLHOLE")

# ── Blueprint ─────────────────────────────────────────────────────────────────
drillhole_app = Blueprint("drillhole", __name__)

# ── Alias expected by _try_import() ------------------------------------------
app = drillhole_app

# ── In-memory stores  ─────────────────────────────────────────────────────────
# Structure: {project_id: {hole_id: {...}}}
_COLLARS    = {}   # project_id → {hole_id: collar_dict}
_SURVEYS    = {}   # hole_id    → [survey_dict, ...]
_ASSAYS     = {}   # hole_id    → [assay_dict,  ...]
_LITHOS     = {}   # hole_id    → [litho_dict,  ...]


# ── Helpers ───────────────────────────────────────────────────────────────────

def _new_id():
    return uuid.uuid4().hex[:12]


def _collars_for(project_id):
    return _COLLARS.setdefault(project_id, {})


def _require_hole(project_id, hole_id):
    proj = _COLLARS.get(project_id, {})
    if hole_id not in proj:
        return None
    return proj[hole_id]


# ══════════════════════════════════════════════════════════════════════════════
# COLLAR endpoints
# ══════════════════════════════════════════════════════════════════════════════

@drillhole_app.route("/api/drillhole/collar", methods=["POST"])
def add_collar():
    body = request.get_json(silent=True) or {}

    project_id  = (body.get("project_id") or "").strip()
    if not project_id:
        return jsonify({"error": "project_id is required"}), 400

    hole_id = _new_id()

    collar = {
        "hole_id":       hole_id,
        "project_id":    project_id,
        "hole_name":     body.get("hole_name", f"DDH{len(_collars_for(project_id)) + 1:03d}"),
        "x":             float(body.get("x", 0.0)),
        "y":             float(body.get("y", 0.0)),
        "z":             float(body.get("z", 0.0)),
        "azimuth_deg":   float(body.get("azimuth_deg", 0.0)),
        "dip_deg":       float(body.get("dip_deg", -90.0)),
        "total_depth_m": float(body.get("total_depth_m", 0.0)),
        "drill_date":    body.get("drill_date", ""),
        "drill_type":    body.get("drill_type", "DD"),   # RC/DD/AC/RAB
        "comments":      body.get("comments", ""),
    }

    _collars_for(project_id)[hole_id] = collar
    logger.info(f"Collar added: {hole_id} in project {project_id}")
    return jsonify({"hole_id": hole_id, "collar": collar}), 201


@drillhole_app.route("/api/drillhole/collars/<project_id>", methods=["GET"])
def get_collars(project_id):
    proj = _COLLARS.get(project_id)
    if proj is None:
        return jsonify({"error": f"No collars found for project '{project_id}'"}), 404
    return jsonify({"project_id": project_id, "collars": list(proj.values())})


# ══════════════════════════════════════════════════════════════════════════════
# SURVEY endpoints
# ══════════════════════════════════════════════════════════════════════════════

@drillhole_app.route("/api/drillhole/survey", methods=["POST"])
def add_survey():
    body = request.get_json(silent=True) or {}

    project_id = (body.get("project_id") or "").strip()
    hole_id    = (body.get("hole_id")    or "").strip()
    if not project_id or not hole_id:
        return jsonify({"error": "project_id and hole_id are required"}), 400
    if _require_hole(project_id, hole_id) is None:
        return jsonify({"error": f"Hole '{hole_id}' not found in project '{project_id}'"}), 404

    survey = {
        "survey_id":    _new_id(),
        "hole_id":      hole_id,
        "project_id":   project_id,
        "depth_from_m": float(body.get("depth_from_m", 0.0)),
        "azimuth_deg":  float(body.get("azimuth_deg", 0.0)),
        "dip_deg":      float(body.get("dip_deg", -90.0)),
    }

    _SURVEYS.setdefault(hole_id, []).append(survey)
    return jsonify({"survey_id": survey["survey_id"]}), 201


# ══════════════════════════════════════════════════════════════════════════════
# ASSAY endpoints
# ══════════════════════════════════════════════════════════════════════════════

@drillhole_app.route("/api/drillhole/assay", methods=["POST"])
def add_assay():
    body = request.get_json(silent=True) or {}

    project_id = (body.get("project_id") or "").strip()
    hole_id    = (body.get("hole_id")    or "").strip()
    if not project_id or not hole_id:
        return jsonify({"error": "project_id and hole_id are required"}), 400
    if _require_hole(project_id, hole_id) is None:
        return jsonify({"error": f"Hole '{hole_id}' not found in project '{project_id}'"}), 404

    depth_from = float(body.get("depth_from_m", 0.0))
    depth_to   = float(body.get("depth_to_m",   0.0))
    if depth_to <= depth_from:
        return jsonify({"error": "depth_to_m must be greater than depth_from_m"}), 400

    assay = {
        "assay_id":        _new_id(),
        "hole_id":         hole_id,
        "project_id":      project_id,
        "depth_from_m":    depth_from,
        "depth_to_m":      depth_to,
        "length_m":        round(depth_to - depth_from, 4),
        "gold_gt":         float(body.get("gold_gt",    0.0)),
        "silver_gt":       float(body.get("silver_gt",  0.0)),
        "copper_pct":      float(body.get("copper_pct", 0.0)),
        "lead_pct":        float(body.get("lead_pct",   0.0)),
        "zinc_pct":        float(body.get("zinc_pct",   0.0)),
        "iron_pct":        float(body.get("iron_pct",   0.0)),
        "custom_elements": body.get("custom_elements", {}),
    }

    _ASSAYS.setdefault(hole_id, []).append(assay)
    return jsonify({"assay_id": assay["assay_id"]}), 201


@drillhole_app.route("/api/drillhole/assay/<hole_id>", methods=["GET"])
def get_assays(hole_id):
    intervals = _ASSAYS.get(hole_id)
    if not intervals:
        return jsonify({"hole_id": hole_id, "assays": []})
    sorted_intervals = sorted(intervals, key=lambda a: a["depth_from_m"])
    return jsonify({"hole_id": hole_id, "assays": sorted_intervals})


# ══════════════════════════════════════════════════════════════════════════════
# LITHOLOGY endpoints
# ══════════════════════════════════════════════════════════════════════════════

@drillhole_app.route("/api/drillhole/lithology", methods=["POST"])
def add_lithology():
    body = request.get_json(silent=True) or {}

    project_id = (body.get("project_id") or "").strip()
    hole_id    = (body.get("hole_id")    or "").strip()
    if not project_id or not hole_id:
        return jsonify({"error": "project_id and hole_id are required"}), 400
    if _require_hole(project_id, hole_id) is None:
        return jsonify({"error": f"Hole '{hole_id}' not found in project '{project_id}'"}), 404

    litho = {
        "litho_id":     _new_id(),
        "hole_id":      hole_id,
        "project_id":   project_id,
        "depth_from_m": float(body.get("depth_from_m", 0.0)),
        "depth_to_m":   float(body.get("depth_to_m",   0.0)),
        "rock_type":    body.get("rock_type",  "Unknown"),
        "weathering":   body.get("weathering", "Fresh"),   # Fresh/Slightly/Moderately/Highly/Completely
        "structure":    body.get("structure",  ""),
        "colour":       body.get("colour",     ""),
        "comments":     body.get("comments",   ""),
    }

    _LITHOS.setdefault(hole_id, []).append(litho)
    return jsonify({"litho_id": litho["litho_id"]}), 201


# ══════════════════════════════════════════════════════════════════════════════
# COMPOSITE endpoint
# ══════════════════════════════════════════════════════════════════════════════

@drillhole_app.route("/api/drillhole/composite/<hole_id>", methods=["GET"])
def get_composite(hole_id):
    """
    Merge consecutive assay intervals where gold_gt >= cutoff (default 0.5 g/t).
    Returns composite intervals with weighted-average Au grade.
    """
    try:
        cutoff = float(request.args.get("cutoff", 0.5))
    except ValueError:
        return jsonify({"error": "cutoff must be a number"}), 400

    intervals = sorted(_ASSAYS.get(hole_id, []), key=lambda a: a["depth_from_m"])

    composites = []
    current    = None   # {from_m, to_m, weighted_sum, weight_sum}

    for interval in intervals:
        grade = interval["gold_gt"]
        length = interval["length_m"]

        if grade >= cutoff:
            if current is None:
                current = {
                    "from_m":        interval["depth_from_m"],
                    "to_m":          interval["depth_to_m"],
                    "weighted_sum":  grade * length,
                    "weight_sum":    length,
                }
            else:
                # Merge: extend if the intervals are contiguous (or overlap)
                current["to_m"]         = interval["depth_to_m"]
                current["weighted_sum"] += grade * length
                current["weight_sum"]  += length
        else:
            if current is not None:
                _flush_composite(current, composites)
                current = None

    if current is not None:
        _flush_composite(current, composites)

    return jsonify({
        "hole_id":            hole_id,
        "cutoff_gt":          cutoff,
        "composite_intervals": composites,
        "total_composites":   len(composites),
    })


def _flush_composite(current, out_list):
    length = round(current["to_m"] - current["from_m"], 4)
    avg_au = round(current["weighted_sum"] / current["weight_sum"], 4) if current["weight_sum"] else 0.0
    out_list.append({
        "from_m":               current["from_m"],
        "to_m":                 current["to_m"],
        "length_m":             length,
        "weighted_avg_gold_gt": avg_au,
        "metal_accumulation_gt_m": round(avg_au * length, 4),
    })


# ══════════════════════════════════════════════════════════════════════════════
# SUMMARY endpoint
# ══════════════════════════════════════════════════════════════════════════════

@drillhole_app.route("/api/drillhole/summary/<project_id>", methods=["GET"])
def get_summary(project_id):
    proj = _COLLARS.get(project_id)
    if not proj:
        return jsonify({"error": f"No drillhole data for project '{project_id}'"}), 404

    hole_count     = len(proj)
    total_metres   = sum(c.get("total_depth_m", 0.0) for c in proj.values())
    peak_au        = 0.0
    all_au_above   = []

    cutoff = 0.5  # default composite cutoff for summary

    for hole_id in proj:
        for a in _ASSAYS.get(hole_id, []):
            au = a.get("gold_gt", 0.0)
            if au > peak_au:
                peak_au = au
            if au >= cutoff:
                all_au_above.append(au)

    avg_au_above = (sum(all_au_above) / len(all_au_above)) if all_au_above else 0.0

    return jsonify({
        "project_id":           project_id,
        "hole_count":           hole_count,
        "total_metres_drilled": round(total_metres, 2),
        "peak_gold_gt":         round(peak_au, 4),
        "avg_gold_gt_above_cutoff": round(avg_au_above, 4),
        "cutoff_gt":            cutoff,
        "holes":                list(proj.keys()),
    })
