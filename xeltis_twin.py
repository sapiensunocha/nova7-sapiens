"""
xeltis_twin.py — 3D Digital Twin Engine (Priority 4)
Provides structured JSON (block model, geological surfaces, viewer config)
for a Three.js / Cesium frontend. Pure-Python IDW grade interpolation.
Flask Blueprint exposed as `app` for _try_import() compatibility.
"""

import math
import logging
from flask import Blueprint, jsonify, request

# Import sibling store for drillhole data (optional — gracefully absent)
try:
    from xeltis_drillhole import _COLLARS, _ASSAYS, _LITHOS
    _DRILLHOLE_AVAILABLE = True
except ImportError:
    _COLLARS = {}
    _ASSAYS  = {}
    _LITHOS  = {}
    _DRILLHOLE_AVAILABLE = False

logger = logging.getLogger("XELTIS_TWIN")

# ── Blueprint ─────────────────────────────────────────────────────────────────
twin_app = Blueprint("twin", __name__)

# Alias expected by _try_import()
app = twin_app

# ── Constants ─────────────────────────────────────────────────────────────────
MAX_BLOCKS = 8000          # 20 × 20 × 20 hard cap

ORE_THRESHOLDS = {
    "HIGH":   2.0,
    "MEDIUM": 0.8,
    "LOW":    0.3,
    # < 0.3 → WASTE
}

COLOUR_SCALE = {
    "WASTE":  "#4a4a4a",
    "LOW":    "#2196F3",
    "MEDIUM": "#FF9800",
    "HIGH":   "#F44336",
}


# ── Pure-Python IDW helpers ───────────────────────────────────────────────────

def _dist3d(ax, ay, az, bx, by, bz):
    """Euclidean distance between two 3D points."""
    return math.sqrt((ax - bx) ** 2 + (ay - by) ** 2 + (az - bz) ** 2)


def _idw_grade(bx, by, bz, samples, search_radius_m, power=2):
    """
    Inverse-distance weighted grade interpolation (pure Python).
    samples: list of (x, y, z, gold_gt)
    Returns interpolated gold_gt, or 0.0 if no samples within radius.
    """
    weighted_sum = 0.0
    weight_sum   = 0.0

    for sx, sy, sz, grade in samples:
        d = _dist3d(bx, by, bz, sx, sy, sz)
        if d == 0.0:
            # Sample sits exactly on block centroid — return its grade directly
            return grade
        if d <= search_radius_m:
            w = 1.0 / (d ** power)
            weighted_sum += grade * w
            weight_sum   += w

    if weight_sum == 0.0:
        return 0.0
    return weighted_sum / weight_sum


def _classify_ore(gold_gt):
    if gold_gt >= ORE_THRESHOLDS["HIGH"]:
        return "HIGH"
    if gold_gt >= ORE_THRESHOLDS["MEDIUM"]:
        return "MEDIUM"
    if gold_gt >= ORE_THRESHOLDS["LOW"]:
        return "LOW"
    return "WASTE"


def _estimated_tonnes(block_size_m, gold_gt):
    """Very rough tonnage estimate: volume × assumed density 2.7 t/m³."""
    volume = block_size_m ** 3
    density = 2.7  # t/m³ typical hard rock
    return round(volume * density, 2)


def _build_assay_samples(project_id):
    """
    Collect (x, y, z_mid, gold_gt) sample points from all holes in a project.
    z_mid is approximated from collar z minus the midpoint depth (vertical hole assumption).
    """
    proj_collars = _COLLARS.get(project_id, {})
    samples = []

    for hole_id, collar in proj_collars.items():
        cx, cy, cz = collar["x"], collar["y"], collar["z"]
        for assay in _ASSAYS.get(hole_id, []):
            if assay["gold_gt"] == 0.0:
                continue
            mid_depth = (assay["depth_from_m"] + assay["depth_to_m"]) / 2.0
            # Simplified: treat hole as vertical (dip = -90°)
            dip_rad = math.radians(abs(collar.get("dip_deg", -90.0)))
            az_rad  = math.radians(collar.get("azimuth_deg", 0.0))
            # Downhole vector components
            dx = mid_depth * math.sin(az_rad) * math.cos(dip_rad)
            dy = mid_depth * math.cos(az_rad) * math.cos(dip_rad)
            dz = -mid_depth * math.sin(dip_rad)
            samples.append((cx + dx, cy + dy, cz + dz, assay["gold_gt"]))

    return samples


# ══════════════════════════════════════════════════════════════════════════════
# BLOCK MODEL endpoint
# ══════════════════════════════════════════════════════════════════════════════

@twin_app.route("/api/twin/blockmodel", methods=["POST"])
def build_blockmodel():
    """
    Build a 3-D block model using IDW interpolation from drillhole assay data.

    Request body (JSON):
        project_id      – string (required)
        origin          – {x, y, z} model origin (required)
        block_size_m    – float, side length of each cubic block in metres
        nx, ny, nz      – grid dimensions (each max 20; product max 8000)
        search_radius_m – IDW search sphere radius (default 50 m)
    """
    body = request.get_json(silent=True) or {}

    project_id = (body.get("project_id") or "").strip()
    if not project_id:
        return jsonify({"error": "project_id is required"}), 400

    if project_id not in _COLLARS or not _COLLARS[project_id]:
        return jsonify({
            "error": f"No drillhole data found for project '{project_id}'. "
                     "Please add collar and assay records first via /api/drillhole/."
        }), 404

    origin = body.get("origin", {})
    ox = float(origin.get("x", 0.0))
    oy = float(origin.get("y", 0.0))
    oz = float(origin.get("z", 0.0))

    block_size_m    = max(0.1, float(body.get("block_size_m", 5.0)))
    nx              = min(20, max(1, int(body.get("nx", 10))))
    ny              = min(20, max(1, int(body.get("ny", 10))))
    nz              = min(20, max(1, int(body.get("nz", 10))))
    search_radius_m = float(body.get("search_radius_m", 50.0))

    total_blocks = nx * ny * nz
    if total_blocks > MAX_BLOCKS:
        return jsonify({
            "error": f"Grid too large: {nx}×{ny}×{nz}={total_blocks} blocks. Max is {MAX_BLOCKS}."
        }), 400

    samples = _build_assay_samples(project_id)

    blocks      = []
    ore_counts  = {"WASTE": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0}
    block_num   = 0

    for iz in range(nz):
        for iy in range(ny):
            for ix in range(nx):
                # Block centroid
                bx = ox + (ix + 0.5) * block_size_m
                by = oy + (iy + 0.5) * block_size_m
                bz = oz - (iz + 0.5) * block_size_m   # z decreases with depth

                gold_gt   = _idw_grade(bx, by, bz, samples, search_radius_m)
                gold_gt   = round(gold_gt, 4)
                ore_class = _classify_ore(gold_gt)
                ore_counts[ore_class] += 1

                blocks.append({
                    "block_id":        block_num,
                    "x":               round(bx, 2),
                    "y":               round(by, 2),
                    "z":               round(bz, 2),
                    "gold_gt":         gold_gt,
                    "copper_pct":      0.0,   # extend later via copper IDW if needed
                    "estimated_tonnes": _estimated_tonnes(block_size_m, gold_gt),
                    "ore_class":       ore_class,
                })
                block_num += 1

    total = total_blocks
    ore_summary = {
        "waste_pct":  round(ore_counts["WASTE"]  / total * 100, 2),
        "low_pct":    round(ore_counts["LOW"]    / total * 100, 2),
        "medium_pct": round(ore_counts["MEDIUM"] / total * 100, 2),
        "high_pct":   round(ore_counts["HIGH"]   / total * 100, 2),
        "total_blocks": total,
        "ore_counts":   ore_counts,
    }

    logger.info(
        f"Block model built: project={project_id} grid={nx}×{ny}×{nz} "
        f"blocks={total} HIGH={ore_counts['HIGH']}"
    )

    return jsonify({
        "project_id":  project_id,
        "blocks":      blocks,
        "ore_summary": ore_summary,
    })


# ══════════════════════════════════════════════════════════════════════════════
# GEOLOGICAL SURFACES endpoint
# ══════════════════════════════════════════════════════════════════════════════

@twin_app.route("/api/twin/surfaces/<project_id>", methods=["GET"])
def get_surfaces(project_id):
    """
    Derive simplified geological contact surfaces from lithology data.
    Returns the top-of-unit elevation points per rock type, computed from
    collar z minus depth_from_m (vertical projection approximation).
    """
    proj_collars = _COLLARS.get(project_id)
    if not proj_collars:
        return jsonify({"project_id": project_id, "surfaces": [], "rock_types": [],
                        "note": "No drillhole data yet."}), 200

    # Accumulate elevation points per rock type
    surface_map = {}   # rock_type → [{"x":…, "y":…, "z":…}, …]

    for hole_id, collar in proj_collars.items():
        cx, cy, cz = collar["x"], collar["y"], collar["z"]
        for litho in _LITHOS.get(hole_id, []):
            rock = litho.get("rock_type", "Unknown")
            # Top of unit = collar_z − depth_from_m (vertical approximation)
            z_top = cz - litho["depth_from_m"]
            surface_map.setdefault(rock, []).append({
                "x": round(cx, 2),
                "y": round(cy, 2),
                "z": round(z_top, 2),
            })

    surfaces = []
    for surf_id, (rock_type, pts) in enumerate(surface_map.items()):
        surfaces.append({
            "surface_id":       surf_id,
            "rock_type":        rock_type,
            "elevation_points": pts,
            "point_count":      len(pts),
        })

    return jsonify({
        "project_id": project_id,
        "surfaces":   surfaces,
        "count":      len(surfaces),
    })


# ══════════════════════════════════════════════════════════════════════════════
# VIEWER CONFIG endpoint
# ══════════════════════════════════════════════════════════════════════════════

@twin_app.route("/api/twin/viewer-config/<project_id>", methods=["GET"])
def viewer_config(project_id):
    """
    Return viewer configuration JSON for a Three.js / Cesium frontend.
    Includes bounding extent derived from collar coordinates, legend, and colour scale.
    """
    proj_collars = _COLLARS.get(project_id)
    if not proj_collars:
        return jsonify({
            "project_id": project_id,
            "has_data": False,
            "extent": None,
            "suggested_block_size": 10.0,
            "collar_count": 0,
            "legend": {},
            "note": "No drillhole data yet. Add drill collars via /api/drillhole/collar to enable 3D twin."
        }), 200

    xs = [c["x"] for c in proj_collars.values()]
    ys = [c["y"] for c in proj_collars.values()]
    zs = [c["z"] for c in proj_collars.values()]
    depths = [c.get("total_depth_m", 0.0) for c in proj_collars.values()]
    max_depth = max(depths) if depths else 0.0

    # Default block size suggestion: ~5% of the smallest plan extent
    plan_range = max(max(xs) - min(xs), max(ys) - min(ys)) if len(xs) > 1 else 100.0
    suggested_block_size = max(1.0, round(plan_range * 0.05, 1))

    extent = {
        "min_x": round(min(xs), 2),
        "max_x": round(max(xs), 2),
        "min_y": round(min(ys), 2),
        "max_y": round(max(ys), 2),
        "min_z": round(min(zs) - max_depth, 2),
        "max_z": round(max(zs), 2),
    }

    legend = [
        {"class": "WASTE",  "label": "Waste (<0.3 g/t Au)",      "colour": COLOUR_SCALE["WASTE"]},
        {"class": "LOW",    "label": "Low grade (0.3–0.8 g/t)",  "colour": COLOUR_SCALE["LOW"]},
        {"class": "MEDIUM", "label": "Medium grade (0.8–2.0 g/t)","colour": COLOUR_SCALE["MEDIUM"]},
        {"class": "HIGH",   "label": "High grade (>2.0 g/t Au)", "colour": COLOUR_SCALE["HIGH"]},
    ]

    return jsonify({
        "project_id":    project_id,
        "extent":        extent,
        "block_size_m":  suggested_block_size,
        "hole_count":    len(proj_collars),
        "legend":        legend,
        "colour_scale":  COLOUR_SCALE,
        "ore_thresholds": ORE_THRESHOLDS,
        "drillhole_api_base": "/api/drillhole",
        "twin_api_base":      "/api/twin",
    })
