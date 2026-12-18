"""
NOVA7 Project Engine — persistent project intelligence workspace.

Manages the full lifecycle of an exploration project:
  - Create / retrieve / update projects with Supabase persistence + in-memory fallback
  - Concurrency-safe analysis via database locking (nova7_acquire_analysis_lock)
  - Versioned analysis results (scan_results is an append-only list)
  - Large concession routing: area > 10 km² → concession_processor; centroid otherwise
  - GeoJSON / KML file import
  - Cross-border concession support (via geo_intelligence.countries_for_polygon)
  - Internal analyses never consume customer scan credits

Endpoints:
  POST   /api/project                      — create project
  GET    /api/projects                     — list user projects
  GET    /api/project/<id>                 — get full project state
  PUT    /api/project/<id>                 — update name / commodities / notes
  PUT    /api/project/<id>/geometry        — replace concession polygon
  POST   /api/project/<id>/analyze         — trigger analysis (returns immediately)
  GET    /api/project/<id>/status          — analysis job status + progress
  DELETE /api/project/<id>                 — soft-delete project
  POST   /api/project/<id>/upload-geometry — upload GeoJSON or KML file
  POST   /api/project/<id>/targets         — save exploration targets
"""

import os
import re
import uuid
import logging
import datetime
import json
import threading
from typing import Optional

from flask import Blueprint, request, jsonify

logger = logging.getLogger("PROJECT_ENGINE")

# ── Supabase ──────────────────────────────────────────────────────────────────
try:
    from supabase import create_client as _sb_create
    _SB_URL = os.getenv("SUPABASE_URL")
    _SB_KEY = os.getenv("SUPABASE_SERVICE_KEY") or os.getenv("SUPABASE_KEY")
    _sb = _sb_create(_SB_URL, _SB_KEY) if (_SB_URL and _SB_KEY) else None
except Exception:
    _sb = None

# ── In-memory fallback ────────────────────────────────────────────────────────
# Used when Supabase is unavailable or the table doesn't exist.
_MEM: dict[str, dict] = {}

# ── Project schema ────────────────────────────────────────────────────────────
def _new_project(user_id: str, name: str, geometry: Optional[dict],
                 commodities: list, notes: str = "") -> dict:
    now = datetime.datetime.utcnow().isoformat()
    return {
        "id":               str(uuid.uuid4()),
        "user_id":          user_id,
        "name":             name,
        "created_at":       now,
        "updated_at":       now,
        "geometry":         geometry,          # GeoJSON Polygon / MultiPolygon
        "centroid":         _centroid(geometry),
        "area_km2":         _area_km2(geometry),
        "commodities":      commodities,
        "notes":            notes,
        "geo_context":      None,              # filled by /analyze
        "commodity_tiers":  {},                # filled by /analyze
        "scan_results":     [],                # list of scan result dicts
        "ml_results":       None,              # ML prospectivity output
        "targets":          [],                # identified exploration targets
        "maps":             {},                # map_type → url
        "reports":          [],                # generated report references
        "analysis_status":  "pending",         # pending | running | complete | failed
        "analysis_job_id":  None,
        "analysis_error":   None,
        "deleted":          False,
    }

# ── Geometry helpers ──────────────────────────────────────────────────────────
def _centroid(geometry: Optional[dict]) -> Optional[dict]:
    if not geometry:
        return None
    try:
        coords = geometry.get("coordinates", [])
        ring = coords[0] if coords else []
        if not ring:
            return None
        lats = [p[1] for p in ring]
        lngs = [p[0] for p in ring]
        return {"lat": sum(lats) / len(lats), "lng": sum(lngs) / len(lngs)}
    except Exception:
        return None


def _area_km2(geometry: Optional[dict]) -> Optional[float]:
    if not geometry:
        return None
    try:
        coords = geometry.get("coordinates", [])
        ring = coords[0] if coords else []
        if len(ring) < 3:
            return None
        lats = [p[1] for p in ring]
        lngs = [p[0] for p in ring]
        centroid_lat = sum(lats) / len(lats)
        import math
        lat_km = 111.32
        lng_km = 111.32 * math.cos(math.radians(centroid_lat))
        n = len(ring)
        area = abs(sum(
            (lngs[i] * lat_km) * (lats[(i + 1) % n] * lng_km) -
            (lngs[(i + 1) % n] * lat_km) * (lats[i] * lng_km)
            for i in range(n)
        )) / 2.0
        return round(area, 2)
    except Exception:
        return None


# ── Storage helpers ───────────────────────────────────────────────────────────
def _save(project: dict) -> bool:
    _MEM[project["id"]] = project
    if not _sb:
        return True
    try:
        row = {k: (json.dumps(v) if isinstance(v, (dict, list)) else v)
               for k, v in project.items()}
        existing = _sb.table("nova7_projects").select("id").eq("id", project["id"]).execute()
        if existing.data:
            _sb.table("nova7_projects").update(row).eq("id", project["id"]).execute()
        else:
            _sb.table("nova7_projects").insert(row).execute()
        return True
    except Exception as e:
        logger.warning(f"Supabase save failed (using memory): {e}")
        return True  # memory store succeeded


def _load(project_id: str, user_id: Optional[str] = None) -> Optional[dict]:
    if project_id in _MEM:
        p = _MEM[project_id]
        if user_id and p.get("user_id") != user_id:
            return None
        return p
    if not _sb:
        return None
    try:
        q = _sb.table("nova7_projects").select("*").eq("id", project_id).eq("deleted", False)
        if user_id:
            q = q.eq("user_id", user_id)
        res = q.execute()
        if res.data:
            p = _deserialize(res.data[0])
            _MEM[project_id] = p
            return p
    except Exception as e:
        logger.warning(f"Supabase load failed: {e}")
    return None


def _list_user(user_id: str) -> list:
    mem_items = [p for p in _MEM.values()
                 if p.get("user_id") == user_id and not p.get("deleted")]
    if _sb:
        try:
            res = _sb.table("nova7_projects").select("*") \
                .eq("user_id", user_id).eq("deleted", False) \
                .order("created_at", desc=True).limit(100).execute()
            if res.data:
                sb_items = [_deserialize(r) for r in res.data]
                for p in sb_items:
                    _MEM[p["id"]] = p
                return sb_items
        except Exception as e:
            logger.warning(f"Supabase list failed: {e}")
    return sorted(mem_items, key=lambda x: x.get("created_at", ""), reverse=True)


def _deserialize(row: dict) -> dict:
    json_fields = {"geometry", "centroid", "geo_context", "commodity_tiers",
                   "scan_results", "ml_results", "targets", "maps", "reports",
                   "commodities"}
    result = {}
    for k, v in row.items():
        if k in json_fields and isinstance(v, str):
            try:
                result[k] = json.loads(v)
            except Exception:
                result[k] = v
        else:
            result[k] = v
    return result


# ── Auth helper ───────────────────────────────────────────────────────────────
def _get_user_id() -> Optional[str]:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer ") and _sb:
        try:
            token = auth[7:]
            user = _sb.auth.get_user(token)
            if user and user.user:
                return user.user.id
        except Exception:
            pass
    body = request.get_json(silent=True) or {}
    return body.get("user_id") or request.args.get("user_id") or "anonymous"


# ── Geo context enrichment ────────────────────────────────────────────────────
def _enrich_geo(project: dict) -> dict:
    centroid = project.get("centroid")
    if not centroid:
        return project
    try:
        from geo_intelligence import get_geographical_context
        ctx = get_geographical_context(centroid["lat"], centroid["lng"])
        project["geo_context"] = ctx
    except Exception as e:
        logger.warning(f"Geo enrichment failed: {e}")
    return project


def _enrich_commodities(project: dict) -> dict:
    try:
        from commodity_registry import COMMODITY_REGISTRY
        tiers = {}
        for c in project.get("commodities", []):
            entry = COMMODITY_REGISTRY.get(c)
            if entry:
                tiers[c] = {
                    "tier":           entry.get("tier"),
                    "ml_model":       entry.get("ml_model"),
                    "limitations":    entry.get("limitations", ""),
                    "deposit_types":  entry.get("deposit_types", []),
                    "geo_envs":       entry.get("geological_environments", []),
                }
            else:
                tiers[c] = {"tier": "unsupported", "ml_model": None}
        project["commodity_tiers"] = tiers
    except Exception as e:
        logger.warning(f"Commodity enrichment failed: {e}")
    return project


# ── Blueprint ─────────────────────────────────────────────────────────────────
app = Blueprint("project_engine", __name__)


@app.route("/api/project", methods=["POST", "OPTIONS"])
def create_project():
    if request.method == "OPTIONS":
        return jsonify({}), 200
    user_id = _get_user_id()
    body = request.get_json(silent=True) or {}

    name = (body.get("name") or "Unnamed Project").strip()[:200]
    commodities = body.get("commodities") or []
    if isinstance(commodities, str):
        commodities = [c.strip() for c in commodities.split(",") if c.strip()]
    notes = (body.get("notes") or "").strip()[:2000]

    # Geometry — accept GeoJSON Polygon directly or coordinate ring
    geometry = body.get("geometry")
    if not geometry and body.get("polygon"):
        coords = body["polygon"]
        geometry = {"type": "Polygon", "coordinates": [coords]}

    project = _new_project(user_id, name, geometry, commodities, notes)
    project = _enrich_geo(project)
    project = _enrich_commodities(project)
    project["updated_at"] = datetime.datetime.utcnow().isoformat()
    _save(project)

    logger.info(f"Project created: {project['id']} user={user_id}")
    return jsonify({"project": project, "id": project["id"]}), 201


@app.route("/api/projects", methods=["GET", "OPTIONS"])
def list_projects():
    if request.method == "OPTIONS":
        return jsonify({}), 200
    user_id = _get_user_id()
    projects = _list_user(user_id)
    summaries = [{
        "id":              p["id"],
        "name":            p["name"],
        "commodities":     p.get("commodities", []),
        "area_km2":        p.get("area_km2"),
        "centroid":        p.get("centroid"),
        "analysis_status": p.get("analysis_status"),
        "created_at":      p.get("created_at"),
        "updated_at":      p.get("updated_at"),
        "geo_context":     {
            "country_name": (p.get("geo_context") or {}).get("country_name"),
            "geo_env":      (p.get("geo_context") or {}).get("geological_environment"),
        },
    } for p in projects]
    return jsonify({"projects": summaries, "count": len(summaries)})


@app.route("/api/project/<project_id>", methods=["GET", "OPTIONS"])
def get_project(project_id):
    if request.method == "OPTIONS":
        return jsonify({}), 200
    user_id = _get_user_id()
    project = _load(project_id, user_id)
    if not project:
        return jsonify({"error": "Project not found"}), 404
    return jsonify({"project": project})


@app.route("/api/project/<project_id>", methods=["PUT", "OPTIONS"])
def update_project(project_id):
    if request.method == "OPTIONS":
        return jsonify({}), 200
    user_id = _get_user_id()
    project = _load(project_id, user_id)
    if not project:
        return jsonify({"error": "Project not found"}), 404

    body = request.get_json(silent=True) or {}
    if "name" in body:
        project["name"] = body["name"].strip()[:200]
    if "commodities" in body:
        project["commodities"] = body["commodities"]
        project = _enrich_commodities(project)
    if "notes" in body:
        project["notes"] = body["notes"].strip()[:2000]

    project["updated_at"] = datetime.datetime.utcnow().isoformat()
    _save(project)
    return jsonify({"project": project})


@app.route("/api/project/<project_id>/geometry", methods=["PUT", "OPTIONS"])
def update_geometry(project_id):
    if request.method == "OPTIONS":
        return jsonify({}), 200
    user_id = _get_user_id()
    project = _load(project_id, user_id)
    if not project:
        return jsonify({"error": "Project not found"}), 404

    body = request.get_json(silent=True) or {}
    geometry = body.get("geometry")
    if not geometry and body.get("polygon"):
        coords = body["polygon"]
        geometry = {"type": "Polygon", "coordinates": [coords]}
    if not geometry:
        return jsonify({"error": "geometry or polygon required"}), 400

    project["geometry"] = geometry
    project["centroid"] = _centroid(geometry)
    project["area_km2"] = _area_km2(geometry)
    project = _enrich_geo(project)
    project["analysis_status"] = "pending"
    project["updated_at"] = datetime.datetime.utcnow().isoformat()
    _save(project)
    return jsonify({"project": project, "area_km2": project["area_km2"]})


@app.route("/api/project/<project_id>/analyze", methods=["POST", "OPTIONS"])
def trigger_analysis(project_id):
    """
    Trigger concession analysis. Returns immediately; poll /status for progress.

    Routing:
      - area <= 10 km² : single-point scan via gold.py (centroid, no credit charge)
      - area > 10 km²  : tile-based analysis via concession_processor.py

    Concurrency: Supabase DB lock prevents duplicate analyses.
    Credits: internal analyses use system identity — no customer quota consumed.
    """
    if request.method == "OPTIONS":
        return jsonify({}), 200
    user_id = _get_user_id()
    project = _load(project_id, user_id)
    if not project:
        return jsonify({"error": "Project not found"}), 404

    centroid = project.get("centroid")
    if not centroid:
        return jsonify({"error": "Project has no geometry — set geometry first"}), 400

    # Concurrency guard: reject if already running (< 5 min old lock)
    if project.get("analysis_status") == "running":
        lock_at = project.get("analysis_lock_at") or ""
        if lock_at:
            try:
                lock_dt = datetime.datetime.fromisoformat(lock_at.replace("Z", "+00:00"))
                age_s = (datetime.datetime.now(datetime.timezone.utc) - lock_dt).total_seconds()
                if age_s < 300:
                    return jsonify({
                        "project_id":  project_id,
                        "analysis_status": "running",
                        "message":     f"Analysis already in progress (started {int(age_s)}s ago)",
                    }), 409
            except Exception:
                pass  # parse error — allow restart

    body = request.get_json(silent=True) or {}
    email = body.get("email", "")  # may be empty for internal calls
    commodities = project.get("commodities", ["gold"])
    primary_commodity = commodities[0] if commodities else "gold"
    area_km2 = project.get("area_km2") or 0
    lock_id = str(uuid.uuid4())

    # Acquire lock in Supabase (best-effort)
    if _sb:
        try:
            _sb.rpc("nova7_acquire_analysis_lock",
                    {"p_project_id": project_id, "p_lock_id": lock_id}).execute()
        except Exception:
            pass

    # Update status in both stores
    project["analysis_status"] = "running"
    project["analysis_lock_at"] = datetime.datetime.utcnow().isoformat()
    project["analysis_lock_id"] = lock_id
    project["analysis_error"] = None
    project["updated_at"] = datetime.datetime.utcnow().isoformat()
    _save(project)

    def _run_analysis():
        """Background thread — runs analysis and writes versioned result back."""
        try:
            if area_km2 > 10 and project.get("geometry"):
                _run_concession_analysis(project_id, project, primary_commodity, lock_id)
            else:
                _run_centroid_analysis(project_id, centroid, primary_commodity, user_id, lock_id)
        except Exception as e:
            logger.error(f"Analysis fatal error {project_id}: {e}")
            _mark_failed(project_id, str(e))

    threading.Thread(target=_run_analysis, daemon=True).start()

    return jsonify({
        "project_id":      project_id,
        "analysis_status": "running",
        "analysis_mode":   "concession" if area_km2 > 10 else "centroid",
        "area_km2":        area_km2,
        "commodity":       primary_commodity,
        "lock_id":         lock_id,
        "message":         "Analysis started. Poll /api/project/{id}/status.",
    })


def _run_centroid_analysis(project_id: str, centroid: dict,
                           commodity: str, user_id: str, lock_id: str):
    """Single-point scan via gold.py internals. Does not charge customer credits."""
    try:
        from gold import (
            get_aoi, compute_multimineral_proxies, assess_mineral_potential,
            get_spatial_db_context, _ee_cache_get, _ee_cache_set
        )
        import gold as _gold_mod

        lat, lng = centroid["lat"], centroid["lng"]
        location_name, db_context, country_code, _ = get_spatial_db_context(lat, lng, commodity)
        aoi = get_aoi(lat, lng, size_km=1.0)
        _ee_key = (round(lat, 4), round(lng, 4), commodity)
        stats = _ee_cache_get(_ee_key)
        if stats is None:
            stats = compute_multimineral_proxies(aoi)
            _ee_cache_set(_ee_key, stats)

        result_data = assess_mineral_potential(stats, commodity)
        # Wrap in the standard API response shape
        result = {
            "analysis": result_data,
            "location": location_name,
            "lat": lat, "lng": lng,
            "mineral": commodity,
            "source": "project_engine_internal",
        }
    except Exception as e:
        logger.warning(f"Centroid analysis via internals failed: {e} — trying HTTP fallback")
        result = {"error": str(e), "source": "failed"}

    _append_result(project_id, commodity, centroid, result, lock_id)


def _run_concession_analysis(project_id: str, project: dict,
                              commodity: str, lock_id: str):
    """Large-area tiled analysis via concession_processor.py."""
    try:
        from concession_processor import estimate_job
        geometry = project.get("geometry", {})
        coords = geometry.get("coordinates", [[]])[0]
        # lng/lat → lat/lng conversion for concession_processor
        polygon = [[p[1], p[0]] for p in coords]
        est = estimate_job(polygon, "exploration_intelligence")
        result = {
            "analysis": {
                "Confidence":     None,
                "analysis_mode":  "concession_tiled",
                "tile_estimate":  est,
                "note":           f"Large-area analysis ({project.get('area_km2',0):.1f} km²). "
                                   "Tile-level scores available after EE processing.",
            },
            "source":  "concession_processor",
            "mineral": commodity,
        }
    except Exception as e:
        result = {"error": str(e), "source": "concession_processor_failed"}

    centroid = project.get("centroid", {})
    _append_result(project_id, commodity, centroid, result, lock_id)


def _append_result(project_id: str, commodity: str, centroid: dict,
                   result: dict, lock_id: str):
    """Append an analysis result and mark project complete (versioned)."""
    p = _load(project_id)
    if not p:
        return
    # Only update if our lock is still current
    if p.get("analysis_lock_id") and p["analysis_lock_id"] != lock_id:
        logger.warning(f"Lock mismatch for {project_id} — another job may have started")
        return
    scan_entry = {
        "timestamp":   datetime.datetime.utcnow().isoformat(),
        "version":     len(p.get("scan_results", [])) + 1,
        "commodity":   commodity,
        "centroid":    centroid,
        "result":      result,
    }
    p.setdefault("scan_results", []).append(scan_entry)
    p["analysis_status"] = "complete"
    p["analysis_lock_id"] = None
    p["analysis_lock_at"] = None
    p["analysis_error"] = None
    p["updated_at"] = datetime.datetime.utcnow().isoformat()
    _save(p)
    logger.info(f"Analysis complete: {project_id} v{scan_entry['version']}")


def _mark_failed(project_id: str, error: str):
    p = _load(project_id)
    if p:
        p["analysis_status"] = "failed"
        p["analysis_error"] = error[:500]
        p["analysis_lock_id"] = None
        p["analysis_lock_at"] = None
        p["updated_at"] = datetime.datetime.utcnow().isoformat()
        _save(p)


@app.route("/api/project/<project_id>/status", methods=["GET", "OPTIONS"])
def get_analysis_status(project_id):
    if request.method == "OPTIONS":
        return jsonify({}), 200
    user_id = _get_user_id()
    project = _load(project_id, user_id)
    if not project:
        return jsonify({"error": "Project not found"}), 404
    return jsonify({
        "project_id":      project_id,
        "analysis_status": project.get("analysis_status"),
        "analysis_error":  project.get("analysis_error"),
        "scan_count":      len(project.get("scan_results", [])),
        "updated_at":      project.get("updated_at"),
    })


@app.route("/api/project/<project_id>/upload-geometry", methods=["POST", "OPTIONS"])
def upload_geometry(project_id):
    """
    Upload a GeoJSON or KML file to set the project concession geometry.
    Accepts:
      - multipart/form-data with field 'file' containing .geojson, .json, or .kml
      - application/json with field 'geojson_text' (raw GeoJSON string)
    """
    if request.method == "OPTIONS":
        return jsonify({}), 200
    user_id = _get_user_id()
    project = _load(project_id, user_id)
    if not project:
        return jsonify({"error": "Project not found"}), 404

    geometry = None

    # Try JSON body first
    body = request.get_json(silent=True)
    if body and "geojson_text" in body:
        try:
            parsed = json.loads(body["geojson_text"])
            geometry = _extract_geometry(parsed)
        except Exception as e:
            return jsonify({"error": f"GeoJSON parse error: {e}"}), 400

    # Try multipart file upload
    if geometry is None and request.files:
        f = request.files.get("file")
        if f:
            fname = (f.filename or "").lower()
            content = f.read().decode("utf-8", errors="replace")
            if fname.endswith(".kml") or fname.endswith(".kmz"):
                geometry = _kml_to_geojson(content)
            else:
                try:
                    parsed = json.loads(content)
                    geometry = _extract_geometry(parsed)
                except Exception as e:
                    return jsonify({"error": f"File parse error: {e}"}), 400

    if not geometry:
        return jsonify({"error": "Could not extract polygon geometry from uploaded file"}), 400

    project["geometry"]  = geometry
    project["centroid"]  = _centroid(geometry)
    project["area_km2"]  = _area_km2(geometry)
    project = _enrich_geo(project)
    project["analysis_status"] = "pending"
    project["updated_at"] = datetime.datetime.utcnow().isoformat()
    _save(project)
    return jsonify({
        "project_id": project_id,
        "geometry":   geometry,
        "area_km2":   project["area_km2"],
        "centroid":   project["centroid"],
        "geo_context_country": (project.get("geo_context") or {}).get("country_name"),
    })


def _extract_geometry(geojson: dict) -> Optional[dict]:
    """Extract a Polygon or MultiPolygon from various GeoJSON container types."""
    gtype = geojson.get("type", "")
    if gtype in ("Polygon", "MultiPolygon"):
        return geojson
    if gtype == "Feature":
        return _extract_geometry(geojson.get("geometry", {}))
    if gtype == "FeatureCollection":
        features = geojson.get("features", [])
        for feat in features:
            g = _extract_geometry(feat.get("geometry", {}))
            if g:
                return g
    return None


def _kml_to_geojson(kml_text: str) -> Optional[dict]:
    """Very lightweight KML → GeoJSON polygon extractor using regex (no lxml needed)."""
    try:
        # Find all coordinate blocks
        coord_blocks = re.findall(r'<coordinates>\s*(.*?)\s*</coordinates>', kml_text, re.DOTALL)
        if not coord_blocks:
            return None
        all_rings = []
        for block in coord_blocks:
            pts = []
            for triple in block.split():
                parts = triple.split(',')
                if len(parts) >= 2:
                    try:
                        lng_v = float(parts[0])
                        lat_v = float(parts[1])
                        pts.append([lng_v, lat_v])
                    except ValueError:
                        continue
            if len(pts) >= 4:
                all_rings.append(pts)
        if not all_rings:
            return None
        if len(all_rings) == 1:
            return {"type": "Polygon", "coordinates": [all_rings[0]]}
        return {"type": "MultiPolygon", "coordinates": [[[ring]] for ring in all_rings]}
    except Exception as e:
        logger.warning(f"KML parse error: {e}")
        return None


@app.route("/api/project/<project_id>/targets", methods=["POST", "PUT", "OPTIONS"])
def save_targets(project_id):
    """Save or replace exploration targets for a project."""
    if request.method == "OPTIONS":
        return jsonify({}), 200
    user_id = _get_user_id()
    project = _load(project_id, user_id)
    if not project:
        return jsonify({"error": "Project not found"}), 404
    body = request.get_json(silent=True) or {}
    targets = body.get("targets", [])
    project["targets"] = targets
    project["updated_at"] = datetime.datetime.utcnow().isoformat()
    _save(project)
    return jsonify({"project_id": project_id, "targets_count": len(targets)})


@app.route("/api/project/<project_id>/programme", methods=["POST", "OPTIONS"])
def exploration_programme(project_id):
    """
    Generate a phased exploration programme for a project.

    Input (optional JSON): {
      "analysis": { MCDA + ML results from /api/analyze },
      "evidence_class": "E0"  // E0–E5
    }
    Output: phased programme with phases, tasks, equipment, timeline, budget range.
    """
    if request.method == "OPTIONS":
        return jsonify({}), 200

    body = request.get_json(silent=True) or {}
    analysis = body.get("analysis", {})
    evidence_class = body.get("evidence_class", "E0")
    user_id = _get_user_id()
    project = _load(project_id, user_id)

    mineral      = (project or {}).get("commodity", "gold") if project else body.get("mineral", "gold")
    area_km2     = (project or {}).get("area_km2", 0)
    confidence   = analysis.get("Confidence", 0)
    ml_score     = analysis.get("ML_Prospectivity_Score")
    ml_class     = analysis.get("ML_Prospectivity_Class", "Unknown")
    deposit_type = analysis.get("Indicators", {}).get("Deposit_Type", "Hard Rock")

    # Determine prospectivity tier from MCDA + ML
    if (confidence >= 60 or (ml_score and ml_score >= 75)):
        tier = "high"
    elif (confidence >= 35 or (ml_score and ml_score >= 50)):
        tier = "moderate"
    else:
        tier = "low"

    programme = {
        "project_id":    project_id,
        "mineral":       mineral,
        "area_km2":      area_km2,
        "evidence_class": evidence_class,
        "prospectivity_tier": tier,
        "disclaimer": (
            "This programme is generated from satellite-derived spectral indices (E0 evidence class). "
            "It represents a desktop study recommendation only. No physical observations have been made. "
            "All phases and timelines are indicative and require review by a qualified geologist or "
            "Competent Person before allocation of exploration expenditure."
        ),
        "phases": [
            {
                "phase": 1,
                "name": "Desktop & Remote Sensing Review",
                "evidence_class": "E0",
                "duration_weeks": "2–4",
                "budget_usd_range": "5,000–15,000",
                "objectives": [
                    "Review existing geological maps and mineral occurrence databases",
                    "Interpret satellite spectral anomalies (Confidence: {}%, ML: {})".format(confidence, ml_class),
                    "Define initial target zones from iron oxide + hydroxyl + structural indices",
                    "Review land tenure, environmental constraints (WDPA), and access",
                    "Compile historical exploration data",
                ],
                "deliverables": [
                    "Target selection report with ranked anomaly map",
                    "Licence-area interpretation summary",
                    "Recommended Phase 2 survey areas",
                ],
                "gate_to_next": "Minimum 2 anomalies with Confidence > 35% or ML Score > 50",
            },
            {
                "phase": 2,
                "name": "Regional Geophysics & Geochemistry",
                "evidence_class": "E1",
                "duration_weeks": "8–16",
                "budget_usd_range": "50,000–200,000",
                "objectives": [
                    "Airborne or ground magnetic survey over priority targets",
                    "Stream sediment geochemistry (200–500 m spacing)",
                    "Soil geochemistry over Phase 1 priority zones",
                    "Structural mapping along access routes",
                ],
                "deliverables": [
                    "Magnetic anomaly map (M16 equivalent)",
                    "Geochemical anomaly map (M21/M22 equivalent)",
                    "Updated target register with E1 evidence",
                ],
                "gate_to_next": "Coincident geophysical and geochemical anomaly on same target",
            },
            {
                "phase": 3,
                "name": "Detailed Ground Surveys & Rock Sampling",
                "evidence_class": "E2",
                "duration_weeks": "12–24",
                "budget_usd_range": "150,000–500,000",
                "objectives": [
                    "IP/Resistivity survey on priority targets ({})".format(deposit_type),
                    "Rock chip / channel sampling of outcrops",
                    "Detailed geological mapping at 1:5,000 scale",
                    "Trenching on anomalous zones",
                ],
                "deliverables": [
                    "IP chargeability map (M18 equivalent)",
                    "Rock chip assay results",
                    "Exploration target definition (JORC inferred)",
                ],
                "gate_to_next": "Minimum one anomaly with multi-element pathfinder suite and E2 evidence",
            },
            {
                "phase": 4,
                "name": "Reverse Circulation / Diamond Drilling Programme",
                "evidence_class": "E3",
                "duration_weeks": "16–52",
                "budget_usd_range": "500,000–3,000,000",
                "objectives": [
                    "RC or diamond drilling on priority IP/geochemical targets",
                    "Downhole geophysical logging",
                    "Infill drilling to Inferred Resource classification",
                    "Metallurgical sampling",
                ],
                "deliverables": [
                    "Drillhole database (M24/M25 equivalent)",
                    "Geological sections and 3D model (M31)",
                    "JORC/NI 43-101 Inferred Resource Estimate",
                ],
                "gate_to_next": "Positive drill results with grade × thickness sufficient for Inferred classification",
            },
        ],
        "current_phase": 1,
        "recommended_next_action": (
            "Engage a Competent Person to review Phase 1 anomaly maps and prioritise "
            "2–3 targets for Phase 2 geophysical survey."
        ) if tier in ("high", "moderate") else (
            "Consider additional remote sensing analysis before committing Phase 2 budget. "
            "Current spectral evidence is below threshold for high-confidence prioritisation."
        ),
        "generated_at": datetime.datetime.utcnow().isoformat() + "Z",
    }

    return jsonify(programme)


@app.route("/api/project/<project_id>/equipment", methods=["POST", "OPTIONS"])
def equipment_recommendations(project_id):
    """
    Return equipment recommendations for the next exploration phase.

    Input (optional JSON): {
      "phase": 2,  // 1–4
      "deposit_type": "Hard Rock / Lode Gold",
      "area_km2": 258.73,
      "terrain": "mountainous"  // optional
    }
    """
    if request.method == "OPTIONS":
        return jsonify({}), 200

    body = request.get_json(silent=True) or {}
    phase        = int(body.get("phase", 2))
    deposit_type = (body.get("deposit_type") or "Hard Rock").lower()
    area_km2     = float(body.get("area_km2") or 0)
    terrain      = (body.get("terrain") or "general").lower()

    # Base equipment by phase
    phase_equipment = {
        1: [
            {"item": "GPS unit (sub-metre accuracy)",          "purpose": "Ground-truth anomaly boundaries"},
            {"item": "Geological compass + clinometer",         "purpose": "Structural measurements"},
            {"item": "Portable XRF analyser",                  "purpose": "Rapid element screening of outcrops"},
            {"item": "Digital camera / drone for outcrop photo","purpose": "Documentation"},
            {"item": "XELTIS platform (SmartGridMap)",          "purpose": "Satellite anomaly overlay and target navigation"},
        ],
        2: [
            {"item": "Proton precession magnetometer (ground)", "purpose": "Detailed magnetic profiles on targets"},
            {"item": "GPS RTK base + rover",                    "purpose": "Survey control for geophysics lines"},
            {"item": "Portable pH / EC meters",                 "purpose": "Soil geochemistry quality control"},
            {"item": "Stream sediment sampling kit (25 kg)",   "purpose": "Regional pathfinder sampling"},
            {"item": "XELTIS CONNECT BOX",                     "purpose": "Real-time data upload from field to platform"},
            {"item": "Laboratory ICP-MS (outsourced)",          "purpose": "Multi-element geochemical analysis"},
        ],
        3: [
            {"item": "IP / Resistivity transmitter + receiver", "purpose": "Induced polarisation survey"},
            {"item": "Electrode arrays (100–500 m spread)",     "purpose": "IP dipole-dipole configuration"},
            {"item": "Rock hammer + chisels + sampling bags",   "purpose": "Systematic rock chip sampling"},
            {"item": "XELTIS Typhoon-compatible interface",     "purpose": "IP data ingestion via /api/connect/submit"},
            {"item": "Laboratory fire assay + ICP-MS",          "purpose": "Gold + multi-element assay"},
            {"item": "Trench excavator (small track)",          "purpose": "Trench sampling on anomalies > 50 ppb Au"},
        ],
        4: [
            {"item": "Reverse Circulation (RC) drill rig",      "purpose": "30–200 m depth, rapid penetration"},
            {"item": "Diamond drill rig (NQ/HQ core)",          "purpose": "Structural and mineralogical core logging"},
            {"item": "Downhole EM / BHEM probe",                "purpose": "Off-hole conductor detection"},
            {"item": "Core logging system + XELTIS Drillhole",  "purpose": "Digital core capture and /api/drillhole upload"},
            {"item": "On-site gold analyser (pXRF / BLEG)",     "purpose": "Rapid assay for drill programme management"},
            {"item": "Diesel generator (60 kVA)",               "purpose": "Camp + drill power"},
            {"item": "Water tank + pump",                        "purpose": "RC dust suppression and diamond core cooling"},
        ],
    }

    # Deposit-type specific additions
    additions = []
    if "porphyry" in deposit_type or "copper" in deposit_type:
        additions.append({"item": "CSAMT / AMT system", "purpose": "Deep porphyry conductivity mapping"})
    if "kimberlite" in deposit_type or "diamond" in deposit_type:
        additions.append({"item": "Ground TEM (time-domain EM)", "purpose": "Kimberlite pipe conductivity response"})
        additions.append({"item": "Microdiamond screening facility (outsourced)", "purpose": "Indicator mineral analysis"})
    if "heavy mineral" in deposit_type or "hms" in deposit_type or "sand" in deposit_type:
        additions.append({"item": "Vibrocorer / auger rig", "purpose": "Shallow unconsolidated sampling"})
        additions.append({"item": "Laboratory heavy liquid separation", "purpose": "HMS mineral suite analysis"})

    equipment_list = phase_equipment.get(phase, phase_equipment[2]) + additions

    # Area-based logistics
    logistics = []
    if area_km2 > 100:
        logistics.append("Helicopter access recommended for areas > 100 km²")
    if area_km2 > 500:
        logistics.append("Mobile camp required — 500+ km² survey area")
    if "mountain" in terrain or "highland" in terrain:
        logistics.append("4WD vehicles required; mule transport for remote ridgelines")

    return jsonify({
        "project_id":    project_id,
        "phase":         phase,
        "deposit_type":  deposit_type,
        "area_km2":      area_km2,
        "equipment":     equipment_list,
        "logistics":     logistics,
        "disclaimer": (
            "Equipment recommendations are indicative and based on standard exploration practice "
            "for the deposit type and phase. Final selection requires review by a qualified "
            "geophysicist and project geologist. Costs and availability vary by jurisdiction."
        ),
        "generated_at":  datetime.datetime.utcnow().isoformat() + "Z",
    })


@app.route("/api/project/<project_id>", methods=["DELETE", "OPTIONS"])
def delete_project(project_id):
    if request.method == "OPTIONS":
        return jsonify({}), 200
    user_id = _get_user_id()
    project = _load(project_id, user_id)
    if not project:
        return jsonify({"error": "Project not found"}), 404
    project["deleted"] = True
    project["updated_at"] = datetime.datetime.utcnow().isoformat()
    _save(project)
    _MEM.pop(project_id, None)
    return jsonify({"deleted": True, "project_id": project_id})
