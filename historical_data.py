"""
NOVA7 Historical Data Layer — USGS MRDS Integration
=====================================================
Retrieves real mineral occurrence data from the USGS Mineral Resources Data System
(MRDS) for a given bounding box or polygon.

Data source:
  Primary:   USGS MRDS WFS  — https://mrdata.usgs.gov/services/wfs/mrds
  Fallback:  USGS MRDS REST — https://mrdata.usgs.gov/mrds/spatial-search.php

Flask blueprint: historical_data
  POST /api/historical/records  — {geometry or bbox, commodities}
  GET  /api/historical/count    — ?min_lat=&max_lat=&min_lng=&max_lng=
  GET  /api/historical/sources  — list available data sources
"""

from __future__ import annotations

import logging
import math
import threading
import time
from typing import Optional
from xml.etree import ElementTree as ET

import requests
from flask import Blueprint, jsonify, request

logger = logging.getLogger("HISTORICAL_DATA")

# ---------------------------------------------------------------------------
# Flask blueprint
# ---------------------------------------------------------------------------
historical_data_app = Blueprint("historical_data", __name__)

# ---------------------------------------------------------------------------
# In-memory cache: keyed by (min_lat4, min_lng4, max_lat4, max_lng4, commodities_tuple)
# TTL: 1 hour
# ---------------------------------------------------------------------------
_CACHE: dict = {}
_CACHE_LOCK = threading.Lock()
_CACHE_TTL = 3600  # 1 hour

# ---------------------------------------------------------------------------
# MRDS endpoints
# ---------------------------------------------------------------------------
_MRDS_WFS_URL  = "https://mrdata.usgs.gov/services/wfs/mrds"
_MRDS_REST_URL = "https://mrdata.usgs.gov/mrds/spatial-search.php"
_MRDS_RECORD_URL = "https://mrdata.usgs.gov/mrds/record/{dep_id}.json"
_MRDS_ITEM_URL   = "https://mrdata.usgs.gov/mrds/record/{dep_id}"

_REQUEST_TIMEOUT = 30  # seconds

# WFS namespace map
_WFS_NS = {
    "wfs":  "http://www.opengis.net/wfs",
    "gml":  "http://www.opengis.net/gml",
    "mrds": "http://mrdata.usgs.gov/mrds",
}


# ---------------------------------------------------------------------------
# Cache helpers
# ---------------------------------------------------------------------------
def _cache_key(bbox: dict, commodities: Optional[list]) -> str:
    comm_key = tuple(sorted(c.lower() for c in commodities)) if commodities else ()
    return (
        f"{round(bbox['min_lat'], 4)}_{round(bbox['min_lng'], 4)}_"
        f"{round(bbox['max_lat'], 4)}_{round(bbox['max_lng'], 4)}_"
        f"{'_'.join(comm_key)}"
    )


def _cache_get(key: str) -> Optional[list]:
    with _CACHE_LOCK:
        entry = _CACHE.get(key)
        if entry and (time.time() - entry["ts"]) < _CACHE_TTL:
            return entry["data"]
    return None


def _cache_set(key: str, data: list) -> None:
    with _CACHE_LOCK:
        _CACHE[key] = {"ts": time.time(), "data": data}


# ---------------------------------------------------------------------------
# Geometry helpers
# ---------------------------------------------------------------------------
def _bbox_from_geometry(geometry: dict) -> dict:
    """Derive a bounding box from a GeoJSON Polygon or MultiPolygon."""
    geom_type = geometry.get("type", "")
    coords = geometry.get("coordinates", [])

    all_lngs: list[float] = []
    all_lats: list[float] = []

    if geom_type == "Point":
        all_lngs = [coords[0]]
        all_lats = [coords[1]]
    elif geom_type in ("LineString", "MultiPoint"):
        all_lngs = [p[0] for p in coords]
        all_lats = [p[1] for p in coords]
    elif geom_type == "Polygon":
        for ring in coords:
            all_lngs += [p[0] for p in ring]
            all_lats += [p[1] for p in ring]
    elif geom_type == "MultiPolygon":
        for polygon in coords:
            for ring in polygon:
                all_lngs += [p[0] for p in ring]
                all_lats += [p[1] for p in ring]
    else:
        raise ValueError(f"Unsupported geometry type: {geom_type}")

    if not all_lngs or not all_lats:
        raise ValueError("Empty geometry coordinates")

    return {
        "min_lat": min(all_lats),
        "max_lat": max(all_lats),
        "min_lng": min(all_lngs),
        "max_lng": max(all_lngs),
    }


def _haversine_km(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    """Return great-circle distance in km between two lat/lng points."""
    R = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lng2 - lng1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * R * math.asin(math.sqrt(a))


def _bbox_centroid(bbox: dict) -> tuple[float, float]:
    lat = (bbox["min_lat"] + bbox["max_lat"]) / 2
    lng = (bbox["min_lng"] + bbox["max_lng"]) / 2
    return lat, lng


def _bbox_radius_km(bbox: dict) -> float:
    """Approximate radius of the bounding box in km (half-diagonal)."""
    c_lat, c_lng = _bbox_centroid(bbox)
    corner_lat, corner_lng = bbox["max_lat"], bbox["max_lng"]
    return _haversine_km(c_lat, c_lng, corner_lat, corner_lng)


def _classify_relationship(point_lat: float, point_lng: float, bbox: dict) -> str:
    """Classify a point's spatial relationship relative to the bbox centroid."""
    c_lat, c_lng = _bbox_centroid(bbox)
    radius_km = _bbox_radius_km(bbox)
    dist_km = _haversine_km(c_lat, c_lng, point_lat, point_lng)

    if dist_km <= radius_km:
        return "inside_concession"
    elif dist_km <= radius_km * 3:
        return "neighbouring"
    else:
        return "regional"


# ---------------------------------------------------------------------------
# WFS fetch (primary)
# ---------------------------------------------------------------------------
def _fetch_wfs(bbox: dict, max_records: int) -> list[dict]:
    """
    Query USGS MRDS WFS 1.1.0 endpoint.
    Returns a list of raw attribute dicts, or empty list on failure.
    """
    min_lng = bbox["min_lng"]
    min_lat = bbox["min_lat"]
    max_lng = bbox["max_lng"]
    max_lat = bbox["max_lat"]

    # MRDS WFS 1.1.0 bbox: lng_min,lat_min,lng_max,lat_max (no CRS suffix — server default is WGS84)
    params = {
        "SERVICE":     "WFS",
        "VERSION":     "1.1.0",
        "REQUEST":     "GetFeature",
        "TYPENAME":    "mrds",
        "MAXFEATURES": str(max_records),
        "BBOX":        f"{min_lng},{min_lat},{max_lng},{max_lat}",
    }

    try:
        resp = requests.get(_MRDS_WFS_URL, params=params, timeout=_REQUEST_TIMEOUT)
        resp.raise_for_status()
        return _parse_wfs_gml(resp.text, bbox)
    except Exception as exc:
        logger.warning(f"MRDS WFS query failed: {exc}")
        return []


def _parse_wfs_gml(gml_text: str, bbox: dict) -> list[dict]:
    """Parse WFS GML2 response into normalised dicts."""
    records: list[dict] = []
    try:
        root = ET.fromstring(gml_text)
    except ET.ParseError as exc:
        logger.warning(f"GML parse error: {exc}")
        return []

    for member in root.iter():
        # Feature members may appear as wfs:member or gml:featureMember
        tag = member.tag.split("}")[-1] if "}" in member.tag else member.tag
        if tag not in ("member", "featureMember"):
            continue

        for feature in member:
            rec = _extract_feature_attrs(feature, bbox)
            if rec:
                records.append(rec)

    return records


def _extract_feature_attrs(feature_elem, bbox: dict) -> Optional[dict]:
    """Extract attributes from a single WFS feature element."""
    attrs: dict = {}
    lat: Optional[float] = None
    lng: Optional[float] = None

    for child in feature_elem.iter():
        local = child.tag.split("}")[-1] if "}" in child.tag else child.tag
        text = (child.text or "").strip()

        if local == "pos" and text:
            # GML 3 pos: "lat lng" or "lng lat" — MRDS uses EPSG:4326 so "lat lng"
            parts = text.split()
            if len(parts) >= 2:
                try:
                    lat = float(parts[0])
                    lng = float(parts[1])
                except ValueError:
                    pass
        elif local in ("coordinates", "coordinate"):
            # GML 2 coordinates: "lng,lat" or "lng,lat,0"
            parts = text.replace(" ", "").split(",")
            if len(parts) >= 2:
                try:
                    lng = float(parts[0])
                    lat = float(parts[1])
                except ValueError:
                    pass
        elif text:
            attrs[local] = text

    if lat is None or lng is None:
        return None

    return _normalise_record(attrs, lat, lng, bbox)


# ---------------------------------------------------------------------------
# REST fallback (simpler JSON endpoint)
# ---------------------------------------------------------------------------
def _fetch_rest(bbox: dict, max_records: int) -> list[dict]:
    """
    Query USGS MRDS REST spatial-search endpoint.
    Returns normalised records or empty list on failure.
    """
    params = {
        "west":   str(bbox["min_lng"]),
        "east":   str(bbox["max_lng"]),
        "north":  str(bbox["max_lat"]),
        "south":  str(bbox["min_lat"]),
        "size":   str(max_records),
        "fmt":    "json",
    }
    try:
        resp = requests.get(_MRDS_REST_URL, params=params, timeout=_REQUEST_TIMEOUT)
        resp.raise_for_status()
        payload = resp.json()
    except Exception as exc:
        logger.warning(f"MRDS REST query failed: {exc}")
        return []

    # REST response may be a list directly or {"mrds": [...]}
    if isinstance(payload, list):
        raw_items = payload
    elif isinstance(payload, dict):
        raw_items = (
            payload.get("mrds")
            or payload.get("records")
            or payload.get("features")
            or []
        )
    else:
        raw_items = []

    records: list[dict] = []
    for item in raw_items:
        try:
            lat_raw = item.get("latitude") or item.get("lat") or item.get("y")
            lng_raw = item.get("longitude") or item.get("lng") or item.get("lon") or item.get("x")
            if lat_raw is None or lng_raw is None:
                continue
            lat = float(lat_raw)
            lng = float(lng_raw)
        except (ValueError, TypeError):
            continue
        rec = _normalise_record(item, lat, lng, bbox)
        if rec:
            records.append(rec)

    return records


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------
def _normalise_record(attrs: dict, lat: float, lng: float, bbox: dict) -> dict:
    """
    Map raw MRDS field names to the platform's canonical historical record schema.
    Field names vary between WFS GML and REST JSON responses; we try all known aliases.
    """
    def _get(*keys: str) -> Optional[str]:
        for k in keys:
            v = attrs.get(k) or attrs.get(k.lower()) or attrs.get(k.upper())
            if v and str(v).strip() not in ("", "None", "null", "0"):
                return str(v).strip()
        return None

    dep_id   = _get("dep_id", "depid", "id", "mrds_id", "MRDS_ID", "DEPID")
    name     = _get("name", "site_name", "NAME", "SITE_NAME", "dep_name") or "Unknown occurrence"
    commodity = _get(
        "commod1", "commodity", "primary_commodity", "COMMOD1",
        "COMMODITY", "commod", "COMMOD"
    ) or "unknown"
    dep_type  = _get("dep_type", "deposit_type", "DEP_TYPE", "DEPOSIT_TYPE", "code_list")
    country   = _get("country", "cntry_name", "COUNTRY", "CNTRY_NAME")
    disc_year = _get(
        "disc_yr", "discovery_year", "DISC_YR", "DISCOVERY_YEAR", "year_disc", "year"
    )
    code      = _get("scode", "region", "state_prov")

    record_url = (
        _MRDS_ITEM_URL.format(dep_id=dep_id)
        if dep_id
        else _MRDS_REST_URL
    )

    relationship = _classify_relationship(lat, lng, bbox)

    return {
        "source":               "USGS_MRDS",
        "source_reference":     dep_id or name,
        "date":                 disc_year,
        "lat":                  round(lat, 6),
        "lng":                  round(lng, 6),
        "commodity":            commodity,
        "observation_type":     "mineral_occurrence",
        "reliability":          "HIGH",
        "name":                 name,
        "deposit_type":         dep_type,
        "relationship":         relationship,
        "country":              country,
        "value":                None,
        "url":                  record_url,
        "_mrds_id":             dep_id,
        "_region_code":         code,
    }


# ---------------------------------------------------------------------------
# Commodity filter
# ---------------------------------------------------------------------------
def _matches_commodity(record: dict, commodities: list) -> bool:
    """Return True if the record's commodity matches any requested commodity."""
    if not commodities:
        return True
    rec_comm = (record.get("commodity") or "").lower()
    for c in commodities:
        c_lower = c.lower()
        if c_lower in rec_comm or rec_comm in c_lower:
            return True
    return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def get_historical_records(
    bbox: dict,
    commodities: Optional[list] = None,
    max_records: int = 100,
) -> list:
    """
    Retrieve MRDS mineral occurrence records within the given bounding box.

    Args:
        bbox:         {"min_lat": float, "min_lng": float, "max_lat": float, "max_lng": float}
        commodities:  optional list of commodity names to filter (e.g. ["gold", "copper"])
        max_records:  maximum number of records to return (default 100)

    Returns:
        List of normalised record dicts. Empty list on API failure (never raises).
    """
    # Validate bbox
    try:
        required = {"min_lat", "min_lng", "max_lat", "max_lng"}
        if not required.issubset(bbox.keys()):
            logger.error(f"Invalid bbox keys: {bbox.keys()}")
            return []
        bbox = {k: float(v) for k, v in bbox.items() if k in required}
    except (TypeError, ValueError) as exc:
        logger.error(f"Invalid bbox values: {exc}")
        return []

    cache_key = _cache_key(bbox, commodities)
    cached = _cache_get(cache_key)
    if cached is not None:
        logger.info(f"MRDS cache hit: {cache_key}")
        if commodities:
            return [r for r in cached if _matches_commodity(r, commodities)]
        return cached

    # Try WFS first; fall back to REST
    records = _fetch_wfs(bbox, max_records)
    if not records:
        logger.info("WFS returned no records; trying REST fallback")
        records = _fetch_rest(bbox, max_records)

    if not records:
        logger.info(f"No MRDS records found for bbox {bbox}")

    # Cache the unfiltered results
    _cache_set(cache_key, records)

    # Apply commodity filter
    if commodities:
        records = [r for r in records if _matches_commodity(r, commodities)]

    return records[:max_records]


def get_mrds_count(bbox: dict) -> int:
    """
    Return the number of MRDS occurrences within the given bounding box.
    Uses the WFS GetFeature with resultType=hits when available; falls back
    to fetching records and counting.

    Args:
        bbox: {"min_lat": float, "min_lng": float, "max_lat": float, "max_lng": float}

    Returns:
        Integer count. Returns -1 on API failure.
    """
    try:
        bbox = {k: float(bbox[k]) for k in ("min_lat", "min_lng", "max_lat", "max_lng")}
    except (KeyError, TypeError, ValueError) as exc:
        logger.error(f"Invalid bbox for count: {exc}")
        return -1

    # Try WFS hits request first
    params = {
        "SERVICE":     "WFS",
        "VERSION":     "1.1.0",
        "REQUEST":     "GetFeature",
        "TYPENAME":    "mrds",
        "RESULTTYPE":  "hits",
        "BBOX":        f"{bbox['min_lat']},{bbox['min_lng']},{bbox['max_lat']},{bbox['max_lng']},EPSG:4326",
    }
    try:
        resp = requests.get(_MRDS_WFS_URL, params=params, timeout=_REQUEST_TIMEOUT)
        resp.raise_for_status()
        root = ET.fromstring(resp.text)
        # WFS 1.1.0 returns numberOfFeatures attribute on FeatureCollection
        n = root.attrib.get("numberOfFeatures")
        if n is not None:
            return int(n)
    except Exception as exc:
        logger.warning(f"WFS hits request failed: {exc}")

    # Fallback: fetch up to 1000 records and count
    records = get_historical_records(bbox, commodities=None, max_records=1000)
    return len(records)


# ---------------------------------------------------------------------------
# Data sources registry
# ---------------------------------------------------------------------------
_DATA_SOURCES = [
    {
        "id":           "USGS_MRDS",
        "name":         "USGS Mineral Resources Data System",
        "acronym":      "MRDS",
        "operator":     "United States Geological Survey",
        "url":          "https://mrdata.usgs.gov/mrds/",
        "coverage":     "Global (emphasis on USA, Africa, South America)",
        "records":      "~300,000 mineral sites",
        "data_types":   ["mineral occurrences", "mines", "prospects", "deposits"],
        "reliability":  "HIGH",
        "last_updated": "Active (ongoing updates)",
        "access":       "Public WFS + REST",
        "limitations": (
            "Coverage varies by country. Many records lack grade/tonnage data. "
            "Positional accuracy varies (some records are country-centroid only). "
            "Discovery year often missing."
        ),
        "citation":     "USGS (2024). Mineral Resources Data System. U.S. Geological Survey. https://mrdata.usgs.gov/mrds/",
    },
]


# ---------------------------------------------------------------------------
# Flask endpoints
# ---------------------------------------------------------------------------
@historical_data_app.route("/api/historical/records", methods=["POST", "OPTIONS"])
def endpoint_records():
    """
    POST body: {
        "geometry": <GeoJSON>,   # optional — preferred
        "bbox": {                # used if geometry absent
            "min_lat": float, "min_lng": float,
            "max_lat": float, "max_lng": float
        },
        "commodities": ["gold", "copper"],  # optional filter
        "max_records": 100                   # optional
    }
    """
    if request.method == "OPTIONS":
        return jsonify({}), 200

    try:
        body = request.get_json(force=True, silent=True) or {}
    except Exception:
        body = {}

    max_records = int(body.get("max_records", 100))
    commodities = body.get("commodities") or None
    if commodities and not isinstance(commodities, list):
        commodities = [str(commodities)]

    # Derive bbox
    if body.get("geometry"):
        try:
            bbox = _bbox_from_geometry(body["geometry"])
        except ValueError as exc:
            return jsonify({"error": str(exc), "records": []}), 400
    elif body.get("bbox"):
        bbox = body["bbox"]
    else:
        return jsonify({"error": "Provide 'geometry' or 'bbox'", "records": []}), 400

    records = get_historical_records(bbox, commodities=commodities, max_records=max_records)

    return jsonify({
        "source":       "USGS_MRDS",
        "bbox":         bbox,
        "commodity_filter": commodities,
        "count":        len(records),
        "records":      records,
    })


@historical_data_app.route("/api/historical/count", methods=["GET", "OPTIONS"])
def endpoint_count():
    """
    GET /api/historical/count?min_lat=&max_lat=&min_lng=&max_lng=
    Returns a quick record count without fetching full records.
    """
    if request.method == "OPTIONS":
        return jsonify({}), 200

    try:
        bbox = {
            "min_lat": float(request.args["min_lat"]),
            "max_lat": float(request.args["max_lat"]),
            "min_lng": float(request.args["min_lng"]),
            "max_lng": float(request.args["max_lng"]),
        }
    except (KeyError, ValueError) as exc:
        return jsonify({"error": f"Missing or invalid bbox parameter: {exc}"}), 400

    count = get_mrds_count(bbox)
    return jsonify({
        "source": "USGS_MRDS",
        "bbox":   bbox,
        "count":  count,
        "note":   "Count may be approximate if WFS hits request is unsupported.",
    })


@historical_data_app.route("/api/historical/sources", methods=["GET", "OPTIONS"])
def endpoint_sources():
    """GET /api/historical/sources — list available data sources and their coverage."""
    if request.method == "OPTIONS":
        return jsonify({}), 200

    return jsonify({
        "sources": _DATA_SOURCES,
        "total":   len(_DATA_SOURCES),
    })


# ---------------------------------------------------------------------------
# Module-level alias so app.py can import it generically
# ---------------------------------------------------------------------------
app = historical_data_app
