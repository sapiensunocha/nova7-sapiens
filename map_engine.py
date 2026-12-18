"""
NOVA7 Map Engine — GEE-based map generation for exploration projects.

Generates 8 professional map layers (Release A) from Google Earth Engine:
  M01 — Satellite basemap (Sentinel-2 RGB true-colour)
  M02 — Terrain / elevation (SRTM DEM hillshade)
  M03 — Iron oxide anomaly (spectral index composite)
  M04 — Hydroxyl / hydrothermal alteration (shortwave IR)
  M05 — Structural geology (Sentinel-1 SAR backscatter)
  M06 — Land cover (ESA WorldCover v2)
  M07 — Prospectivity heatmap (confidence score overlay)
  M08 — Geological context (pseudo-lithology from band ratios)

Each map is returned as a thumbnail URL from GEE's getThumbURL API.
Maps are cached for 24 hours by bounding-box key.

Endpoints:
  POST /api/maps/generate    — generate all maps for a bounding box / polygon
  GET  /api/maps/<project_id> — retrieve cached map URLs for a project
"""

import os
import math
import logging
import hashlib
import time
from typing import Optional

from flask import Blueprint, request, jsonify

logger = logging.getLogger("MAP_ENGINE")

# ── EE initialisation (lazy, same pattern as gold.py) ─────────────────────────
_ee = None

def _get_ee():
    global _ee
    if _ee is not None:
        return _ee
    try:
        import ee
        service_account = os.getenv("GEE_SERVICE_ACCOUNT")
        key_file = os.getenv("GEE_KEY_FILE", "/secrets/gee_key.json")
        if service_account and os.path.exists(key_file):
            credentials = ee.ServiceAccountCredentials(service_account, key_file)
            ee.Initialize(credentials)
        else:
            ee.Initialize()
        _ee = ee
        logger.info("EE initialised for map_engine")
    except Exception as e:
        logger.warning(f"EE not available for map_engine: {e}")
        _ee = False
    return _ee


# ── Thumbnail cache (in-memory, 24h TTL) ─────────────────────────────────────
_CACHE: dict = {}
_CACHE_TTL = 86400  # 24 hours


def _cache_key(bbox: dict, map_type: str) -> str:
    s = f"{round(bbox['min_lat'],4)},{round(bbox['min_lng'],4)},{round(bbox['max_lat'],4)},{round(bbox['max_lng'],4)},{map_type}"
    return hashlib.md5(s.encode()).hexdigest()


def _cache_get(key: str) -> Optional[str]:
    entry = _CACHE.get(key)
    if entry and (time.time() - entry["ts"]) < _CACHE_TTL:
        return entry["url"]
    return None


def _cache_set(key: str, url: str):
    _CACHE[key] = {"url": url, "ts": time.time()}


# ── Bounding box from polygon or centroid ─────────────────────────────────────
def _bbox_from_polygon(geometry: dict, pad_deg: float = 0.02) -> dict:
    try:
        coords = geometry.get("coordinates", [])
        ring = coords[0] if coords else []
        lats = [p[1] for p in ring]
        lngs = [p[0] for p in ring]
        return {
            "min_lat": min(lats) - pad_deg,
            "max_lat": max(lats) + pad_deg,
            "min_lng": min(lngs) - pad_deg,
            "max_lng": max(lngs) + pad_deg,
        }
    except Exception:
        return None


def _bbox_from_centroid(lat: float, lng: float, size_km: float = 15.0) -> dict:
    half_deg = (size_km / 2.0) / 111.32
    return {
        "min_lat": lat - half_deg,
        "max_lat": lat + half_deg,
        "min_lng": lng - half_deg / math.cos(math.radians(lat)),
        "max_lng": lng + half_deg / math.cos(math.radians(lat)),
    }


def _ee_region(bbox: dict):
    ee = _get_ee()
    if not ee:
        return None
    return ee.Geometry.BBox(
        bbox["min_lng"], bbox["min_lat"],
        bbox["max_lng"], bbox["max_lat"]
    )


def _thumb_params(bbox: dict, dimensions: str = "512x512") -> dict:
    return {
        "dimensions": dimensions,
        "region": {
            "type": "Polygon",
            "coordinates": [[
                [bbox["min_lng"], bbox["min_lat"]],
                [bbox["max_lng"], bbox["min_lat"]],
                [bbox["max_lng"], bbox["max_lat"]],
                [bbox["min_lng"], bbox["max_lat"]],
                [bbox["min_lng"], bbox["min_lat"]],
            ]],
        },
        "format": "png",
    }


# ── Individual map generators ─────────────────────────────────────────────────

def _map_m01_satellite(bbox: dict) -> Optional[str]:
    """M01 — Sentinel-2 RGB true-colour composite."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(region)
              .filterDate("2023-01-01", "2024-12-31")
              .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 20))
              .median()
              .select(["B4", "B3", "B2"]))
        vis = {"min": 0, "max": 3000, "gamma": 1.4}
        url = s2.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M01 failed: {e}")
        return None


def _map_m02_terrain(bbox: dict) -> Optional[str]:
    """M02 — SRTM elevation hillshade."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        dem = ee.Image("USGS/SRTMGL1_003")
        hillshade = ee.Terrain.hillshade(dem)
        vis = {"min": 0, "max": 255, "palette": ["000000", "404040", "808080", "c0c0c0", "ffffff"]}
        url = hillshade.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M02 failed: {e}")
        return None


def _map_m03_iron_oxide(bbox: dict) -> Optional[str]:
    """M03 — Iron oxide anomaly (Landsat-9 band ratio B4/B2)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        l9 = (ee.ImageCollection("LANDSAT/LC09/C02/T1_L2")
              .filterBounds(region)
              .filterDate("2022-01-01", "2024-12-31")
              .filter(ee.Filter.lt("CLOUD_COVER", 20))
              .median())
        iron = l9.select("SR_B4").divide(l9.select("SR_B2").add(1))
        vis = {"min": 0.8, "max": 2.5, "palette": ["0000ff", "00ffff", "ffff00", "ff8800", "ff0000"]}
        url = iron.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M03 failed: {e}")
        return None


def _map_m04_hydroxyl(bbox: dict) -> Optional[str]:
    """M04 — Hydroxyl / hydrothermal alteration (Landsat-9 B6/B7)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        l9 = (ee.ImageCollection("LANDSAT/LC09/C02/T1_L2")
              .filterBounds(region)
              .filterDate("2022-01-01", "2024-12-31")
              .filter(ee.Filter.lt("CLOUD_COVER", 20))
              .median())
        hydrox = l9.select("SR_B6").divide(l9.select("SR_B7").add(1))
        vis = {"min": 0.5, "max": 2.0, "palette": ["000080", "0040ff", "00ffff", "80ff00", "ffff00", "ff4000"]}
        url = hydrox.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M04 failed: {e}")
        return None


def _map_m05_sar_structure(bbox: dict) -> Optional[str]:
    """M05 — Sentinel-1 SAR backscatter (structural lineaments)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s1 = (ee.ImageCollection("COPERNICUS/S1_GRD")
              .filterBounds(region)
              .filter(ee.Filter.eq("instrumentMode", "IW"))
              .filter(ee.Filter.listContains("transmitterReceiverPolarisation", "VV"))
              .filterDate("2023-01-01", "2024-12-31")
              .select("VV")
              .median())
        vis = {"min": -25, "max": 0, "palette": ["000000", "1a1a2e", "16213e", "0f3460", "533483", "e94560"]}
        url = s1.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M05 failed: {e}")
        return None


def _map_m06_land_cover(bbox: dict) -> Optional[str]:
    """M06 — ESA WorldCover v2 land cover classification."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        wc = ee.ImageCollection("ESA/WorldCover/v200").first()
        vis = {
            "min": 10, "max": 100,
            "palette": [
                "006400",  # 10 Tree
                "ffbb22",  # 20 Shrubland
                "ffff4c",  # 30 Grassland
                "f096ff",  # 40 Cropland
                "fa0000",  # 50 Built-up
                "b4b4b4",  # 60 Bare/sparse
                "f0f0f0",  # 70 Snow/ice
                "0064c8",  # 80 Water
                "0096a0",  # 90 Herbaceous wetland
                "00cf75",  # 95 Mangroves
                "fae6a0",  # 100 Moss/lichen
            ],
        }
        url = wc.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M06 failed: {e}")
        return None


def _map_m07_prospectivity(bbox: dict, confidence: Optional[float] = None) -> Optional[str]:
    """M07 — Prospectivity heatmap from NDVI anomaly + iron + silica composite."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(region)
              .filterDate("2023-01-01", "2024-12-31")
              .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 20))
              .median())
        b4  = s2.select("B4").divide(10000)
        b8  = s2.select("B8").divide(10000)
        b11 = s2.select("B11").divide(10000)
        b12 = s2.select("B12").divide(10000)
        b2  = s2.select("B2").divide(10000)
        ndvi   = b8.subtract(b4).divide(b8.add(b4).add(1e-6))
        iron   = b4.divide(b2.add(1e-6))
        silica = b11.divide(b12.add(1e-6))
        prosp = iron.add(silica).subtract(ndvi.multiply(0.5)).rename("prospectivity")
        vis = {
            "min": 0.2, "max": 2.0,
            "palette": ["000080", "0000ff", "00ffff", "00ff00", "ffff00", "ff8000", "ff0000", "800000"],
        }
        url = prosp.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M07 failed: {e}")
        return None


def _map_m08_geology_pseudo(bbox: dict) -> Optional[str]:
    """M08 — Pseudo-lithology from ASTER + Sentinel-2 band ratio composite."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(region)
              .filterDate("2023-01-01", "2024-12-31")
              .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 20))
              .median())
        # RGB composite: R=iron (B4/B2), G=clay (B11/B12), B=vegetation (B8)
        b2  = s2.select("B2").divide(10000)
        b4  = s2.select("B4").divide(10000)
        b8  = s2.select("B8").divide(10000)
        b11 = s2.select("B11").divide(10000)
        b12 = s2.select("B12").divide(10000)
        iron_r = b4.divide(b2.add(1e-6)).rename("iron_r")
        clay_g = b11.divide(b12.add(1e-6)).rename("clay_g")
        veg_b  = b8.rename("veg_b")
        composite = iron_r.addBands(clay_g).addBands(veg_b).select(["iron_r","clay_g","veg_b"])
        vis = {"min": [0, 0.5, 0], "max": [3, 2.5, 0.8], "gamma": 1.2}
        url = composite.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M08 failed: {e}")
        return None


def _map_m09_silicification(bbox: dict) -> Optional[str]:
    """M09 — Silicification index (Sentinel-2 B11/B12 SWIR ratio)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(region)
              .filterDate("2023-01-01", "2024-12-31")
              .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 20))
              .median())
        b11 = s2.select("B11").divide(10000)
        b12 = s2.select("B12").divide(10000)
        silica = b11.divide(b12.add(1e-6)).rename("silicification")
        vis = {"min": 0.5, "max": 2.5, "palette": ["#000080", "#0000FF", "#00FFFF", "#FFFF00", "#FF4500"]}
        url = silica.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M09 failed: {e}")
        return None


def _map_m10_ndvi(bbox: dict) -> Optional[str]:
    """M10 — NDVI vegetation density (Sentinel-2 (B8-B4)/(B8+B4))."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(region)
              .filterDate("2023-01-01", "2024-12-31")
              .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 20))
              .median())
        b4 = s2.select("B4").divide(10000)
        b8 = s2.select("B8").divide(10000)
        ndvi = b8.subtract(b4).divide(b8.add(b4).add(1e-6)).rename("ndvi")
        vis = {"min": -0.1, "max": 0.9, "palette": ["#A52A2A", "#F5DEB3", "#FFFF00", "#90EE90", "#006400"]}
        url = ndvi.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M10 failed: {e}")
        return None


def _map_m11_bare_ground(bbox: dict) -> Optional[str]:
    """M11 — Bare ground / rock exposure index (Sentinel-2 BSI)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(region)
              .filterDate("2023-01-01", "2024-12-31")
              .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 20))
              .median())
        b2  = s2.select("B2").divide(10000)
        b4  = s2.select("B4").divide(10000)
        b8  = s2.select("B8").divide(10000)
        b11 = s2.select("B11").divide(10000)
        bsi = (b11.add(b4)).subtract(b8.add(b2)).divide(
              (b11.add(b4)).add(b8.add(b2)).add(1e-6)).rename("bsi")
        vis = {"min": -0.5, "max": 0.5, "palette": ["#006400", "#90EE90", "#FFFF00", "#F5DEB3", "#8B4513"]}
        url = bsi.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M11 failed: {e}")
        return None


def _map_m12_slope(bbox: dict) -> Optional[str]:
    """M12 — Terrain slope in degrees (SRTM DEM)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        srtm = ee.Image("USGS/SRTMGL1_003")
        slope = ee.Terrain.slope(srtm).rename("slope")
        vis = {"min": 0, "max": 45, "palette": ["#FFFFFF", "#FFFACD", "#FFD700", "#FF8C00", "#8B0000"]}
        url = slope.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M12 failed: {e}")
        return None


def _map_m13_aspect(bbox: dict) -> Optional[str]:
    """M13 — Terrain aspect (compass bearing, SRTM DEM)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        srtm = ee.Image("USGS/SRTMGL1_003")
        aspect = ee.Terrain.aspect(srtm).rename("aspect")
        vis = {"min": 0, "max": 360, "palette": ["#FF0000", "#FF8000", "#FFFF00", "#00FF00", "#0000FF", "#8000FF", "#FF0000"]}
        url = aspect.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M13 failed: {e}")
        return None


def _map_m14_water_bodies(bbox: dict) -> Optional[str]:
    """M14 — Water bodies and drainage (Sentinel-2 MNDWI)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(region)
              .filterDate("2023-01-01", "2024-12-31")
              .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 20))
              .median())
        b3  = s2.select("B3").divide(10000)
        b11 = s2.select("B11").divide(10000)
        mndwi = b3.subtract(b11).divide(b3.add(b11).add(1e-6)).rename("mndwi")
        vis = {"min": -0.5, "max": 0.5, "palette": ["#8B4513", "#F5DEB3", "#FFFFFF", "#ADD8E6", "#0000CD"]}
        url = mndwi.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M14 failed: {e}")
        return None


def _map_m15_elevation(bbox: dict) -> Optional[str]:
    """M15 — Elevation (SRTM DEM colour-ramp)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        srtm = ee.Image("USGS/SRTMGL1_003")
        vis = {"min": 0, "max": 3000, "palette": ["#006633", "#E5FFCC", "#662A00", "#D8D8D8", "#F5F5F5"]}
        url = srtm.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M15 failed: {e}")
        return None


# ── Release C maps (M33-M38) — additional satellite-derivable layers ──────────

def _map_m33_thermal(bbox: dict) -> Optional[str]:
    """M33 — Thermal Infrared Anomaly (Landsat 8/9 TIRS Band 10)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        col = (ee.ImageCollection("LANDSAT/LC09/C02/T1_L2")
               .filterBounds(region)
               .filterDate("2022-01-01", "2024-12-31")
               .select("ST_B10")
               .median())
        # Convert to Kelvin and display
        thermal = col.multiply(0.00341802).add(149.0)
        vis = {"min": 290, "max": 320, "palette": ["#313695", "#74ADD1", "#FEE090", "#F46D43", "#A50026"]}
        url = thermal.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M33 failed: {e}")
        return None


def _map_m34_sar_change(bbox: dict) -> Optional[str]:
    """M34 — SAR Temporal Change (Sentinel-1 VV amplitude ratio 2022 vs 2024)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s1 = ee.ImageCollection("COPERNICUS/S1_GRD").filterBounds(region).select("VV")
        early = s1.filterDate("2022-01-01", "2022-06-30").median()
        late  = s1.filterDate("2024-01-01", "2024-06-30").median()
        change = late.subtract(early)
        vis = {"min": -5, "max": 5, "palette": ["#d73027", "#fee090", "#ffffff", "#91bfdb", "#4575b4"]}
        url = change.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M34 failed: {e}")
        return None


def _map_m35_ndvi_anomaly(bbox: dict) -> Optional[str]:
    """M35 — NDVI Temporal Anomaly (recent vs multi-year baseline deviation)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(region)
              .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 20)))
        def ndvi(img):
            return img.normalizedDifference(["B8", "B4"]).rename("ndvi")
        baseline = s2.filterDate("2019-01-01", "2022-12-31").map(ndvi).median()
        recent   = s2.filterDate("2023-01-01", "2024-12-31").map(ndvi).median()
        anomaly  = recent.subtract(baseline)
        vis = {"min": -0.3, "max": 0.3, "palette": ["#8B0000", "#FF4500", "#FFFFFF", "#7CFC00", "#006400"]}
        url = anomaly.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M35 failed: {e}")
        return None


def _map_m36_cloud_free(bbox: dict) -> Optional[str]:
    """M36 — Cloud-Free Annual Composite (Sentinel-2 RGB median 2023-2024)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        composite = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
                     .filterBounds(region)
                     .filterDate("2023-01-01", "2024-12-31")
                     .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 10))
                     .select(["B4", "B3", "B2"])
                     .median())
        vis = {"min": 0, "max": 3000, "gamma": 1.4}
        url = composite.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M36 failed: {e}")
        return None


def _map_m37_ferrous_minerals(bbox: dict) -> Optional[str]:
    """M37 — Ferrous Mineral Index (Sentinel-2 SWIR1/NIR proxy for ferric iron minerals)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(region)
              .filterDate("2021-01-01", "2024-12-31")
              .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 20))
              .select(["B11", "B8"])
              .median())
        ferrous = s2.select("B11").divide(s2.select("B8"))
        vis = {"min": 0.3, "max": 1.5, "palette": ["#FFFFFF", "#FFFF00", "#FFA500", "#FF4500", "#8B0000"]}
        url = ferrous.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M37 failed: {e}")
        return None


def _map_m38_carbonate_alteration(bbox: dict) -> Optional[str]:
    """M38 — Carbonate Alteration Index (Sentinel-2 B11/B12 SWIR ratio for carbonates)."""
    ee = _get_ee()
    if not ee:
        return None
    try:
        region = _ee_region(bbox)
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(region)
              .filterDate("2021-01-01", "2024-12-31")
              .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 20))
              .select(["B11", "B12"])
              .median())
        # Carbonate index: high B11/B12 ratio indicates carbonate/dolomite alteration
        carb = s2.select("B11").divide(s2.select("B12"))
        vis = {"min": 0.6, "max": 1.4, "palette": ["#1a1a2e", "#16213e", "#0f3460", "#533483", "#e94560"]}
        url = carb.getThumbURL({**_thumb_params(bbox), **vis})
        return url
    except Exception as e:
        logger.warning(f"M38 failed: {e}")
        return None


# ── Map type registry ─────────────────────────────────────────────────────────
# Release A (8 maps) — EE-generated thumbnails, fully operational
# Release B (7 maps) — EE-generated, operational
# Release C (6 maps) — additional satellite-derived layers, operational
# M16-M32, M39+ — requires physical survey data: not auto-generated
MAP_GENERATORS = {
    "M01_satellite":      _map_m01_satellite,
    "M02_terrain":        _map_m02_terrain,
    "M03_iron_oxide":     _map_m03_iron_oxide,
    "M04_hydroxyl":       _map_m04_hydroxyl,
    "M05_sar":            _map_m05_sar_structure,
    "M06_land_cover":     _map_m06_land_cover,
    "M07_prospectivity":  _map_m07_prospectivity,
    "M08_geology":        _map_m08_geology_pseudo,
    "M09_silicification": _map_m09_silicification,
    "M10_ndvi":           _map_m10_ndvi,
    "M11_bsi":            _map_m11_bare_ground,
    "M12_slope":          _map_m12_slope,
    "M13_aspect":         _map_m13_aspect,
    "M14_water":          _map_m14_water_bodies,
    "M15_dem":            _map_m15_elevation,
    # Release C
    "M33_thermal":        _map_m33_thermal,
    "M34_sar_change":     _map_m34_sar_change,
    "M35_veg_change":   _map_m35_ndvi_anomaly,
    "M36_composite":      _map_m36_cloud_free,
    "M37_ferrous":        _map_m37_ferrous_minerals,
    "M38_carb_alt":      _map_m38_carbonate_alteration,
}

MAP_LABELS = {
    "M01_satellite":      "Satellite Basemap (Sentinel-2 RGB)",
    "M02_terrain":        "Terrain & Elevation (SRTM)",
    "M03_iron_oxide":     "Iron Oxide Anomaly",
    "M04_hydroxyl":       "Hydroxyl / Hydrothermal Alteration",
    "M05_sar":            "Structural Geology (SAR)",
    "M06_land_cover":     "Land Cover (ESA WorldCover v2)",
    "M07_prospectivity":  "Prospectivity Heatmap",
    "M08_geology":        "Pseudo-Lithology Composite",
    "M09_silicification": "Silicification Index (SWIR)",
    "M10_ndvi":           "Vegetation Density (NDVI)",
    "M11_bsi":            "Bare Ground / Rock Exposure (BSI)",
    "M12_slope":          "Terrain Slope",
    "M13_aspect":         "Terrain Aspect",
    "M14_water":          "Water Bodies & Drainage (MNDWI)",
    "M15_dem":            "Elevation Model (SRTM DEM)",
    # Release C
    "M33_thermal":        "Thermal Infrared Anomaly (Landsat 9 TIRS)",
    "M34_sar_change":     "SAR Temporal Change (Sentinel-1 2022 vs 2024)",
    "M35_veg_change":   "NDVI Temporal Anomaly (Vegetation Change)",
    "M36_composite":      "Cloud-Free Annual Composite (Sentinel-2 Median)",
    "M37_ferrous":        "Ferrous Mineral Index (SWIR B11/B8)",
    "M38_carb_alt":      "Carbonate Alteration Index (SWIR B11/B12)",
}


def generate_maps(bbox: dict, confidence: Optional[float] = None,
                  map_types: Optional[list] = None) -> dict:
    """
    Generate thumbnail URLs for all requested map types.
    Returns dict: map_type → {"url": str|None, "label": str, "status": "ok"|"failed"|"unavailable"}
    """
    if map_types is None:
        map_types = list(MAP_GENERATORS.keys())

    results = {}
    for mt in map_types:
        gen = MAP_GENERATORS.get(mt)
        if not gen:
            results[mt] = {"url": None, "label": mt, "status": "unknown_type"}
            continue

        cache_key = _cache_key(bbox, mt)
        cached = _cache_get(cache_key)
        if cached:
            results[mt] = {"url": cached, "label": MAP_LABELS.get(mt, mt), "status": "ok", "cached": True}
            continue

        try:
            if mt == "M07_prospectivity":
                url = gen(bbox, confidence)
            else:
                url = gen(bbox)

            if url:
                _cache_set(cache_key, url)
                results[mt] = {"url": url, "label": MAP_LABELS.get(mt, mt), "status": "ok"}
            else:
                results[mt] = {"url": None, "label": MAP_LABELS.get(mt, mt), "status": "unavailable"}
        except Exception as e:
            logger.error(f"Map generation error {mt}: {e}")
            results[mt] = {"url": None, "label": MAP_LABELS.get(mt, mt), "status": "failed", "error": str(e)}

    return results


# ── Flask Blueprint ───────────────────────────────────────────────────────────
app = Blueprint("map_engine", __name__)


@app.route("/api/maps/generate", methods=["POST", "OPTIONS"])
def api_generate_maps():
    if request.method == "OPTIONS":
        return jsonify({}), 200

    body = request.get_json(silent=True) or {}
    geometry = body.get("geometry")
    centroid = body.get("centroid")
    lat = body.get("lat")
    lng = body.get("lng")
    confidence = body.get("confidence")
    map_types = body.get("map_types")
    size_km = float(body.get("size_km", 15.0))

    if geometry:
        bbox = _bbox_from_polygon(geometry)
    elif centroid:
        bbox = _bbox_from_centroid(centroid["lat"], centroid["lng"], size_km)
    elif lat is not None and lng is not None:
        bbox = _bbox_from_centroid(float(lat), float(lng), size_km)
    else:
        return jsonify({"error": "Provide geometry, centroid, or lat/lng"}), 400

    if not bbox:
        return jsonify({"error": "Could not compute bounding box from provided geometry"}), 400

    if not _get_ee():
        return jsonify({
            "maps":    {mt: {"url": None, "label": MAP_LABELS.get(mt, mt), "status": "ee_unavailable"}
                        for mt in (map_types or list(MAP_GENERATORS.keys()))},
            "bbox":    bbox,
            "warning": "Google Earth Engine not available — maps cannot be generated in this environment",
        })

    maps = generate_maps(bbox, confidence=confidence, map_types=map_types)
    return jsonify({"maps": maps, "bbox": bbox})


@app.route("/api/maps/project/<project_id>", methods=["GET", "OPTIONS"])
def api_project_maps(project_id):
    if request.method == "OPTIONS":
        return jsonify({}), 200

    # Load project geometry and trigger map generation
    try:
        from project_engine import _load, _get_user_id
        user_id = _get_user_id()
        project = _load(project_id, user_id)
        if not project:
            return jsonify({"error": "Project not found"}), 404

        geometry = project.get("geometry")
        centroid = project.get("centroid")
        confidence = None
        if project.get("scan_results"):
            last = project["scan_results"][-1]
            confidence = (last.get("result", {}).get("analysis", {}) or {}).get("Confidence")

        if geometry:
            bbox = _bbox_from_polygon(geometry)
        elif centroid:
            bbox = _bbox_from_centroid(centroid["lat"], centroid["lng"])
        else:
            return jsonify({"error": "Project has no geometry"}), 400

        if not _get_ee():
            return jsonify({
                "project_id": project_id,
                "maps": {mt: {"url": None, "label": MAP_LABELS.get(mt, mt), "status": "ee_unavailable"}
                         for mt in MAP_GENERATORS},
                "warning": "EE unavailable",
            })

        maps = generate_maps(bbox, confidence=confidence)
        return jsonify({"project_id": project_id, "maps": maps, "bbox": bbox})

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/maps/layers", methods=["GET"])
def api_map_layers():
    return jsonify({
        "layers": [
            {"id": k, "label": MAP_LABELS[k]} for k in MAP_GENERATORS
        ]
    })
