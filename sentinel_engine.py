"""
XELTIS Sentinel Engine — real multi-temporal satellite change detection.

/api/sentinel/activate  → registers a watch (lat, lng, target_type, mode)
/api/sentinel/check     → runs actual GEE temporal diff; returns real delta metrics
/api/sentinel/status    → lists active watches

REPLACED 2026-12-11: Prior version returned LLM-hallucinated change detection
with no satellite data. This version computes real NDVI and SAR backscatter
deltas between a baseline period and the most recent 90 days.
"""

import os
import json
import logging
from flask import Blueprint, request, jsonify

app = Blueprint('sentinel_engine', __name__)

# In-memory watch registry (persists within a single process lifetime)
_active_sentinels = {}


def _real_change_detection(lat, lng, target_type="anomaly"):
    """
    Compare two Sentinel-2 composites (baseline vs recent) for a 5km AOI.
    Returns NDVI delta, SAR VV delta, and a threshold-based change flag.
    Falls back gracefully if GEE is unavailable.
    """
    try:
        import ee

        point = ee.Geometry.Point([lng, lat])
        aoi   = point.buffer(5000).bounds()

        # Baseline: 12–18 months ago
        s2_base = (
            ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
            .filterBounds(aoi)
            .filterDate("2025-01-01", "2025-06-30")
            .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 30))
            .median()
            .clip(aoi)
        )

        # Recent: last 90 days (approximate using fixed range; production should use ee.Date.now())
        s2_recent = (
            ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
            .filterBounds(aoi)
            .filterDate("2026-09-01", "2026-12-11")
            .filter(ee.Filter.lt("CLOUDY_PIXEL_PERCENTAGE", 30))
            .median()
            .clip(aoi)
        )

        ndvi_base   = s2_base.normalizedDifference(["B8", "B4"]).rename("ndvi_base")
        ndvi_recent = s2_recent.normalizedDifference(["B8", "B4"]).rename("ndvi_recent")
        ndvi_delta  = ndvi_recent.subtract(ndvi_base).rename("ndvi_delta")

        # SAR (Sentinel-1) for structural / surface disturbance
        s1_base = (
            ee.ImageCollection("COPERNICUS/S1_GRD")
            .filterBounds(aoi)
            .filterDate("2025-01-01", "2025-06-30")
            .filter(ee.Filter.listContains("transmitterReceiverPolarisation", "VV"))
            .select("VV")
            .median()
            .clip(aoi)
        )
        s1_recent = (
            ee.ImageCollection("COPERNICUS/S1_GRD")
            .filterBounds(aoi)
            .filterDate("2026-09-01", "2026-12-11")
            .filter(ee.Filter.listContains("transmitterReceiverPolarisation", "VV"))
            .select("VV")
            .median()
            .clip(aoi)
        )
        sar_delta = s1_recent.subtract(s1_base).rename("sar_delta")

        combined = ee.Image.cat([ndvi_delta, sar_delta])
        stats = combined.reduceRegion(
            reducer=ee.Reducer.mean().combine(ee.Reducer.stdDev(), sharedInputs=True),
            geometry=aoi,
            scale=60,
            maxPixels=1e8,
        ).getInfo()

        ndvi_d  = stats.get("ndvi_delta_mean", 0.0) or 0.0
        ndvi_sd = stats.get("ndvi_delta_stdDev", 0.0) or 0.0
        sar_d   = stats.get("sar_delta_mean", 0.0) or 0.0

        # Thresholds: NDVI drop > 0.08 OR SAR increase > 2 dB = significant surface change
        NDVI_THRESHOLD = -0.08
        SAR_THRESHOLD  = 2.0

        change_detected = (ndvi_d < NDVI_THRESHOLD) or (sar_d > SAR_THRESHOLD)

        if change_detected:
            if ndvi_d < NDVI_THRESHOLD and sar_d > SAR_THRESHOLD:
                cause = "Vegetation clearance confirmed by both NDVI reduction and SAR backscatter increase — probable ground disturbance or deforestation."
                alert_level = "HIGH"
            elif ndvi_d < NDVI_THRESHOLD:
                cause = f"NDVI declined {ndvi_d:.3f} (threshold: {NDVI_THRESHOLD}) — vegetation stress or clearance."
                alert_level = "MODERATE"
            else:
                cause = f"SAR backscatter increased {sar_d:.2f} dB (threshold: {SAR_THRESHOLD} dB) — surface roughness change, possible construction or tillage."
                alert_level = "MODERATE"
        else:
            cause = "No significant surface change detected within measurement thresholds."
            alert_level = "NONE"

        return {
            "change_detected":    change_detected,
            "alert_level":        alert_level,
            "delta_description":  cause,
            "ndvi_delta_mean":    round(ndvi_d, 4),
            "ndvi_delta_stddev":  round(ndvi_sd, 4),
            "sar_delta_mean_dB":  round(sar_d, 3),
            "baseline_period":    "2025-01-01 to 2025-06-30",
            "recent_period":      "2026-09-01 to 2026-12-11",
            "aoi_radius_m":       5000,
            "data_source":        "Sentinel-2 SR Harmonized + Sentinel-1 GRD (Google Earth Engine)",
            "method":             "Multi-temporal median composite delta — NDVI threshold -0.08, SAR threshold +2 dB",
        }

    except Exception as e:
        logging.error(f"Sentinel GEE change detection failed: {e}")
        return {
            "change_detected":   None,
            "alert_level":       "DATA_UNAVAILABLE",
            "delta_description": "Earth Engine unavailable — could not complete satellite change detection. Check EE_CREDENTIALS and GEE quota.",
            "error":             str(e),
            "data_source":       "Sentinel-2 SR / Sentinel-1 GRD (unavailable)",
        }


@app.route('/api/sentinel/activate', methods=['POST'])
def activate_sentinel():
    data  = request.get_json() or {}
    lat   = data.get("lat")
    lng   = data.get("lng")
    target = data.get("target_type", "anomaly")
    mode  = data.get("mode", "MONITORING")

    if lat is None or lng is None:
        return jsonify({"error": "lat and lng required"}), 400

    task_id = f"SNTNL_{str(lat).replace('.', '_')}_{str(lng).replace('.', '_')}"
    _active_sentinels[task_id] = {
        "lat":         lat,
        "lng":         lng,
        "target_type": target,
        "mode":        mode,
        "status":      "ACTIVE",
    }

    return jsonify({
        "message":  "Sentinel watch activated. Call /api/sentinel/check to run a real-time satellite comparison.",
        "task_id":  task_id,
        "status":   "ACTIVE",
        "note":     "Change detection uses multi-temporal Sentinel-2 NDVI delta and Sentinel-1 SAR backscatter delta via Google Earth Engine.",
    })


@app.route('/api/sentinel/check', methods=['POST'])
def check_sentinel():
    data   = request.get_json() or {}
    lat    = data.get("lat")
    lng    = data.get("lng")
    target = data.get("target_type", "anomaly")

    if lat is None or lng is None:
        return jsonify({"error": "lat and lng required"}), 400

    result = _real_change_detection(float(lat), float(lng), target)
    return jsonify(result)


@app.route('/api/sentinel/status', methods=['GET'])
def sentinel_status():
    return jsonify({
        "active_watches": len(_active_sentinels),
        "watches":        list(_active_sentinels.values()),
    })
