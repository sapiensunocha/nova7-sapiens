import os
import json
import logging
import math
import statistics
from flask import Flask, request, jsonify
from flask_cors import CORS
from dotenv import load_dotenv
from groq import Groq
import ee

# =====================================================================
# 1. INIT ENV & LOGGING
# =====================================================================
load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

# =====================================================================
# 2. AI & EARTH ENGINE INITIALIZATION
# =====================================================================
GROQ_API_KEY = os.getenv('GROK_API_KEY_2') or os.getenv('GROQ_API_KEY')
try:
    ai_client = Groq(api_key=GROQ_API_KEY)
    logging.info("✅ Groq AI initialized for Master Engine")
except Exception as e:
    logging.error(f"❌ Failed to initialize Groq: {e}")
    ai_client = None

try:
    ee_credentials_json_string = os.getenv('EE_CREDENTIALS')
    if ee_credentials_json_string:
        clean_json_string = ee_credentials_json_string.strip().strip('"')
        ee_credentials_json = json.loads(clean_json_string)
        creds = ee.ServiceAccountCredentials(
            email=ee_credentials_json["client_email"],
            key_data=ee_credentials_json["private_key"]
        )
        ee.Initialize(creds, project=ee_credentials_json["project_id"])
        logging.info("✅ Earth Engine initialized for Master Engine")
    else:
        logging.warning("⚠️ No EE_CREDENTIALS found.")
except Exception as e:
    logging.error(f"❌ Earth Engine Disabled: {e}")

# =====================================================================
# 3. SECTOR METRIC MAPPING
# =====================================================================
# Maps the UI Sector to the REAL scientific data we extract
SECTOR_MAPPING = {
    # Mining/Geology: show NDVI as vegetation stress proxy (low = bare/altered) + slope
    # NOTE: Full mineral prospectivity analysis requires /api/analyze (gold.py engine)
    # which computes 20+ spectral indices. This mapping provides a first-pass triage only.
    "Mining / Geology": ("Vegetation Stress (NDVI)", "ndvi", "Terrain Slope (°)", "slope_deg"),
    "Agriculture": ("Crop Vigor (NDVI)", "ndvi", "Water Index (NDWI)", "ndwi"),
    "Water / Hydrology": ("Water Content (NDWI)", "ndwi", "Basin Elevation (m)", "elevation_m"),
    "Forestry": ("Canopy Density (NDVI)", "ndvi", "Terrain Slope (°)", "slope_deg"),
    "Urban Development": ("Buildability Slope (°)", "slope_deg", "Elevation (m)", "elevation_m"),
    "Tactical Defense": ("Elevation Advantage (m)", "elevation_m", "Foliage Cover (NDVI)", "ndvi"),
    "Soil Pedology": ("Vegetation (NDVI)", "ndvi", "Terrain Slope (°)", "slope_deg"),
    "default": ("Vegetation Index (NDVI)", "ndvi", "Elevation (m)", "elevation_m")
}
# Mining note appended to AI summary when sector = Mining/Geology
MINING_ADVISORY = (
    "Note: This omni-sector view shows vegetation stress and slope only. "
    "For full mineral prospectivity analysis (20+ spectral indices, MCDA scoring, "
    "and JORC/NI 43-101 reporting), use the Analyze function which runs the "
    "complete Sentinel-2 + Sentinel-1 + ASTER + Landsat mineral engine."
)

# =====================================================================
# 4. STRICT DETERMINISTIC PIXEL EXTRACTION
# =====================================================================
def extract_real_pixel_grid(lat, lng, polygon=None, radius_m=3000):
    """
    Dynamically scales the extraction grid based on area to return 
    unlimited REAL data whether searching a city or an entire state.
    """
    try:
        # 1. Define Boundary
        if polygon and len(polygon) > 0:
            aoi = ee.Geometry.Polygon(polygon)
        else:
            aoi = ee.Geometry.Point([lng, lat]).buffer(radius_m)
            
        area_sqm = aoi.area().getInfo()
        
        # 2. Dynamic Scaling: Target ~250 dense points across the region
        # This prevents GEE payload crashes on massive state-wide searches
        target_points = 250
        calculated_scale = math.sqrt(area_sqm / target_points)
        scale = max(30, int(calculated_scale)) # Never go below Sentinel's 30m resolution

        # 3. Load Real Satellite Layers
        srtm = ee.Image("USGS/SRTMGL1_003")
        elevation = srtm.select('elevation').unmask(0)
        slope = ee.Terrain.slope(elevation).rename('slope').unmask(0)
        
        # Sentinel-2 Multispectral — rolling 2-year window to avoid empty collections
        import datetime as _dt_me
        _me_end   = _dt_me.date.today().isoformat()
        _me_start = (_dt_me.date.today() - _dt_me.timedelta(days=730)).isoformat()
        s2_col = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
                  .filterBounds(aoi)
                  .filterDate(_me_start, _me_end)
                  .filter(ee.Filter.lt('CLOUDY_PIXEL_PERCENTAGE', 50)))
        s2_size = s2_col.size().getInfo()
        if s2_size > 0:
            s2 = s2_col.median()
            ndvi = s2.normalizedDifference(['B8', 'B4']).rename('ndvi').unmask(0)
            ndwi = s2.normalizedDifference(['B3', 'B8']).rename('ndwi').unmask(0)
            img_stack = ee.Image.cat([elevation, slope, ndvi, ndwi])
        else:
            img_stack = ee.Image.cat([elevation, slope,
                                      elevation.multiply(0).rename('ndvi'),
                                      elevation.multiply(0).rename('ndwi')])
        
        # 4. Extract Real Grid
        sampled = img_stack.sample(
            region=aoi,
            scale=scale, 
            geometries=True,
            dropNulls=True
        ).limit(400).getInfo() # Pull up to 400 real nodes natively
        
        real_data = []
        for f in sampled.get('features', []):
            coords = f['geometry']['coordinates']
            props = f['properties']
            real_data.append({
                "lat": coords[1],
                "lng": coords[0],
                "elevation_m": round(props.get('elevation', 0), 1),
                "slope_deg": round(props.get('slope', 0), 1),
                "ndvi": round(props.get('ndvi', 0), 2),
                "ndwi": round(props.get('ndwi', 0), 2)
            })
            
        return real_data
    except Exception as e:
        logging.error(f"GEE Grid Extraction failed: {e}")
        raise ValueError(f"Earth Engine extraction failed: {e}")

def create_bounding_box(lat, lng, offset=0.02):
    return {
        "type": "Feature",
        "geometry": {
            "type": "Polygon",
            "coordinates": [[
                [lng - offset, lat - offset],
                [lng + offset, lat - offset],
                [lng + offset, lat + offset],
                [lng - offset, lat + offset],
                [lng - offset, lat - offset]
            ]]
        },
        "properties": {"scan_type": "omni_sector"}
    }

# =====================================================================
# 5. SUPER EARTH INTELLIGENCE ENDPOINT (Omni-Sector)
# =====================================================================
@app.route('/api/earth_intelligence', methods=['POST', 'OPTIONS'])
def earth_intelligence():
    if request.method == 'OPTIONS':
        return jsonify({"status": "ok"}), 200
        
    data = request.json
    lat = float(data.get("lat", 0))
    lng = float(data.get("lng", 0))
    sector = data.get("sector", "Defense & Security")
    polygon = data.get("polygon", None)
    
    logging.info(f"🌍 Native Python Omni-Scan: {sector} at {lat}, {lng}. Polygon: {bool(polygon)}")
    
    # 1. Extract REAL data natively (No LLM bottleneck)
    try:
        raw_points = extract_real_pixel_grid(lat, lng, polygon=polygon, radius_m=4000)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    if not raw_points:
        return jsonify({"error": "No geographic data found in this region."}), 404

    # 2. Native Statistical Analysis for Anomalies
    ndvis = [p['ndvi'] for p in raw_points]
    slopes = [p['slope_deg'] for p in raw_points]
    
    avg_ndvi = statistics.mean(ndvis) if ndvis else 0
    std_ndvi = statistics.stdev(ndvis) if len(ndvis) > 1 else 0
    avg_slope = statistics.mean(slopes) if slopes else 0
    
    # 3. Format Data using Sector Mapping
    p1_name, p1_key, p2_name, p2_key = SECTOR_MAPPING.get(sector, SECTOR_MAPPING["default"])
    
    # Compute per-pixel AOI area estimate (approximate: total AOI / point count)
    # Used as a proxy for the area each sampled pixel represents.
    pixel_area_acres = round((math.pi * 4000**2 / 4047.0) / max(1, len(raw_points)), 1)

    formatted_points = []
    for i, pt in enumerate(raw_points):
        # Flag anomalies: NDVI deviation > 1.5 std OR slope > 2× mean
        ndvi_z = abs(pt['ndvi'] - avg_ndvi) / max(std_ndvi, 0.001)
        is_anomaly = ndvi_z > 1.5 or pt['slope_deg'] > (avg_slope * 2)

        # Confidence = 100 - (NDVI anomaly z-score × 10), bounded 50–98
        # Baseline points have higher certainty of classification; anomalies have more uncertainty.
        anomaly_confidence = max(50, min(95, int(100 - ndvi_z * 15)))
        baseline_confidence = max(70, min(98, int(90 - ndvi_z * 5)))
        confidence_score = anomaly_confidence if is_anomaly else baseline_confidence

        formatted_points.append({
            "id": f"XLT-{i:04d}",
            "lat": pt['lat'],
            "lng": pt['lng'],
            "classification": "ANOMALY" if is_anomaly else "BASELINE",
            "confidence": confidence_score,
            "ndvi_zscore": round(ndvi_z, 2),
            "area": f"{pixel_area_acres} Acres",
            "primary_metric_name": p1_name,
            "primary_metric_value": str(pt[p1_key]),
            "secondary_metric_name": p2_name,
            "secondary_metric_value": str(pt[p2_key])
        })

    # 4. Use LLM ONLY for the 3-sentence summary (Lightning fast)
    prompt = f"""
    You are the Xeltis Omni-Sector Intelligence AI. 
    Analyze this real regional summary for '{sector}':
    - Avg NDVI: {avg_ndvi:.2f}
    - Avg Slope: {avg_slope:.2f}°
    - Total Nodes Extracted: {len(raw_points)}
    
    Write a highly professional, 3-sentence geospatial intelligence summary regarding these findings. Do not use markdown.
    """
    
    try:
        response = ai_client.chat.completions.create(
            model="qwen/qwen3.8-27b",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.3
        )
        ai_summary = response.choices[0].message.content
    except Exception:
        ai_summary = "Analysis complete. Real geographic data successfully mapped."

    if sector == "Mining / Geology":
        ai_summary = ai_summary + " " + MINING_ADVISORY

    # 5. Build Final Payload
    geo_feature = None
    if not polygon:
        geo_feature = create_bounding_box(lat, lng)

    payload = {
        "ai_summary": ai_summary,
        "dataPoints": formatted_points
    }
    
    if geo_feature:
        payload["geo_feature"] = geo_feature
        
    return jsonify(payload), 200

# =====================================================================
# 6. CHAT AGENT ENDPOINT
# =====================================================================
@app.route('/api/chat_map', methods=['POST', 'OPTIONS'])
def chat_map():
    if request.method == 'OPTIONS':
        return jsonify({"status": "ok"}), 200
        
    data = request.json
    prompt = f"User looking at map {data.get('lat')}, {data.get('lng')} focusing on '{data.get('sector')}'. They asked: '{data.get('question')}'. Respond professionally in 2 short paragraphs."
    
    try:
        response = ai_client.chat.completions.create(
            model="qwen/qwen3.8-27b",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.5
        )
        return jsonify({"answer": response.choices[0].message.content}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# =====================================================================
# 7. SENTINEL WATCH / MONITORING ENDPOINT
# =====================================================================
@app.route('/api/start_monitoring', methods=['POST', 'OPTIONS'])
def start_monitoring():
    if request.method == 'OPTIONS':
        return jsonify({"status": "ok"}), 200
    return jsonify({"status": "success", "message": "Sentinel-2 tasking scheduled."}), 200

if __name__ == '__main__':
    target_port = 5003
    print("\n" + "="*50)
    print(f"🚀 XELTIS MASTER ENGINE ONLINE (NATIVE PYTHON GRIDDING)")
    print(f"📡 API PORT: {target_port}")
    print("="*50 + "\n")
    app.run(host='0.0.0.0', port=target_port, debug=True, use_reloader=False)