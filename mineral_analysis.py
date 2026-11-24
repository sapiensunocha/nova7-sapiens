import os
import json
import math
import logging
from flask import Blueprint, request, jsonify
from flask_cors import CORS
import ee

# 1. INIT LOGGING
logger = logging.getLogger("MINERAL_ANALYSIS")

# 2. CREATE BLUEPRINT
app = Blueprint('mineral_analysis', __name__)

# --- GOOGLE EARTH ENGINE INITIALIZATION (FIXED) ---
try:
    ee_creds_raw = os.getenv('EE_CREDENTIALS')
    if ee_creds_raw:
        # Clean the string and parse JSON
        ee_data = json.loads(ee_creds_raw.strip().strip("'").strip('"'))
        
        # Format the private key to handle newlines correctly
        pk = ee_data['private_key'].replace('\\n', '\n')
        
        creds = ee.ServiceAccountCredentials(
            email=ee_data['client_email'],
            key_data=pk
        )
        
        # Initialize with the specific project ID from your credentials
        ee.Initialize(creds, project=ee_data.get('project_id'))
        logger.info("✅ GEE Service Account authenticated for Mineral Analysis.")
    else:
        # Fallback to default (likely to fail on server without gcloud login)
        ee.Initialize()
        logger.info("✅ GEE default initialized.")
except Exception as e:
    logger.error(f"❌ Earth Engine failed to initialize in Mineral Analysis: {e}")

# --- API ENDPOINT DEFINITION ---
@app.route('/api/analyze', methods=['GET', 'OPTIONS'])
def analyze_location():
    """
    API endpoint to analyze gold prospectivity for a given lat/lng.
    e.g., /api/analyze?lat=40.758&lng=-116.864
    """
    if request.method == 'OPTIONS':
        return jsonify({"status": "ok"}), 200

    try:
        lat = float(request.args.get('lat'))
        lng = float(request.args.get('lng'))
    except (TypeError, ValueError):
        return jsonify({"status": "error", "message": "Invalid or missing 'lat' and 'lng' parameters."}), 400

    logger.info(f"🛰️ Processing Gold Analysis request for LAT: {lat}, LNG: {lng}...")

    try:
        # --- CORE GEE ANALYSIS LOGIC ---
        target_point = ee.Geometry.Point([lng, lat])
        aoi = target_point.buffer(15000)

        def mask_s2_clouds(image):
            qa = image.select('QA60')
            cloud_bit_mask, cirrus_bit_mask = 1 << 10, 1 << 11
            mask = qa.bitwiseAnd(cloud_bit_mask).eq(0).And(qa.bitwiseAnd(cirrus_bit_mask).eq(0))
            return image.updateMask(mask).divide(10000).copyProperties(image, ["system:time_start"])

        # Data collection through 2025
        s2_image = (ee.ImageCollection('COPERNICUS/S2_SR_HARMONIZED')
                     .filterDate('2022-01-01', '2025-12-31')
                     .filter(ee.Filter.lt('CLOUDY_PIXEL_PERCENTAGE', 25))
                     .filterBounds(aoi)
                     .map(mask_s2_clouds)
                     .median()
                     .clip(aoi))

        # Band Math for Mineral Indicators
        iron_oxide_ratio = s2_image.select('B11').divide(s2_image.select('B8A'))
        clay_hydroxyl_ratio = s2_image.select('B11').divide(s2_image.select('B12'))
        
        alteration_composite = ee.Image.cat([
            clay_hydroxyl_ratio.rename('ClayHydroxyl'),
            iron_oxide_ratio.rename('IronOxide'),
            s2_image.select('B4').divide(s2_image.select('B2')).rename('RedBlueRatio')
        ])

        dem = ee.Image('USGS/SRTMGL1_003')
        hillshade = ee.Terrain.hillshade(dem.updateMask(dem.gt(0))).clip(aoi)

        # Proximity Analysis via OpenStreetMap Overpass (MRDS GEE asset no longer available)
        proximity_result = {"found": False, "message": "Proximity data not available for this location."}
        try:
            overpass_url = "https://overpass-api.de/api/interpreter"
            overpass_query = f"""
            [out:json][timeout:15];
            (
              node["landuse"="quarry"](around:100000,{lat},{lng});
              node["industrial"="mine"](around:100000,{lat},{lng});
              way["landuse"="quarry"](around:100000,{lat},{lng});
            );
            out center 5;
            """
            osm_res = requests.get(overpass_url, params={'data': overpass_query}, timeout=20)
            if osm_res.status_code == 200:
                elements = osm_res.json().get('elements', [])
                if elements:
                    el = elements[0]
                    el_lat = el.get('lat') or el.get('center', {}).get('lat', lat)
                    el_lng = el.get('lon') or el.get('center', {}).get('lon', lng)
                    dist_km = ((el_lat - lat)**2 + (el_lng - lng)**2)**0.5 * 111
                    name = el.get('tags', {}).get('name', 'Unnamed mining site')
                    proximity_result = {"found": True, "name": name,
                                        "distance_km": f"{dist_km:.2f}", "source": "OpenStreetMap"}
        except Exception:
            pass

        # Lithology from DEM-derived terrain classification (GLiM asset no longer accessible)
        try:
            elev_val = dem.reduceRegion(
                reducer=ee.Reducer.mean(), geometry=target_point, scale=90, maxPixels=1e6
            ).getInfo().get('elevation', 0) or 0
            slope_val = ee.Terrain.slope(dem).reduceRegion(
                reducer=ee.Reducer.mean(), geometry=target_point, scale=90, maxPixels=1e6
            ).getInfo().get('slope', 0) or 0
            if elev_val > 2500:
                geology_description = "High-altitude terrain — likely metamorphic or intrusive crystalline basement"
            elif elev_val > 1000 and slope_val > 15:
                geology_description = "Elevated dissected terrain — probable metamorphic or volcanic lithology"
            elif elev_val > 500 and slope_val > 8:
                geology_description = "Moderate elevation — possible sedimentary or low-grade metamorphic rocks"
            elif slope_val < 3:
                geology_description = "Flat low-lying terrain — likely unconsolidated sediments or alluvial cover"
            else:
                geology_description = "Mixed terrain signature — geological character requires field verification"
        except Exception:
            geology_description = "Terrain analysis unavailable"

        # Generate Map Tile URLs
        alteration_map_id = alteration_composite.getMapId({'min': 0.8, 'max': 2.5})
        hillshade_map_id = hillshade.getMapId({'min': 100, 'max': 250})
        true_color_map_id = s2_image.getMapId({'bands': ['B4', 'B3', 'B2'], 'min': 0.0, 'max': 0.3})

        response_data = {
            "status": "success",
            "inputCoordinates": {"lat": lat, "lng": lng},
            "results": {
                "geologicalSetting": {"description": geology_description, "source": "DEM-derived terrain classification (SRTM 90m)"},
                "structuralControls": {"description": "Linear features in the hillshade may indicate faults or fractures."},
                "hydrothermalAlteration": {
                    "description": "Composite highlights mineral groups associated with gold.",
                    "legend": {"brightRedMagenta": "Clay/Mica Alteration", "brightGreenYellow": "Iron Oxide Alteration", "brightWhite": "Combination Target"}
                },
                "proximityToKnownDeposits": proximity_result,
                "notesAndLimitations": ["This is a first-pass remote sensing analysis.", "All targets require on-the-ground field verification."]
            },
            "mapLayers": {
                "alterationComposite": {"tileUrl": alteration_map_id['tile_fetcher'].url_format},
                "structuralHillshade": {"tileUrl": hillshade_map_id['tile_fetcher'].url_format},
                "trueColor": {"tileUrl": true_color_map_id['tile_fetcher'].url_format}
            }
        }
        logger.info(f"✅ Successfully processed request for LAT: {lat}, LNG: {lng}")
        return jsonify(response_data)

    except Exception as e:
        logger.error(f"❌ Error processing request for LAT: {lat}, LNG: {lng}. Error: {e}")
        return jsonify({"status": "error", "message": f"An internal server error occurred: {e}"}), 500