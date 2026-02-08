# gold.py
# Flask API for GOLD mineralization exploration insights with advanced economic heuristics

import ee
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from geopy.distance import geodesic
import sys
import os
import json
import time
import logging
from math import cos, radians
import socket
from supabase import create_client, Client

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# -------------------------------
# EARTH ENGINE INIT
# -------------------------------
try:
    ee_credentials_json_string = os.getenv('EE_CREDENTIALS')
    if not ee_credentials_json_string:
        raise ValueError("❌ EE_CREDENTIALS environment variable not set.")
    
    clean_json_string = ee_credentials_json_string.strip().strip('"')
    ee_credentials_json = json.loads(clean_json_string)

    creds = ee.ServiceAccountCredentials(
        email=ee_credentials_json["client_email"],
        key_data=ee_credentials_json["private_key"]
    )
    ee.Initialize(creds, project=ee_credentials_json["project_id"])
    logging.info("✅ Earth Engine initialized successfully")

except Exception as e:
    logging.critical(f"❌ Failed to initialize Earth Engine: {e}")
    sys.exit(1)

# -------------------------------
# SUPABASE INIT
# -------------------------------
SUPABASE_URL = 'https://weabfpujnqiefcoypybf.supabase.co'
SUPABASE_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndlYWJmcHVqbnFpZWZjb3lweWJmIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzA0MzgzMTcsImV4cCI6MjA4NjAxNDMxN30.WvkYDssgvPRSVghDwPsioNQu5Z9ecPpiNCpSMPQiEd0'
try:
    supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
    logging.info("✅ Supabase client initialized successfully")
except Exception as e:
    logging.error(f"❌ Supabase init failed: {e}")

# -------------------------------
# FLASK APP SETUP
# -------------------------------
app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

# -------------------------------
# GLOBAL CONSTANTS
# -------------------------------
GOLD_PRICE_PER_G_T = 64  # USD per gram
RECOVERY_FACTOR = 0.85
KNOWN_DEPOSITS = [
    {"name": "Kibali Gold Mine", "lat": 3.1, "lng": 29.6},
    {"name": "Geita Gold Mine", "lat": -2.8, "lng": 32.2},
    {"name": "Witwatersrand", "lat": -26.2, "lng": 28.0},
]

# -------------------------------
# CORE ANALYSIS FUNCTIONS
# -------------------------------
def get_aoi(lat, lng, size_km=2.5):
    point = ee.Geometry.Point([lng, lat])
    return point.buffer(size_km * 500).bounds()

def compute_gold_proxies(aoi):
    try:
        # Fast & Efficient: 1-year data range
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(aoi)
              .filterDate('2023-01-01', '2024-01-01')
              .sort('CLOUDY_PIXEL_PERCENTAGE')
              .first())

        if not s2: return {}

        s2 = s2.clip(aoi)
        b2, b3, b4, b8, b11, b12 = [s2.select(b) for b in ["B2", "B3", "B4", "B8", "B11", "B12"]]

        # Scientific Ratios for Gold Alteration
        iron_oxide = b4.divide(b2).rename("Iron_Oxide_Index")
        hydroxyl = b11.divide(b8).rename("Hydroxyl_Index")
        silica = b8.divide(b11).rename("Silica_Index")
        
        dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        slope = ee.Terrain.slope(dem).rename("Slope")

        combined = iron_oxide.addBands([hydroxyl, silica, slope])
        
        # Reduced scale to 60m for faster processing while maintaining detail
        stats = combined.reduceRegion(
            reducer=ee.Reducer.mean(),
            geometry=aoi,
            scale=60,
            maxPixels=1e9
        ).getInfo()

        return stats
    except Exception as e:
        logging.error(f"❌ EE Error: {e}")
        return {}

def assess_gold_potential(stats):
    if not stats: 
        return {"Gold_Potential": "Low", "Confidence": 0, "Indicators": {}, "Depth_Estimate": {}}
    
    iron = stats.get("Iron_Oxide_Index", 0) or 0
    hydrox = stats.get("Hydroxyl_Index", 0) or 0
    silica = stats.get("Silica_Index", 0) or 0
    slope = stats.get("Slope", 0) or 0

    # Economic Heuristics
    score = 0
    if iron > 1.2: score += 30
    if hydrox > 1.0: score += 30
    if silica > 0.8: score += 20
    if slope > 5: score += 20

    confidence = min(99, int(score))
    
    # Depth & Tonnage Calculation
    depth = max(10, 150 - int(slope * 2 + hydrox * 10))
    tonnes = int(depth * (iron + hydrox) * 1200)
    grade = round((iron + silica) * 2.5, 2)
    contained_oz = round(tonnes * grade / 31.1035, 2)
    
    potential = "High" if confidence > 80 else "Moderate" if confidence > 40 else "Low"

    return {
        "Gold_Potential": potential,
        "Confidence": confidence,
        "Indicators": {
            "Iron_Oxides": round(iron, 2),
            "Hydroxyl_Alteration": round(hydrox, 2),
            "Silica_Alteration": round(silica, 2),
            "Slope": round(slope, 2)
        },
        "Depth_Estimate": {
            "Depth_m": depth,
            "Estimated_Tonnes": tonnes,
            "Grade_g_t": grade,
            "Contained_Au_oz": contained_oz,
            "Uncertainty": max(5, 100 - confidence)
        }
    }

def find_nearby_anomalies_grid(lat, lng):
    """
    🔍 SMART GRID SCANNING
    Instead of checking just one point, this scans a pattern around the location
    to highlight hotspots and show the user exactly where the concentration is.
    """
    results = []
    
    # Define a 5-point cross pattern (Center + N, S, E, W) approx 500m apart
    offsets = [
        (0, 0),          # Center (User Click)
        (0.0045, 0),     # North ~500m
        (-0.0045, 0),    # South ~500m
        (0, 0.0045),     # East ~500m
        (0, -0.0045)     # West ~500m
    ]
    
    logging.info(f"📡 Scanning {len(offsets)} points around location...")

    for dlat, dlng in offsets:
        try:
            target_lat = lat + dlat
            target_lng = lng + dlng
            
            # Fast analysis for each point
            aoi = get_aoi(target_lat, target_lng, size_km=1.0)
            stats = compute_gold_proxies(aoi)
            interp = assess_gold_potential(stats)
            
            # Calculate value
            contained_oz = interp["Depth_Estimate"].get("Contained_Au_oz", 0)
            value = contained_oz * GOLD_PRICE_PER_G_T * RECOVERY_FACTOR
            
            # Find nearest known mine
            nearest = min(KNOWN_DEPOSITS, key=lambda x: geodesic((target_lat, target_lng), (x["lat"], x["lng"])).km)
            dist_to_mine = round(geodesic((target_lat, target_lng), (nearest["lat"], nearest["lng"])).km, 1)

            interp["Proximity_to_Known_Deposits"] = {
                "deposit": nearest["name"],
                "distance_km": dist_to_mine
            }

            # Add to results
            results.append({
                "lat": target_lat,
                "lng": target_lng,
                "distance_km": round(geodesic((lat, lng), (target_lat, target_lng)).km, 2),
                "result": interp,
                "composite_score": round(value, 2),
                "ranking_explanation": f"Concentration: {interp['Confidence']}% | Est. Value: ${int(value/1000)}k"
            })
            
        except Exception as e:
            logging.warning(f"⚠️ Point scan failed: {e}")
            continue

    # Sort results so the BEST anomaly is first
    results.sort(key=lambda x: x['composite_score'], reverse=True)
    return results

# -------------------------------
# API ENDPOINT
# -------------------------------
@app.route('/api/analyze_gold', methods=['GET'])
def analyze_gold():
    try:
        lat = float(request.args.get("lat"))
        lng = float(request.args.get("lng"))
        lang = request.args.get("lang", "en")

        logging.info(f"🚀 Analyzing Cluster at Lat: {lat}, Lng: {lng}...")

        # Run the Smart Grid Scan
        anomalies = find_nearby_anomalies_grid(lat, lng)
        
        if not anomalies:
            return jsonify({"error": "No data found for this region."}), 404

        # The "Center" point is usually the requested one, but we use the "Best" one for the main report
        best_match = anomalies[0]
        
        # Build the final payload
        report = {
            'Gold_Potential_Flag': best_match["result"]["Gold_Potential"],
            'Geological_Context': "Satellite imagery indicates varying hydrothermal alteration zones typical of vein mineralization.",
            'Recommended_Methods': "Detailed grid sampling suggested around the High-Concentration points identified.",
            'How_to_Exploit': "1. Target the 'High Confidence' anomalies first.\n2. Verify surface geology at mapped coordinates.\n3. Trench perpendicular to the identified slope trend.",
            'Geological_Layers': "Likely oxide zone 0-30m, transitioning to sulfide at depth.",
            'Recommended_Grids': "25m spacing recommended for high-grade zones.",
            'Surface_Petrography': "Iron-rich soils and quartz float observed in spectral bands."
        }

        payload = {
            "location": {"lat": lat, "lng": lng},
            "gold_analysis": best_match["result"], # Shows data for the BEST spot found
            "exploration_report": report,
            "Contained_Au_oz": best_match["result"]["Depth_Estimate"]["Contained_Au_oz"],
            "Recovery_Adjusted_Value_USD": best_match["composite_score"],
            "Gold_Potential_Flag": best_match["result"]["Gold_Potential"],
            "nearby_anomalies": anomalies[1:], # Send the rest of the points as "nearby"
            "top_economic_anomaly": anomalies[0] # The winner
        }

        logging.info(f"✅ Analysis Complete. Found {len(anomalies)} data points.")
        return jsonify(payload)

    except Exception as e:
        logging.error(f"❌ Server Error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/send-help-email', methods=['POST'])
def send_help_email():
    try:
        data = request.get_json()
        supabase.table('support_requests').insert({
            'name': data.get('name'), 'email': data.get('email'), 'issue': data.get('issue'),
            'created_at': time.strftime('%Y-%m-%dT%H:%M:%SZ')
        }).execute()
        return jsonify({"message": "Saved"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# -------------------------------
# SERVE HTML PAGES
# -------------------------------
@app.route('/')
@app.route('/index')
def serve_index(): return render_template('index.html')

@app.route('/<path:page>')
def serve_page(page):
    if not page.endswith('.html'): page += '.html'
    if page in os.listdir('templates'): return render_template(page)
    return jsonify({"error": "Page not found"}), 404

if __name__ == '__main__':
    # RAILWAY FIX: Use os.environ to get the dynamic port
    port = int(os.environ.get("PORT", 5001))
    app.run(host='0.0.0.0', port=port)