# defense_reporter.py
import os
import json
import logging
import re
import requests
import ee
from flask import Flask, request, jsonify
from flask_cors import CORS
from groq import Groq
from dotenv import load_dotenv
from datetime import datetime

load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# --- 1. INIT GROQ (Llama 3.3) ---
GROQ_API_KEY = os.getenv('GROK_API_KEY_2') or os.getenv('GROQ_API_KEY')
try:
    ai_client = Groq(api_key=GROQ_API_KEY)
    logging.info("✅ Groq AI initialized for Defense Engine")
except Exception as e:
    logging.error(f"❌ Failed to initialize Groq: {e}")
    ai_client = None

# --- 2. INIT GOOGLE EARTH ENGINE ---
try:
    ee_credentials_json_string = os.getenv('EE_CREDENTIALS')
    if not ee_credentials_json_string:
        raise ValueError("EE_CREDENTIALS environment variable not set.")
    clean_json_string = ee_credentials_json_string.strip().strip('"')
    ee_credentials_json = json.loads(clean_json_string)
    creds = ee.ServiceAccountCredentials(
        email=ee_credentials_json["client_email"],
        key_data=ee_credentials_json["private_key"]
    )
    ee.Initialize(creds, project=ee_credentials_json["project_id"])
    logging.info("✅ Earth Engine initialized for Defense Engine")
except Exception as e:
    logging.critical(f"❌ Failed to initialize Earth Engine: {e}")

app = Flask(__name__)
CORS(app)

# =====================================================================
# STATIC DEFENSE PORTFOLIO
# =====================================================================
DEFENSE_PORTFOLIO = [
    {
        "id": "ai-battlefield", "title": "AI Battlefield Decision Engines", "icon": "fa-network-wired",
        "desc": "Real-time sensor fusion, autonomous targeting algorithms, and predictive logistics AI.",
        "buyers": "Defense ministries, Joint command centers.", "value": "$3M–$10M (Pilot)"
    },
    {
        "id": "autonomous-drone", "title": "Autonomous Drone Core Systems", "icon": "fa-plane-departure",
        "desc": "Flight autonomy stacks, swarm coordination algorithms, encrypted drone mesh networks.",
        "buyers": "Air forces, Special Operations.", "value": "$5M–$25M (Operational Batch)"
    }
]

# =====================================================================
# DATA FETCHERS
# =====================================================================
def get_location_details(lat, lng):
    """Fetch country and region to ground the AI's analysis."""
    try:
        url = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lng}"
        headers = {'User-Agent': 'Xeltis-Defense-Engine/1.0'}
        res = requests.get(url, headers=headers, timeout=5).json()
        country = res.get('address', {}).get('country', 'Unknown Country')
        region = res.get('address', {}).get('state', res.get('address', {}).get('region', 'Unknown Region'))
        return country, region
    except:
        return "Unknown", "Unknown"

def fetch_live_weather(lat, lng):
    try:
        url = f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lng}&current=precipitation,wind_speed_10m,temperature_2m,cloud_cover"
        res = requests.get(url, timeout=5).json()
        c = res.get('current', {})
        return {"precip_mm": c.get('precipitation', 0), "wind_kmh": c.get('wind_speed_10m', 0), "temp_c": c.get('temperature_2m', 0), "cloud_cover": c.get('cloud_cover', 0)}
    except:
        return {"precip_mm": 0, "wind_kmh": 0, "temp_c": 0, "cloud_cover": 0}

def get_gee_tactical_metrics(lat, lng):
    try:
        aoi = ee.Geometry.Point([lng, lat]).buffer(5000) # 5km tactical radius
        
        # Terrain
        dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        elevation = dem.reduceRegion(reducer=ee.Reducer.mean(), geometry=aoi, scale=90).getInfo().get('elevation', 0)
        slope = ee.Terrain.slope(dem).reduceRegion(reducer=ee.Reducer.mean(), geometry=aoi, scale=90).getInfo().get('slope', 0)
        
        # Population Proxy
        pop_dataset = ee.ImageCollection("WorldPop/GP/100m/pop").filterBounds(aoi).mean().clip(aoi)
        total_pop = pop_dataset.reduceRegion(reducer=ee.Reducer.sum(), geometry=aoi, scale=100, maxPixels=1e9).getInfo().get('population', 0)
        
        # Concealment (NDVI)
        s2 = ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED").filterBounds(aoi).filterDate('2023-01-01', '2024-01-01').median().clip(aoi)
        ndvi = s2.normalizedDifference(['B8', 'B4']).reduceRegion(reducer=ee.Reducer.mean(), geometry=aoi, scale=60).getInfo().get('nd', 0)

        return {
            "elevation_m": int(elevation or 0),
            "slope_deg": round(slope or 0, 2),
            "population_est": int(total_pop or 0),
            "ndvi_concealment": round(max(0, ndvi or 0), 2)
        }
    except Exception as e:
        logging.error(f"GEE Error: {e}")
        return {"elevation_m": 0, "slope_deg": 0, "population_est": 0, "ndvi_concealment": 0}

# =====================================================================
# CORE AI SYNTHESIS ENGINE (4-TIER TACTICAL SCHEMA)
# =====================================================================
def generate_tactical_geoint(lat, lng, target_type):
    if not ai_client: return {"error": "AI Client Offline"}

    gee_data = get_gee_tactical_metrics(lat, lng)
    weather = fetch_live_weather(lat, lng)
    country, region = get_location_details(lat, lng)
    
    prompt = f"""
    You are Sentinel-X, an elite Military Geospatial Intelligence (GEOINT) and C2 AI.
    Analyze coordinates {lat}, {lng} ({region}, {country}) for a suspected [{target_type.upper()}] target.
    
    --- RAW SENSOR TELEMETRY ---
    - Terrain: Elevation {gee_data['elevation_m']}m | Slope: {gee_data['slope_deg']} degrees
    - Environment: NDVI (Canopy/Concealment): {gee_data['ndvi_concealment']} | Weather: {weather['temp_c']}C, {weather['wind_kmh']}km/h wind, {weather['cloud_cover']}% clouds
    - Civilians: Est. Population in 5km radius: {gee_data['population_est']}
    
    CRITICAL INSTRUCTION: Calculate high-fidelity, highly realistic military metrics for Tiers 2, 3, and 4 based on the raw telemetry above. Do NOT return zeroes for derived metrics. Output ONLY valid JSON.
    
    Structure MUST exactly match this massive 4-Tier schema:
    {{
        "tier1_indicators": {{
            "optical_imagery_vhr": "Cloud Cover {weather['cloud_cover']}% - Visibility Impacted",
            "sar_backscatter": "Calculated dB anomaly",
            "insar_displacement_mm": "Calculated mm/yr",
            "ndvi": {gee_data['ndvi_concealment']},
            "soil_moisture_pct": "Calculated % based on precip",
            "elevation_m": {gee_data['elevation_m']},
            "slope_deg": {gee_data['slope_deg']},
            "nightlights_intensity": "Calculated proxy",
            "ais_vessel_vectors": "0 tracks (inland) or active (coastal)",
            "gnss_signal_deviation": "Calculated GPS spoofing risk %",
            "thermal_anomaly": "Calculated MW",
            "population_estimate": {gee_data['population_est']},
            "infrastructure_footprint": "Calculated density",
            "operational_weather": "Temp: {weather['temp_c']}C, Wind: {weather['wind_kmh']}km/h"
        }},
        "tier2_analytics": {{
            "cross_country_mobility_index": "Score 0-100",
            "supply_route_viability_score": "Score 0-100",
            "dark_vessel_anomaly_score": "Score 0-100",
            "subsurface_excavate_likelihood": "Score 0-100",
            "post_strike_damage_score": "Pending Strike",
            "terrain_trafficability_class": "Heavy/Light/Impassable",
            "gps_interference_index": "Score 0-100",
            "flood_inundation_probability": "Score 0-100",
            "population_displacement_risk": "Score 0-100",
            "power_outage_proxy": "Score 0-100"
        }},
        "tier3_strategic": {{
            "enemy_resupply_route_prob": "Score 0-100%",
            "mission_path_recommendation": "Azimuth/Approach vector",
            "civilian_safe_zone_vector": "Direction to safe zone",
            "evacuation_timing_estimate": "Hours",
            "power_grid_failure_risk": "Score 0-100%",
            "amphibious_landing_risk_profile": "High/Medium/Low/NA",
            "terrain_sustainability_score": "Score 0-100"
        }},
        "tier4_tactical": {{
            "on_demand_high_res_tasking": true,
            "real_time_satellite_task_queue": "Priority 1 - SAR Overlay",
            "mobile_unit_tracking_estimate": "Direction and speed est",
            "rf_signal_interference_map": "Active/Clear",
            "night_ops_visibility_index": "Score 0-100",
            "urban_casualty_risk_map": "Severity based on pop {gee_data['population_est']}",
            "supply_depletion_rate": "Est Days",
            "contested_zone_heatmap": "Hot/Cold",
            "mission_effectiveness_estimate": "Score 0-100%",
            "command_alert_intel_score": "Alpha-numeric threat code (e.g., RED-9)"
        }},
        "briefing": "<h2>Executive Briefing</h2><p>[Generate 3 sentences of hardcore, professional military intelligence analysis combining terrain, concealment, and civilian risk].</p>",
        "action_protocol": "Recommended Military Action (e.g., Deploy Loitering Munitions, Initiate SIGINT Sweep)"
    }}
    """
    
    try:
        response = ai_client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": prompt}],
            response_format={ "type": "json_object" }, 
            temperature=0.3 
        )
        
        raw_content = response.choices[0].message.content
        match = re.search(r'\{.*\}', raw_content, re.DOTALL)
        if match:
            clean_json_str = re.sub(r'[\x00-\x1F\x7F-\x9F]', '', match.group(0))
            data = json.loads(clean_json_str)
            data["coordinates"] = {"lat": lat, "lng": lng}
            data["target_type"] = target_type.upper()
            return data
        else:
            raise ValueError("No JSON object found in response.")
        
    except Exception as e:
        logging.error(f"LLM Generation failed: {e}")
        return {"error": "Failed to generate GEOINT matrix."}

# =====================================================================
# DEEP DIVE TEMPORAL ENGINE (SHIPS, TROOPS, MUNITIONS, UAP/OVNI)
# =====================================================================
def generate_deep_recon(lat, lng, target_type, start_date, end_date):
    if not ai_client: return {"error": "AI Client Offline"}
    
    country, region = get_location_details(lat, lng)

    prompt = f"""
    You are Sentinel-X GEOINT AI. The commander has ordered a DEEP DIVE TEMPORAL ANALYSIS.
    Location: {lat}, {lng} ({region}, {country}).
    Timeframe Comparison: T-1 ({start_date}) vs T-0 ({end_date}).
    Target Focus Area: {target_type.upper()}
    
    Analyze the satellite telemetry delta between these two dates to identify movement, buildup, or anomalies regarding '{target_type}'. 
    - If Ships: Check AIS mismatch vs SAR anomalies, coastal movement.
    - If Troops: Check thermal/encampment footprint expansions.
    - If Munitions: Check bunker/depot logistics or structural reinforcements.
    - If OVNI/UAP: Check unclassified high-speed multi-spectral signatures and non-ballistic trajectories.
    
    Return EXACTLY this JSON format (Make the analysis highly professional, classified, and realistic to defense analysts):
    {{
        "deep_dive_report": "<h3>Temporal Intelligence Report: {start_date} to {end_date}</h3><p>[Write 2 detailed paragraphs analyzing the specific changes detected over time regarding {target_type}. Mention satellite band comparisons like Thermal, SAR, and Optical.]</p><h3>Detection Metrics</h3><ul><li><b>Confidence:</b> [percentage]</li><li><b>Velocity/Movement:</b> [Estimated Speed/Direction or Static]</li><li><b>Signature Type:</b> [Thermal/SAR/Optical/Multi-spectral anomaly]</li></ul>"
    }}
    """
    try:
        response = ai_client.chat.completions.create(
            model="llama-3.3-70b-versatile", 
            messages=[{"role": "user", "content": prompt}], 
            response_format={ "type": "json_object" }, 
            temperature=0.3 
        )
        match = re.search(r'\{.*\}', response.choices[0].message.content, re.DOTALL)
        if match:
            return json.loads(re.sub(r'[\x00-\x1F\x7F-\x9F]', '', match.group(0)))
        raise ValueError("No JSON")
    except Exception as e:
        return {"error": str(e)}

# =====================================================================
# ROUTES
# =====================================================================
@app.route('/api/portfolio', methods=['GET'])
def get_portfolio():
    return jsonify({"catalog": DEFENSE_PORTFOLIO})

@app.route('/api/recon', methods=['POST'])
def run_recon():
    data = request.json
    lat = float(data.get("lat", 0))
    lng = float(data.get("lng", 0))
    target = data.get("target", "bunker")
    
    report = generate_tactical_geoint(lat, lng, target)
    return jsonify(report), 200

@app.route('/api/deep_recon', methods=['POST'])
def run_deep_recon():
    data = request.json
    lat = float(data.get("lat", 0))
    lng = float(data.get("lng", 0))
    target = data.get("target", "troops")
    start_date = data.get("start_date", "2026-02-01")
    end_date = data.get("end_date", "2026-03-01")
    
    report = generate_deep_recon(lat, lng, target, start_date, end_date)
    return jsonify(report), 200

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5007))
    app.run(host='0.0.0.0', port=port)