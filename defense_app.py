# defense_app.py
# Sentinel-X Tactical GEOINT & Defense Procurement Platform (A Xeltis Spin-off)

import ee
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import os
import json
import logging
from math import cos, radians
import google.generativeai as genai

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# --- GEMINI AI INIT (The Sentinel-X Agent) ---
GEMINI_API_KEY = os.getenv('GEMINI_API_KEY')
if GEMINI_API_KEY:
    genai.configure(api_key=GEMINI_API_KEY)
    model = genai.GenerativeModel('gemini-1.5-flash')
else:
    logging.warning("⚠️ GEMINI_API_KEY not found! Sentinel-X AI will use fallback logic.")

# --- EARTH ENGINE INIT ---
try:
    ee_credentials_json_string = os.getenv('EE_CREDENTIALS')
    clean_json_string = ee_credentials_json_string.strip().strip('"')
    ee_credentials_json = json.loads(clean_json_string)
    creds = ee.ServiceAccountCredentials(
        email=ee_credentials_json["client_email"],
        key_data=ee_credentials_json["private_key"]
    )
    ee.Initialize(creds, project=ee_credentials_json["project_id"])
except Exception as e:
    logging.critical(f"❌ Failed to initialize Earth Engine: {e}")

app = Flask(__name__, template_folder="templates")
CORS(app)

# ---------------------------------------------------------
# SENSOR & TARGET DATABASES
# ---------------------------------------------------------
TACTICAL_DATA = {
    "bunker": {"type": "Subterranean", "threat": "High", "action": "Bunker Buster / Ground Penetration Radar"},
    "artillery": {"type": "Surface Metallic", "threat": "Severe", "action": "UAV Strike / Artillery Counter-Fire"},
    "convoy": {"type": "Mobility Corridor", "threat": "Moderate", "action": "Overwatch / Ambush Placement"}
}

# The Core Defense Portfolio (Served dynamically to the frontend)
DEFENSE_PORTFOLIO = [
    {
        "id": "ai-battlefield",
        "title": "AI Battlefield Decision Engines",
        "icon": "fa-network-wired",
        "desc": "Real-time sensor fusion, multi-source battlefield data processing, autonomous targeting algorithms, and predictive logistics AI.",
        "buyers": "Defense ministries, Joint command centers, Prime contractors (aircraft/ships/ISR).",
        "value": "$3M–$10M (Pilot) / $500M+ (National Roll-out)",
        "edge": "Governments demand sovereign AI. Legacy incumbents (Palantir, Anduril, Lockheed) struggle with swift legacy system integration."
    },
    {
        "id": "autonomous-drone",
        "title": "Autonomous Drone Core Systems",
        "icon": "fa-plane-departure",
        "desc": "Flight autonomy stacks, swarm coordination algorithms, encrypted drone mesh networks, and onboard AI vision targeting.",
        "buyers": "Air forces, Special Operations, Border & Homeland security.",
        "value": "$5M–$25M (Operational Batch) / $500M (Strategic Program)",
        "edge": "Rapid battlefield evolution. Incumbents (General Atomics, Baykar) face commoditization; governments seek diversified, agile supply chains."
    },
    {
        "id": "hypersonic-tracking",
        "title": "Hypersonic & Missile Tracking AI",
        "icon": "fa-meteor",
        "desc": "High-speed trajectory prediction, multi-radar fusion, space-based detection analytics, and counter-intercept AI orchestration.",
        "buyers": "Missile Defense Agencies, Air and Space Commands.",
        "value": "$20M–$100M (Subsystem) / $1B+ (National Layer)",
        "edge": "Hypersonics are evolving faster than legacy defense (Raytheon, Northrop) software layers can update. Agile detection tech is critical."
    },
    {
        "id": "cyber-architecture",
        "title": "Mil-Grade Cyber Architecture",
        "icon": "fa-shield-virus",
        "desc": "Zero-trust defense networks, quantum-resistant encryption, secure battlefield cloud systems, and autonomous cyber defense AI.",
        "buyers": "Defense Departments, Tier 1–3 Defense Suppliers.",
        "value": "$1M–$20M (Compliance) / $100M+ (Enterprise)",
        "edge": "Immediate monetization. Incumbents (Palo Alto, CrowdStrike) cannot always meet new sovereign encryption and isolated-network demands."
    },
    {
        "id": "space-defense",
        "title": "Space-Based Defense Tech",
        "icon": "fa-space-shuttle",
        "desc": "Satellite communication encryption, AI threat detection from orbit, space debris/hostile object tracking, ground-station cyber defense.",
        "buyers": "Space Defense Commands, Military Communication Agencies.",
        "value": "$10M–$50M (Component) / $1B+ (Full System)",
        "edge": "Rapid militarization of space has outpaced legacy providers (SpaceX, Lockheed). Massive demand for agile counter-space software."
    },
    {
        "id": "predictive-maintenance",
        "title": "Predictive Maintenance AI",
        "icon": "fa-cogs",
        "desc": "Aircraft engine failure prediction, naval systems health analytics, AI-based spare part forecasting, and digital twin systems.",
        "buyers": "Air Forces, Navies, Defense Fleet Managers.",
        "value": "$2M–$8M (Pilot) / $300M (Fleet-wide)",
        "edge": "Low risk, high recurring revenue. Massive aging fleets are suffering from data underutilization that primes (Boeing) haven't solved."
    }
]

# ---------------------------------------------------------
# GEOINT SCANNING LOGIC
# ---------------------------------------------------------
def get_aoi(lat, lng, size_km=1.0):
    point = ee.Geometry.Point([lng, lat])
    return point.buffer(size_km * 500).bounds()

def compute_tactical_proxies(aoi):
    try:
        s2 = ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED").filterBounds(aoi).filterDate('2023-01-01', '2024-01-01').first().clip(aoi)
        b3, b4, b8 = s2.select("B3"), s2.select("B4"), s2.select("B8")
        
        ndvi = b8.subtract(b4).divide(b8.add(b4)).rename("Concealment_Canopy")
        ndwi = b3.subtract(b8).divide(b3.add(b8)).rename("Mud_Water_Index")
        
        dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        slope = ee.Terrain.slope(dem).rename("Terrain_Slope")

        combined = ndvi.addBands([ndwi, slope])
        stats = combined.reduceRegion(reducer=ee.Reducer.mean(), geometry=aoi, scale=60, maxPixels=1e9).getInfo()

        try:
            mag_img = ee.Image("projects/earthengine-legacy/assets/projects/xeltis/magnetic").clip(aoi).rename("Metallic_Signature")
            grav_img = ee.Image("projects/earthengine-legacy/assets/projects/xeltis/gravity").clip(aoi).rename("Subterranean_Anomaly")
            geo_combined = mag_img.addBands([grav_img])
            subsurface_stats = geo_combined.reduceRegion(reducer=ee.Reducer.mean(), geometry=aoi, scale=60, maxPixels=1e9).getInfo()
            stats.update(subsurface_stats)
        except Exception:
            stats.update({"Metallic_Signature": 0, "Subterranean_Anomaly": 0})

        return stats
    except Exception as e:
        return {}

def assess_tactical_target(stats, target_type="bunker"):
    if not stats: return {"Potential": "Low", "Confidence": 0}
    
    slope = stats.get("Terrain_Slope", 0) or 0
    ndvi = stats.get("Concealment_Canopy", 0) or 0
    ndwi = stats.get("Mud_Water_Index", 0) or 0
    mag = stats.get("Metallic_Signature", 0) or 0
    grav = stats.get("Subterranean_Anomaly", 0) or 0

    score = 0
    mobility = max(0, min(100, 100 - int(slope * 5) - int(ndwi * 200)))
    concealment = max(0, min(100, int(ndvi * 100)))

    if target_type == "bunker":
        if grav < 0: score += 40
        if mag > 0: score += 20 
        if concealment > 60: score += 20
        if slope > 15: score += 10

    elif target_type == "artillery":
        if mag > 1.5: score += 50
        if concealment > 40: score += 20
        if mobility > 70: score += 20

    elif target_type == "convoy":
        if mobility > 80: score += 50
        if concealment > 70: score += 30
        if slope < 5: score += 10

    confidence = max(0, min(99, int(score)))
    potential = "CRITICAL TARGET" if confidence > 75 else "SUSPECTED TARGET" if confidence > 45 else "CLEAR"

    return {
        "Target_Status": potential,
        "Confidence": confidence,
        "Tactical_Metrics": {
            "Cross_Country_Mobility": mobility,
            "Aerial_Concealment": concealment,
            "Metallic_Signature": round(mag, 2),
            "Subterranean_Void_Anomaly": round(grav, 2)
        }
    }

def generate_geoint_briefing(target, stats, confidence):
    if not GEMINI_API_KEY: return "GEOINT AI Offline."
    
    prompt = f"""
    You are Sentinel-X, an advanced Military Geospatial Intelligence (GEOINT) AI.
    Provide a tactical briefing to a commanding officer based on satellite data.
    Target Type: {target.upper()}
    Confidence: {confidence}%
    Data: {json.dumps(stats)}
    
    Guidelines:
    1. Use strict military terminology (ISR, Overwatch, Target Acquisition, Payload).
    2. If Confidence > 75%, advise immediate ISR drone deployment or strike.
    3. If 'bunker', mention ground-penetration. If 'convoy', mention choke points and terrain mobility.
    4. Keep it under 4 sentences. Maximum authority.
    """
    try:
        return model.generate_content(prompt).text
    except Exception:
        return "Tactical data processing. Proceed with standard recon."

# ---------------------------------------------------------
# API ENDPOINTS
# ---------------------------------------------------------
@app.route('/api/portfolio', methods=['GET'])
def get_portfolio():
    """Serves the Defense Technology Portfolio."""
    return jsonify({"catalog": DEFENSE_PORTFOLIO})

@app.route('/api/procure', methods=['POST'])
def procure_tech():
    """AI Agent handles procurement requests from buyers."""
    data = request.get_json()
    agency = data.get("agency", "UNKNOWN AGENCY")
    clearance = data.get("clearance", "UNVERIFIED")
    tech_name = data.get("tech_name", "Classified Asset")

    if not GEMINI_API_KEY:
        fallback = f"Transmission received from {agency}. A Sentinel-X operative will contact you regarding {tech_name} within 24 hours."
        return jsonify({"agent_response": fallback})

    prompt = f"""
    You are the Autonomous Procurement Director for Sentinel-X (a deep-tech defense contractor).
    You just received a secure acquisition request.
    Agency/Buyer: {agency}
    Clearance Level: {clearance}
    Technology Requested: {tech_name}
    
    Write a highly formal, classified-style acknowledgment. 
    1. Confirm receipt of the request.
    2. Validate their clearance level (if it sounds high level, acknowledge it; if unverified, state that a background audit is initiating).
    3. State that a secure SCIF communication channel or encrypted data packet regarding {tech_name} will be established shortly.
    4. Keep it to exactly 3 sentences. Tone: Cold, absolute authority, military-industrial.
    """
    
    try:
        response = model.generate_content(prompt).text
        return jsonify({"agent_response": response})
    except Exception as e:
        return jsonify({"agent_response": f"Secure Link Established. Processing request for {tech_name}."})

@app.route('/api/recon', methods=['POST'])
def run_recon():
    """The Core GEOINT Scanner."""
    data = request.get_json()
    lat, lng = float(data.get("lat")), float(data.get("lng"))
    target = data.get("target", "bunker").lower()
    
    aoi = get_aoi(lat, lng)
    stats = compute_tactical_proxies(aoi)
    assessment = assess_tactical_target(stats, target)
    briefing = generate_geoint_briefing(target, assessment["Tactical_Metrics"], assessment["Confidence"])
    
    return jsonify({
        "coordinates": {"lat": lat, "lng": lng},
        "target_type": target.upper(),
        "assessment": assessment,
        "geoint_briefing": briefing,
        "action_protocol": TACTICAL_DATA.get(target, {}).get("action", "Recon")
    })

@app.route('/')
@app.route('/defense')
def serve_defense():
    return render_template('defense.html')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5002)