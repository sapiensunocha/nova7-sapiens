# app.py
# Flask API for MULTI-RESOURCE exploration (Minerals, Oil, Groundwater) 
# with Active Machine Learning, Data Fusion, and Polygon Area Analysis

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
# GLOBAL CONSTANTS & RESOURCE DATA
# -------------------------------
MINERAL_DATA = {
    "gold": {"price": 64.0, "unit_multiplier": 31.1035, "unit_name": "oz", "recovery": 0.85, "gisement": "Hydrothermal Vein / Porphyry"},
    "uranium": {"price": 100.0, "unit_multiplier": 2.20462, "unit_name": "lbs", "recovery": 0.90, "gisement": "Sedimentary Basin / Unconformity"},
    "cobalt": {"price": 28.0, "unit_multiplier": 1000, "unit_name": "tonnes", "recovery": 0.80, "gisement": "Sediment-hosted / Laterite"},
    "copper": {"price": 8.5, "unit_multiplier": 1000, "unit_name": "tonnes", "recovery": 0.88, "gisement": "Porphyry / Skarn"},
    "diamonds": {"price": 115.0, "unit_multiplier": 1, "unit_name": "carats", "recovery": 0.95, "gisement": "Kimberlite Pipe"},
    "oil": {"price": 75.0, "unit_multiplier": 7.33, "unit_name": "barrels", "recovery": 0.35, "gisement": "Structural Trap / Stratigraphic"},
    "groundwater": {"price": 0.05, "unit_multiplier": 1, "unit_name": "m3", "recovery": 0.95, "gisement": "Aquifer / Fracture Zone"},
    "tin": {"price": 25.0, "unit_multiplier": 1000, "unit_name": "tonnes", "recovery": 0.75, "gisement": "Cassiterite Pegmatite / Placer"},
    "tungsten": {"price": 30.0, "unit_multiplier": 1000, "unit_name": "tonnes", "recovery": 0.75, "gisement": "Wolframite Quartz Veins"},
    "tantalum": {"price": 150.0, "unit_multiplier": 1000, "unit_name": "tonnes", "recovery": 0.70, "gisement": "Coltan Pegmatite"},
    "lithium": {"price": 15.0, "unit_multiplier": 1000, "unit_name": "tonnes LCE", "recovery": 0.80, "gisement": "Spodumene Pegmatite / Brine"}
}

KNOWN_DEPOSITS = [
    {"name": "Kibali Gold Mine", "lat": 3.1, "lng": 29.6, "mineral": "gold"},
    {"name": "Geita Gold Mine", "lat": -2.8, "lng": 32.2, "mineral": "gold"},
    {"name": "McArthur River (Uranium)", "lat": 57.7, "lng": -104.0, "mineral": "uranium"},
    {"name": "Mutanda (Cobalt/Copper)", "lat": -10.8, "lng": 25.8, "mineral": "cobalt"},
    {"name": "Orapa Diamond Mine", "lat": -21.3, "lng": 25.3, "mineral": "diamonds"},
    {"name": "Albertine Graben (Oil)", "lat": 1.5, "lng": 31.0, "mineral": "oil"},
    {"name": "Nubian Aquifer", "lat": 24.0, "lng": 28.0, "mineral": "groundwater"},
    {"name": "Bisie (Tin)", "lat": -1.5, "lng": 27.9, "mineral": "tin"},
    {"name": "Rubaya (Tantalum)", "lat": -1.3, "lng": 29.0, "mineral": "tantalum"},
    {"name": "Nyabarongo (Tungsten)", "lat": -1.8, "lng": 29.6, "mineral": "tungsten"},
    {"name": "Manono (Lithium)", "lat": -7.3, "lng": 27.4, "mineral": "lithium"}
]

# -------------------------------
# CORE ANALYSIS FUNCTIONS
# -------------------------------
def get_aoi(lat, lng, size_km=2.5):
    point = ee.Geometry.Point([lng, lat])
    return point.buffer(size_km * 500).bounds()

def compute_multimineral_proxies(aoi):
    try:
        # 1. SURFACE DATA (Sentinel-2)
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(aoi)
              .filterDate('2023-01-01', '2024-01-01')
              .sort('CLOUDY_PIXEL_PERCENTAGE')
              .first())

        if not s2: return {}

        s2 = s2.clip(aoi)
        b2, b3, b4, b8, b11, b12 = [s2.select(b) for b in ["B2", "B3", "B4", "B8", "B11", "B12"]]

        # Scientific Ratios
        iron_oxide = b4.divide(b2).rename("Iron_Oxide_Index")
        hydroxyl = b11.divide(b8).rename("Hydroxyl_Index")
        silica = b8.divide(b11).rename("Silica_Index")
        mafic = b12.divide(b11).rename("Mafic_Index")
        ferrous = b12.divide(b8).add(b3.divide(b4)).rename("Ferrous_Index")
        ndvi = b8.subtract(b4).divide(b8.add(b4)).rename("NDVI")
        ndwi = b3.subtract(b8).divide(b3.add(b8)).rename("NDWI") # Water Index
        
        dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        slope = ee.Terrain.slope(dem).rename("Slope")

        combined = iron_oxide.addBands([hydroxyl, silica, mafic, ferrous, ndvi, ndwi, slope])
        
        stats = combined.reduceRegion(
            reducer=ee.Reducer.mean(),
            geometry=aoi,
            scale=60,
            maxPixels=1e9
        ).getInfo()

        # 2. SUBSURFACE GEOPHYSICS (Data Fusion)
        try:
            mag_img = ee.Image("projects/earthengine-legacy/assets/projects/xeltis/magnetic").clip(aoi).rename("Magnetic_Anomaly")
            rad_img = ee.Image("projects/earthengine-legacy/assets/projects/xeltis/radiometric").clip(aoi).rename("Radiometric_Uranium")
            grav_img = ee.Image("projects/earthengine-legacy/assets/projects/xeltis/gravity").clip(aoi).rename("Gravity_Anomaly")
            
            geo_combined = mag_img.addBands([rad_img, grav_img])
            subsurface_stats = geo_combined.reduceRegion(
                reducer=ee.Reducer.mean(), geometry=aoi, scale=60, maxPixels=1e9
            ).getInfo()
            
            stats.update(subsurface_stats)
            stats["Geophysics_Active"] = True
        except Exception:
            stats.update({"Magnetic_Anomaly": 0, "Radiometric_Uranium": 0, "Gravity_Anomaly": 0, "Geophysics_Active": False})

        return stats
    except Exception as e:
        logging.error(f"❌ EE Error: {e}")
        return {}

def get_active_learning_modifier(mineral, current_iron, current_hydroxyl):
    try:
        response = supabase.table('exploration_feedback').select('*').eq('target_mineral', mineral).limit(50).execute()
        past_results = response.data
        if not past_results: return 0

        modifier = 0
        for past in past_results:
            iron_match = abs((past.get('iron_index') or 0) - current_iron) < 0.15
            hydroxyl_match = abs((past.get('hydroxyl_index') or 0) - current_hydroxyl) < 0.15
            
            if iron_match and hydroxyl_match:
                finding = past.get('actual_finding')
                if finding in ['Massive Success', 'Success']: modifier += 10
                elif finding in ['Nothing', 'Miss']: modifier -= 15
                elif finding == 'Moderate': modifier += 2

        return min(max(modifier, -30), 30)
    except Exception as e:
        return 0

def assess_mineral_potential(stats, target_mineral="gold"):
    if not stats: 
        return {"Potential": "Low", "Confidence": 0, "Indicators": {}, "Depth_Estimate": {}, "Operational_Details": {}}
    
    # Surface
    iron = stats.get("Iron_Oxide_Index", 0) or 0
    hydrox = stats.get("Hydroxyl_Index", 0) or 0
    silica = stats.get("Silica_Index", 0) or 0
    mafic = stats.get("Mafic_Index", 0) or 0
    ferrous = stats.get("Ferrous_Index", 0) or 0
    slope = stats.get("Slope", 0) or 0
    ndvi = stats.get("NDVI", 0) or 0
    ndwi = stats.get("NDWI", 0) or 0

    # Subsurface
    mag_anomaly = stats.get("Magnetic_Anomaly", 0) or 0
    rad_uranium = stats.get("Radiometric_Uranium", 0) or 0
    grav_anomaly = stats.get("Gravity_Anomaly", 0) or 0
    geophysics_active = stats.get("Geophysics_Active", False)

    score = 0
    
    # 🧠 MULTI-LAYER HEURISTICS
    if target_mineral == "gold":
        if iron > 1.2: score += 15
        if hydrox > 1.0: score += 15
        if slope > 5: score += 10
        if silica > 0.8: score += 10
        if mag_anomaly > 0: score += 40

    elif target_mineral == "uranium":
        if hydrox > 1.1: score += 20
        if rad_uranium > 0: score += 60
        elif iron > 1.0: score += 20 

    elif target_mineral == "diamonds":
        if mafic > 1.05: score += 25
        if mag_anomaly > 0: score += 30
        if grav_anomaly < 0: score += 30

    elif target_mineral in ["cobalt", "copper"]:
        if ferrous > 1.1: score += 20
        if iron > 1.2: score += 15
        if mag_anomaly > 0: score += 25
        if grav_anomaly > 0: score += 20
        
    elif target_mineral == "oil":
        # Oil relies on deep sedimentary basins (Gravity Lows) and micro-seep alterations
        if grav_anomaly < 0: score += 40
        if slope < 10: score += 15
        if hydrox > 1.0: score += 15
        if ndvi < 0.2: score += 10

    elif target_mineral == "groundwater":
        # Groundwater relies on topographic pooling, structural fractures, and moisture
        if ndwi > 0.05: score += 25
        if ndvi > 0.3: score += 20
        if slope < 5: score += 20
        if grav_anomaly < 0: score += 20

    elif target_mineral in ["tin", "tungsten", "tantalum"]:
        # These are found in pegmatite swarms and quartz-greisen veins
        if silica > 0.8: score += 25
        if hydrox > 1.0: score += 20
        if slope > 5: score += 15
        if mag_anomaly > 0: score += 20

    elif target_mineral == "lithium":
        # Lithium (Spodumene Hard-Rock Pegmatites)
        if hydrox > 1.1: score += 30
        if silica > 0.8: score += 20
        if ndvi < 0.2: score += 10
        if grav_anomaly < 0: score += 10

    # 🧠 APPLY ACTIVE LEARNING FEEDBACK
    ai_modifier = get_active_learning_modifier(target_mineral, iron, hydrox)
    score += ai_modifier

    confidence = max(0, min(99, int(score)))
    potential = "High" if confidence > 80 else "Moderate" if confidence > 40 else "Low"
    
    # Depth & Extraction Logic
    depth = max(10, 150 - int(slope * 2 + hydrox * 10))
    if target_mineral == "oil": depth += 1500
    if target_mineral == "groundwater": depth = max(5, 50 - int(ndwi * 100))
    
    tonnes = int(depth * (iron + hydrox) * 1200)
    grade = round((iron + silica) * 2.5, 2)
    
    multiplier = MINERAL_DATA[target_mineral]["unit_multiplier"]
    contained_amount = round(tonnes * grade / multiplier, 2)
    
    # Operational Details dynamically mapped
    if target_mineral == "oil":
        exploitation_type = "Deep Rotary Drilling"
        materials = "Derrick, Mud Pumps, Blowout Preventers, Casing"
    elif target_mineral == "groundwater":
        exploitation_type = "Borehole Drilling"
        materials = "Water Well Rig, Submersible Pumps, PVC Casing"
    elif target_mineral in ["tin", "tungsten", "tantalum", "lithium"]:
        exploitation_type = "Open Pit" if depth < 70 else "Underground"
        materials = "Excavators, Haul Trucks, Gravity Concentrators" if target_mineral in ["tin", "tungsten", "tantalum"] else "Excavators, Crushers, Flotation Tanks"
    else:
        exploitation_type = "Open Pit" if depth < 50 else "Underground"
        materials = "Excavators, Haul Trucks" if exploitation_type == "Open Pit" else "Jumbo Drills, Hoists"

    annual_production = 1000000 if exploitation_type == "Open Pit" else 300000
    lom_yrs = max(1, round(tonnes / annual_production, 1))
    capex = f"${round((50 + (depth * 0.5)) * (tonnes / 1000000), 1)} Million"
    risk = "High" if (slope > 15 or depth > 1000) else "Moderate" if slope > 5 else "Low"

    return {
        "Potential": potential,
        "Confidence": confidence,
        "AI_Learning_Modifier_Applied": ai_modifier,
        "Geophysics_Fused": geophysics_active,
        "Indicators": {
            "Iron_Oxides": round(iron, 2), "Hydroxyl_Alteration": round(hydrox, 2),
            "Silica_Alteration": round(silica, 2), "Mafic_Index": round(mafic, 2),
            "Ferrous_Index": round(ferrous, 2), "NDVI": round(ndvi, 2), "NDWI": round(ndwi, 2),
            "Slope": round(slope, 2), "Magnetic_Anomaly": round(mag_anomaly, 2), 
            "Radiometric_U": round(rad_uranium, 2), "Gravity_Anomaly": round(grav_anomaly, 2)
        },
        "Depth_Estimate": {
            "Depth_m": depth,
            "Estimated_Tonnes": tonnes,
            "Grade": grade,
            "Contained_Amount": contained_amount,
            "Uncertainty": max(5, 100 - confidence)
        },
        "Operational_Details": {
            "Exploitation_Type": exploitation_type,
            "Required_Materials": materials,
            "Annual_Production_Rate": annual_production,
            "Life_of_Mine_Years": lom_yrs,
            "Estimated_CapEx": capex,
            "Nature_of_Gisement": MINERAL_DATA[target_mineral]["gisement"],
            "Site_Risk": risk
        }
    }

def generate_mineral_report(mineral, confidence):
    reports = {
        "gold": {
            'Geological_Context': "Hydrothermal alteration zones typical of vein mineralization. Data fused with regional magnetics.",
            'Recommended_Methods': "Detailed grid sampling around the High-Concentration points.",
            'How_to_Exploit': "1. Target anomalies.\n2. Verify surface geology.\n3. Trench perpendicular to slope.",
            'Geological_Layers': "Likely oxide zone 0-30m, transitioning to sulfide at depth."
        },
        "uranium": {
            'Geological_Context': "Clay alterations consistent with sedimentary basin deposits. Radiometric overlays used.",
            'Recommended_Methods': "Ground radiometric surveys and spectrometer mapping.",
            'How_to_Exploit': "1. Verify background radiation. \n2. Drill grid over clay alteration. \n3. Ensure PPE.",
            'Geological_Layers': "Sandstone/conglomerate host rock over crystalline basement."
        },
        "diamonds": {
            'Geological_Context': "Circular topographic features and ultramafic signatures suggest kimberlite pipe.",
            'Recommended_Methods': "High-resolution aeromagnetic survey and heavy mineral soil sampling.",
            'How_to_Exploit': "1. Trench circular anomalies. \n2. Extract bulk samples to test for micro-diamonds.",
            'Geological_Layers': "Yellow ground (oxidized) transitioning to blue ground (unweathered kimberlite)."
        },
        "oil": {
            'Geological_Context': "Gravity lows indicating thick sedimentary basin, paired with micro-seepage surface alteration.",
            'Recommended_Methods': "Seismic reflection surveys to identify structural traps before drilling.",
            'How_to_Exploit': "1. Conduct 3D seismic mapping. \n2. Erect rotary drill rig. \n3. Penetrate cap rock.",
            'Geological_Layers': "Cap rock (shale/salt) overlying porous reservoir rock (sandstone/limestone)."
        },
        "groundwater": {
            'Geological_Context': "Topographical depression with vegetation anomaly and elevated surface moisture indicating shallow aquifer.",
            'Recommended_Methods': "Electrical Resistivity Tomography (ERT) to confirm water table depth.",
            'How_to_Exploit': "1. Clear site for well rig. \n2. Drill to calculated depth. \n3. Install PVC casing and submersible pump.",
            'Geological_Layers': "Unconsolidated sediments or fractured bedrock aquifer."
        },
        "tin": {
            'Geological_Context': "Spectral anomalies indicate pegmatite swarms and quartz veins prospective for Cassiterite (Tin).",
            'Recommended_Methods': "Geochemical stream sediment sampling and trenching along quartz ridges.",
            'How_to_Exploit': "1. Map outcrops. \n2. Trench across strike. \n3. Use gravity separation (jigs).",
            'Geological_Layers': "Lateritic soils overlying hard-rock pegmatites and granitic basement."
        },
        "tungsten": {
            'Geological_Context': "Spectral anomalies indicate quartz-greisen veins associated with granitic intrusions, prospective for Wolframite (Tungsten).",
            'Recommended_Methods': "UV fluorescence mapping at night and stream sediment sampling.",
            'How_to_Exploit': "1. Map quartz veins. \n2. Trench across strike. \n3. Crush and use gravity separation.",
            'Geological_Layers': "Quartz veins extending from granitic cupolas into host rock."
        },
        "tantalum": {
            'Geological_Context': "High hydroxyl alteration indicating highly fractionated LCT pegmatites, prospective for Coltan (Tantalum).",
            'Recommended_Methods': "Soil grid sampling and trenching across pegmatite bodies.",
            'How_to_Exploit': "1. Identify zonation in pegmatites. \n2. Excavate open pits. \n3. Wash and pan for heavy concentrates.",
            'Geological_Layers': "Weathered pegmatite (saprolite) transitioning to hard rock."
        },
        "lithium": {
            'Geological_Context': "High hydroxyl and silica alteration signatures indicative of LCT (Lithium-Cesium-Tantalum) pegmatites or lithium-bearing clay horizons.",
            'Recommended_Methods': "Detailed outcrop mapping, LIBS (Laser Induced Breakdown Spectroscopy) scanning, and core drilling.",
            'How_to_Exploit': "1. Drill test the pegmatite swarm. \n2. Open-pit extraction. \n3. Flotation and roasting for spodumene concentrate.",
            'Geological_Layers': "Weathered clay horizons transitioning into unweathered spodumene-rich pegmatite."
        }
    }
    
    # Default fallback
    if mineral not in reports:
        return reports["gold"]
    return reports[mineral]

def process_polygon_analysis(polygon_coords, target_mineral):
    """Handles an entire drawn area instead of just a point grid"""
    aoi = ee.Geometry.Polygon([polygon_coords])
    stats = compute_multimineral_proxies(aoi)
    interp = assess_mineral_potential(stats, target_mineral)
    
    contained_amt = interp["Depth_Estimate"].get("Contained_Amount", 0)
    price = MINERAL_DATA[target_mineral]["price"]
    recovery = MINERAL_DATA[target_mineral]["recovery"]
    value = contained_amt * price * recovery

    return [{
        "lat": polygon_coords[0][1], # Center approximate
        "lng": polygon_coords[0][0],
        "distance_km": 0,
        "is_polygon": True,
        "result": interp,
        "composite_score": round(value, 2),
        "ranking_explanation": f"Polygon Analysis: {interp['Confidence']}% Confidence | Est. Value: ${int(value/1000)}k",
        "result_type": "Polygon Area Selection"
    }]

def find_nearby_anomalies_grid(lat, lng, target_mineral):
    results = []
    offsets = [(0, 0), (0.0045, 0), (-0.0045, 0), (0, 0.0045), (0, -0.0045)]
    
    for dlat, dlng in offsets:
        try:
            target_lat = lat + dlat
            target_lng = lng + dlng
            
            aoi = get_aoi(target_lat, target_lng, size_km=1.0)
            stats = compute_multimineral_proxies(aoi)
            interp = assess_mineral_potential(stats, target_mineral)
            
            contained_amt = interp["Depth_Estimate"].get("Contained_Amount", 0)
            price = MINERAL_DATA[target_mineral]["price"]
            recovery = MINERAL_DATA[target_mineral]["recovery"]
            value = contained_amt * price * recovery
            
            nearest = min(KNOWN_DEPOSITS, key=lambda x: geodesic((target_lat, target_lng), (x["lat"], x["lng"])).km)
            dist_to_mine = round(geodesic((target_lat, target_lng), (nearest["lat"], nearest["lng"])).km, 1)
            exploited_before = "Yes" if dist_to_mine < 10 else "No"

            interp["Proximity_to_Known_Deposits"] = {
                "deposit": nearest["name"],
                "distance_km": dist_to_mine,
                "Historical_Exploitation": exploited_before
            }

            results.append({
                "lat": target_lat,
                "lng": target_lng,
                "distance_km": round(geodesic((lat, lng), (target_lat, target_lng)).km, 2),
                "result": interp,
                "composite_score": round(value, 2),
                "ranking_explanation": f"Concentration: {interp['Confidence']}% | Est. Value: ${int(value/1000)}k"
            })
            
        except Exception as e:
            continue

    results.sort(key=lambda x: x['composite_score'], reverse=True)
    return results

# -------------------------------
# API ENDPOINTS
# -------------------------------
@app.route('/api/analyze', methods=['GET', 'POST'])
def analyze_target():
    try:
        # Support both GET (lat/lng points) and POST (GeoJSON polygons)
        if request.method == 'POST':
            data = request.get_json()
            target_mineral = data.get("mineral", "gold").lower()
            polygon_coords = data.get("polygon")
            
            if polygon_coords:
                logging.info(f"🚀 Analyzing Polygon for {target_mineral.upper()}...")
                anomalies = process_polygon_analysis(polygon_coords, target_mineral)
                lat = anomalies[0]["lat"]
                lng = anomalies[0]["lng"]
            else:
                lat = float(data.get("lat"))
                lng = float(data.get("lng"))
                logging.info(f"🚀 Analyzing Point Grid for {target_mineral.upper()}...")
                anomalies = find_nearby_anomalies_grid(lat, lng, target_mineral)
        else:
            lat = float(request.args.get("lat"))
            lng = float(request.args.get("lng"))
            target_mineral = request.args.get("mineral", "gold").lower()
            anomalies = find_nearby_anomalies_grid(lat, lng, target_mineral)

        if target_mineral not in MINERAL_DATA:
            return jsonify({"error": f"Target '{target_mineral}' not supported."}), 400

        if not anomalies:
            return jsonify({"error": "No data found for this region."}), 404

        best_match = anomalies[0]
        report = generate_mineral_report(target_mineral, best_match["result"]["Confidence"])
        unit = MINERAL_DATA[target_mineral]["unit_name"]

        payload = {
            "location": {"lat": lat, "lng": lng},
            f"{target_mineral}_analysis": best_match["result"], 
            "exploration_report": report,
            f"Contained_{target_mineral.capitalize()}_{unit}": best_match["result"]["Depth_Estimate"]["Contained_Amount"],
            "Recovery_Adjusted_Value_USD": best_match["composite_score"],
            f"{target_mineral.capitalize()}_Potential_Flag": best_match["result"]["Potential"],
            "nearby_anomalies": anomalies[1:] if len(anomalies) > 1 else [], 
            "top_economic_anomaly": anomalies[0] 
        }

        return jsonify(payload)

    except Exception as e:
        logging.error(f"❌ Server Error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/analyze_gold', methods=['GET'])
def analyze_gold():
    request.args = request.args.copy()
    request.args["mineral"] = "gold"
    return analyze_target()

@app.route('/api/submit_feedback', methods=['POST'])
def submit_feedback():
    try:
        data = request.get_json()
        supabase.table('exploration_feedback').insert({
            'user_email': data.get('user_email', 'anonymous'),
            'lat': data.get('lat'),
            'lng': data.get('lng'),
            'target_mineral': data.get('target_mineral'),
            'predicted_confidence': data.get('predicted_confidence'),
            'actual_finding': data.get('actual_finding'), 
            'grade_found': data.get('grade_found', 0),
            'depth_drilled_m': data.get('depth_drilled_m', 0),
            'iron_index': data.get('iron_index', 0),
            'hydroxyl_index': data.get('hydroxyl_index', 0)
        }).execute()
        return jsonify({"message": "Feedback logged successfully. The AI is learning."}), 200
    except Exception as e:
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

@app.route('/')
@app.route('/index')
def serve_index(): return render_template('index.html')

@app.route('/<path:page>')
def serve_page(page):
    if not page.endswith('.html'): page += '.html'
    if page in os.listdir('templates'): return render_template(page)
    return jsonify({"error": "Page not found"}), 404

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5001))
    app.run(host='0.0.0.0', port=port)