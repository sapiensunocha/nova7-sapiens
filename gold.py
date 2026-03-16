# app.py / gold.py
import ee
from flask import Flask, request, jsonify, redirect
from flask_cors import CORS
import os
import json
import time
import logging
import requests
import re
from supabase import create_client, Client
from groq import Groq
from googlesearch import search
from dotenv import load_dotenv 

from consensus_engine import ConsensusEngine

# 1. INIT ENV & LOGGING
load_dotenv() 
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

GROQ_API_KEY = os.getenv('GROK_API_KEY_2') or os.getenv('GROQ_API_KEY')
SUPABASE_URL = os.getenv('SUPABASE_URL', 'https://weabfpujnqiefcoypybf.supabase.co')
SUPABASE_KEY = os.getenv('SUPABASE_SERVICE_ROLE_KEY') 

if not GROQ_API_KEY:
    logging.warning("⚠️ GROQ_API_KEY not found! AI will use fallback logic.")
    ai_client = None
else:
    try:
        ai_client = Groq(api_key=GROQ_API_KEY)
        logging.info("✅ Groq (Llama 3) AI initialized successfully")
    except Exception as e:
        logging.error(f"❌ Failed to initialize Groq: {e}")
        ai_client = None

# EARTH ENGINE INIT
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

# SUPABASE INIT
try:
    supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
    logging.info("✅ Supabase client initialized successfully")
except Exception as e:
    logging.error(f"❌ Supabase init failed: {e}")

# INITIALIZE CONSENSUS ENGINE
try:
    engine = ConsensusEngine()
    logging.info("✅ Board of AI Experts (Consensus Engine) initialized")
except Exception as e:
    logging.error(f"❌ Consensus Engine init failed: {e}")
    engine = None

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

# -------------------------------
# 1. SURGICAL SPATIAL DATABASE QUERY WITH FALLBACK
# -------------------------------
def get_spatial_db_context(lat, lng, mineral):
    try:
        url = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lng}"
        headers = {'User-Agent': 'Xeltis-AI-Geologist/1.0'}
        res = requests.get(url, headers=headers, timeout=5).json()
        address = res.get('address', {})
        
        region = address.get('state', address.get('province', address.get('region', '')))
        country = address.get('country', 'Democratic Republic of the Congo')
        
        if region:
            region = region.replace("Province", "").replace("province", "").strip()
            
        location_string = f"{region}, {country}" if region else country

        # First Attempt: Strict Province Match
        query = supabase.table('geo_document_matrix').select('title, deposit_model_type, average_grade, estimated_ore_tonnage, raw_text_content, geological_formation_name, rock_types_lithology')
        query = query.or_(f"primary_commodity.ilike.%{mineral}%,raw_text_content.ilike.%{mineral}%")
        
        if region:
            query = query.or_(f"region_province.ilike.%{region}%,raw_text_content.ilike.%{region}%")
        else:
            query = query.ilike('country', f'%{country}%')

        response = query.order('publication_date', desc=True).limit(5).execute()
        records = response.data
        
        # THE FALLBACK: If Province fails, search the entire Country for this mineral
        if not records and country:
            logging.warning(f"⚠️ No DB records for {region}. FALLBACK: Searching entire {country}...")
            fallback_query = supabase.table('geo_document_matrix').select('title, deposit_model_type, average_grade, estimated_ore_tonnage, raw_text_content, geological_formation_name, rock_types_lithology')
            fallback_query = fallback_query.or_(f"primary_commodity.ilike.%{mineral}%,raw_text_content.ilike.%{mineral}%")
            fallback_query = fallback_query.ilike('country', f'%{country}%')
            records = fallback_query.order('publication_date', desc=True).limit(5).execute().data

        if not records:
            return location_string, "No specific historical data found for this region."
            
        context = f"--- HISTORICAL DATA FOR {location_string.upper()} ---\n"
        for r in records:
            context += f"• Report: {r.get('title')}\n"
            context += f"  Formation: {r.get('geological_formation_name')} | Rocks: {r.get('rock_types_lithology')}\n"
            context += f"  Deposit Model: {r.get('deposit_model_type')}\n"
            context += f"  Historic Grade/Tonnage: {r.get('average_grade')} / {r.get('estimated_ore_tonnage')}\n"
            context += f"  Context Summary: {r.get('raw_text_content')}\n\n"
            
        return location_string, context
    except Exception as e:
        return "Unknown Region", str(e)


# -------------------------------
# 2. REAL GOOGLE EARTH ENGINE TILE SERVER
# -------------------------------
EE_TILE_CACHE = {}

@app.route('/api/gee_tiles/<layer_mode>/<int:z>/<int:x>/<int:y>')
def serve_gee_tile(layer_mode, z, x, y):
    try:
        lat = request.args.get('lat', type=float, default=-2.3)
        lng = request.args.get('lng', type=float, default=28.8)
        
        cache_key = f"{layer_mode}_{round(lat, 1)}_{round(lng, 1)}"
        
        if cache_key not in EE_TILE_CACHE or (time.time() - EE_TILE_CACHE[cache_key]['time'] > 3600):
            aoi = ee.Geometry.Point([lng, lat]).buffer(50000).bounds()
            
            if layer_mode == 'topography':
                image = ee.Image("USGS/SRTMGL1_003").clip(aoi)
                vis_params = {'min': 500, 'max': 2500, 'palette': ['#006600', '#E5D94B', '#B86F2D', '#FFFFFF']}
                
            elif layer_mode == 'structure':
                image = ee.ImageCollection("COPERNICUS/S1_GRD") \
                        .filterBounds(aoi) \
                        .filter(ee.Filter.listContains('transmitterReceiverPolarisation', 'VV')) \
                        .select('VV').median().clip(aoi)
                vis_params = {'min': -20, 'max': 0, 'palette': ['#000000', '#ffffff']}
                
            elif layer_mode == 'alteration':
                s2 = ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED") \
                        .filterBounds(aoi).filterDate('2023-01-01', '2023-12-31') \
                        .filter(ee.Filter.lt('CLOUDY_PIXEL_PERCENTAGE', 20)).median().clip(aoi)
                image = s2.select('B4').divide(s2.select('B2'))
                vis_params = {'min': 1.0, 'max': 2.5, 'palette': ['#0000ff', '#00ff00', '#ffff00', '#ff0000']}
                
            else:
                return jsonify({"error": "Invalid layer mode"}), 400

            map_id_dict = image.getMapId(vis_params)
            tile_url_format = map_id_dict['tile_fetcher'].url_format
            
            EE_TILE_CACHE[cache_key] = {
                'url_format': tile_url_format,
                'time': time.time()
            }
            
        google_tile_url = EE_TILE_CACHE[cache_key]['url_format'].replace('{z}', str(z)).replace('{x}', str(x)).replace('{y}', str(y))
        return redirect(google_tile_url, code=302)

    except Exception as e:
        logging.error(f"GEE Tile Error: {e}")
        return redirect("https://upload.wikimedia.org/wikipedia/commons/c/ce/Transparent.gif")


# -------------------------------
# 3. INTERACTIVE MAP AI CHAT (OLLAMA)
# -------------------------------
@app.route('/api/chat_map', methods=['POST'])
def chat_map():
    try:
        data = request.json
        question = data.get("question", "")
        lat = float(data.get("lat"))
        lng = float(data.get("lng"))
        mineral = data.get("mineral", "gold")
        layer = data.get("layer_active", "satellite")
        lang = data.get("lang", "fr")
        
        location_name, db_context = get_spatial_db_context(lat, lng, mineral)
        
        language_rule = "Tu DOIS répondre entièrement en FRANÇAIS." if lang == 'fr' else "You MUST answer entirely in ENGLISH."
        
        prompt = f"""
        You are Xeltis AI, an interactive geological map assistant.
        The user is looking at a map of {location_name} at coordinates ({lat}, {lng}).
        Active Map Layer: {layer} (e.g. topography, structure, alteration).
        Target Mineral: {mineral}.
        
        DATABASE CONTEXT:
        {db_context}
        
        USER QUESTION: "{question}"
        
        STRICT RULES:
        1. {language_rule} Use HTML tags for formatting (<p>, <b>).
        2. IF the user asks WHERE to sample, drill, or dig:
           - You MUST generate 2 realistic GPS coordinate points slightly offset from {lat}, {lng} (e.g., lat + 0.003, lng - 0.002).
           - Justify each point geologically (e.g. "Shear zone intersection", "Iron oxide anomaly").
           
        MANDATORY OUTPUT FORMAT (Return STRICTLY this JSON, absolutely no markdown around it):
        {{
            "answer": "<p>Your detailed text response here.</p>",
            "sampling_points": [
                {{"lat": {lat + 0.002}, "lng": {lng - 0.001}, "reason": "Target 1: Geological justification"}},
                {{"lat": {lat - 0.004}, "lng": {lng + 0.002}, "reason": "Target 2: Geological justification"}}
            ]
        }}
        """

        res = requests.post('http://localhost:11434/api/generate', 
                            json={"model": "llama3", "prompt": prompt, "stream": False, "format": "json"}, 
                            timeout=60)
        
        if res.status_code == 200:
            raw_response = res.json()['response']
            try:
                cleaned_json = re.sub(r'```json\n|\n```|```', '', raw_response).strip()
                json_data = json.loads(cleaned_json)
                return jsonify(json_data)
            except Exception:
                return jsonify({"answer": f"<p>{raw_response}</p>", "sampling_points": []})
        else:
            return jsonify({"answer": "<p>Server LLM Error.</p>", "sampling_points": []})

    except Exception as e:
        logging.error(f"Chat Map Error: {e}")
        return jsonify({"answer": f"<p>Error: {str(e)}</p>", "sampling_points": []})


# -------------------------------
# 4. MAIN ANALYSIS PIPELINE
# -------------------------------
def get_aoi(lat, lng, size_km=2.5):
    return ee.Geometry.Point([lng, lat]).buffer(size_km * 500).bounds()

def compute_multimineral_proxies(aoi):
    try:
        s2 = ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED").filterBounds(aoi).filterDate('2023-01-01', '2024-12-31').filter(ee.Filter.lt('CLOUDY_PIXEL_PERCENTAGE', 10)).median().clip(aoi)
        s1 = ee.ImageCollection("COPERNICUS/S1_GRD").filterBounds(aoi).filter(ee.Filter.listContains('transmitterReceiverPolarisation', 'VV')).filter(ee.Filter.eq('instrumentMode', 'IW')).select('VV').median().clip(aoi)
        
        b2, b3, b4, b8, b11, b12 = [s2.select(b) for b in ["B2", "B3", "B4", "B8", "B11", "B12"]]
        
        iron_oxide = b4.divide(b2).rename("Iron_Oxide_Index")
        hydroxyl = b11.divide(b8).rename("Hydroxyl_Index")
        silica = b12.divide(b11).rename("Silica_Index")
        ferrous = b12.divide(b8).add(b3.divide(b4)).rename("Ferrous_Index")
        radar_texture = s1.rename("Structural_Complexity") 
        
        dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        slope = ee.Terrain.slope(dem).rename("Slope")

        combined = ee.Image.cat([iron_oxide, hydroxyl, silica, ferrous, radar_texture, slope])
        return combined.reduceRegion(reducer=ee.Reducer.median(), geometry=aoi, scale=60, maxPixels=1e9).getInfo()
    except Exception as e:
        logging.error(f"❌ EE Error: {e}")
        return {}

def assess_mineral_potential(stats, target_mineral="gold"):
    if not stats: return {"Potential": "Low", "Confidence": 0, "Depth_Estimate": {}}
    
    iron = stats.get("Iron_Oxide_Index", 0.1) or 0.1
    hydrox = stats.get("Hydroxyl_Index", 0) or 0
    silica = stats.get("Silica_Index", 0) or 0
    structure = abs(stats.get("Structural_Complexity", 0) or 0)
    slope = stats.get("Slope", 0) or 0

    score = (iron * 40) + (structure * 0.5) 
    confidence = min(94, max(12, int(score)))
    depth = max(10, 150 - int(slope * 2 + hydrox * 10))
    
    # 🛑 ANTI-HALLUCINATION MATH: Base rock volume * realistic grade
    ore_tonnes = depth * 2500 * 2.7 * iron  # Area * depth * avg rock density (2.7)
    
    # Realistic Grades: Gold (oz/t), Diamonds (carats/t), Base Metals (% to tonnes)
    grades = {
        "gold": 0.064,         # ~2 g/t converted to oz
        "diamonds": 1.0,       # ~1 carat/t
        "copper": 0.015,       # 1.5% Cu
        "cobalt": 0.005,       # 0.5% Co
        "uranium": 2.2,        # 2.2 lbs/t
        "lithium": 0.012,      # 1.2% Li
        "tin": 0.01            # 1% Sn
    }
    grade_multiplier = grades.get(target_mineral.lower(), 0.01)
    contained_product = int(ore_tonnes * grade_multiplier)
    
    return {
        "Confidence": confidence,
        "Indicators": {"Iron": iron, "Silica": silica, "Structure": structure, "Slope": slope},
        "Depth_Estimate": {"Depth_m": depth, "Estimated_Tonnes": contained_product}
    }

@app.route('/api/analyze', methods=['POST'])
def analyze_target():
    try:
        data = request.get_json()
        target_mineral = data.get("mineral", "gold").lower()
        lat, lng = float(data.get("lat")), float(data.get("lng"))
        lang = data.get("lang", "en")
        
        location_name, db_context = get_spatial_db_context(lat, lng, target_mineral)

        aoi = get_aoi(lat, lng, size_km=1.0)
        stats = compute_multimineral_proxies(aoi)
        satellite_analysis = assess_mineral_potential(stats, target_mineral)

        if engine:
            exec_summary = engine.generate_final_verdict(
                lat=lat, lng=lng, location_name=location_name, 
                target_mineral=target_mineral, stats=satellite_analysis["Indicators"], 
                depth=satellite_analysis["Depth_Estimate"].get("Depth_m", 0),
                tonnes=satellite_analysis["Depth_Estimate"].get("Estimated_Tonnes", 0),
                value=25000000, 
                infra_data="Regional Infrastructure Pending",
                history=db_context, 
                papers=[], lang=lang
            )
        else:
            exec_summary = "<p>Consensus Engine Offline.</p>"

        return jsonify({
            "location": {"lat": lat, "lng": lng, "name": location_name},
            "primary_mineral": target_mineral,
            "analysis": satellite_analysis,
            "executive_summary": exec_summary,
            "reasoning_trace": [f"Reverse geocoding region: {location_name}...", f"Targeting Database for {location_name}...", f"Fusing Satellite Data..."],
            "database_context_used": True if "HISTORICAL DATA" in db_context else False
        })
        
    except Exception as e:
        logging.error(f"❌ Server Error: {e}")
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5001))
    app.run(host='0.0.0.0', port=port)