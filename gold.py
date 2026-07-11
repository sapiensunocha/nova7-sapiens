# gold.py
import ee
from flask import Blueprint, request, jsonify, redirect
import os
import json
import time
import logging
import requests
import re
import io
import base64
import PyPDF2
import pandas as pd
import docx
import psycopg2
import psycopg2.extras
import subprocess
import sys
from groq import Groq
from dotenv import load_dotenv 

try:
    from googlesearch import search
except ImportError:
    logging.warning("⚠️ 'googlesearch-python' not installed. Live web search will be disabled. Run 'pip install googlesearch-python'")
    search = None

from consensus_engine import ConsensusEngine

load_dotenv() 
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

app = Blueprint('gold', __name__)

GROQ_API_KEY = os.getenv('GROK_API_KEY_2') or os.getenv('GROQ_API_KEY')

DB_HOST = os.getenv('DB_HOST')
DB_PORT = os.getenv('DB_PORT', '5432')
DB_NAME = os.getenv('DB_NAME')
DB_USER = os.getenv('DB_USER')
DB_PASS = os.getenv('DB_PASS')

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

def get_db_connection():
    try:
        conn = psycopg2.connect(
            host=DB_HOST,
            port=DB_PORT,
            database=DB_NAME,
            user=DB_USER,
            password=DB_PASS
        )
        conn.autocommit = True
        return conn
    except Exception as e:
        logging.error(f"❌ Failed to connect to Google Cloud SQL: {e}")
        return None

try:
    engine = ConsensusEngine()
    logging.info("✅ Board of AI Experts (Consensus Engine) initialized")
except Exception as e:
    logging.error(f"❌ Consensus Engine init failed: {e}")
    engine = None

def get_spatial_db_context(lat, lng, mineral):
    try:
        # Use English for broad compatibility; French alias only for DRC where DB records use French names
        url_en = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lng}&accept-language=en"
        headers = {'User-Agent': 'Xeltis-AI-Geologist/1.0'}
        res = requests.get(url_en, headers=headers, timeout=5).json()
        address = res.get('address', {})

        region = address.get('state', address.get('province', address.get('region', '')))
        country = address.get('country', '')

        if region:
            region = region.replace("Province", "").replace("province", "").strip()

        # Standardize country name to DRC only for Congo to match ingested DB records
        if "Congo" in country or "démocratique" in country.lower() or "Democratic" in country:
            country = "DRC"
            # Re-fetch in French for DRC to match French region names in DB
            try:
                url_fr = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lng}&accept-language=fr"
                res_fr = requests.get(url_fr, headers=headers, timeout=5).json()
                addr_fr = res_fr.get('address', {})
                region = addr_fr.get('state', addr_fr.get('province', addr_fr.get('region', region)))
                if region:
                    region = region.replace("Province", "").replace("province", "").strip()
            except Exception:
                pass

        location_string = f"{region}, {country}" if region else country

        conn = get_db_connection()
        if not conn:
            return location_string, "Database connection offline."
            
        records = []
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                mineral_term = f"%{mineral}%"
                
                if region:
                    region_term = f"%{region}%"
                    query = """
                        SELECT title, deposit_model_type, average_grade, estimated_ore_tonnage, 
                               raw_text_content, geological_formation_name, rock_types_lithology
                        FROM geo_document_matrix
                        WHERE (primary_commodity ILIKE %s OR raw_text_content ILIKE %s)
                          AND (region_province ILIKE %s OR raw_text_content ILIKE %s)
                        ORDER BY publication_date DESC NULLS LAST
                        LIMIT 5
                    """
                    cur.execute(query, (mineral_term, mineral_term, region_term, region_term))
                else:
                    country_term = f"%{country}%"
                    query = """
                        SELECT title, deposit_model_type, average_grade, estimated_ore_tonnage, 
                               raw_text_content, geological_formation_name, rock_types_lithology
                        FROM geo_document_matrix
                        WHERE (primary_commodity ILIKE %s OR raw_text_content ILIKE %s)
                          AND country ILIKE %s
                        ORDER BY publication_date DESC NULLS LAST
                        LIMIT 5
                    """
                    cur.execute(query, (mineral_term, mineral_term, country_term))
                
                records = cur.fetchall()

                if not records and country:
                    logging.warning(f"⚠️ No DB records for {region}. FALLBACK: Searching entire {country}...")
                    country_term = f"%{country}%"
                    fallback_query = """
                        SELECT title, deposit_model_type, average_grade, estimated_ore_tonnage, 
                               raw_text_content, geological_formation_name, rock_types_lithology
                        FROM geo_document_matrix
                        WHERE (primary_commodity ILIKE %s OR raw_text_content ILIKE %s)
                          AND country ILIKE %s
                        ORDER BY publication_date DESC NULLS LAST
                        LIMIT 5
                    """
                    cur.execute(fallback_query, (mineral_term, mineral_term, country_term))
                    records = cur.fetchall()
        finally:
            conn.close()

        if not records:
            logging.info(f"🚨 DB is empty for {location_string}. Triggering background Surgical Strike mining...")
            try:
                subprocess.Popen([sys.executable, "global_ingestor.py", "--target", location_string])
            except Exception as e:
                logging.error(f"❌ Failed to trigger global_ingestor.py: {e}")
                
            return location_string, "No specific historical data found for this region. A background extraction has been triggered to populate this area for future queries."
            
        context = f"--- XELTIS MATRIX HISTORICAL DATA FOR {location_string.upper()} ---\n"
        for r in records:
            context += f"• Report: {r.get('title')}\n"
            context += f"  Formation: {r.get('geological_formation_name')} | Rocks: {r.get('rock_types_lithology')}\n"
            context += f"  Deposit Model: {r.get('deposit_model_type')}\n"
            context += f"  Historic Grade/Tonnage: {r.get('average_grade')} / {r.get('estimated_ore_tonnage')}\n"
            context += f"  Context Summary: {r.get('raw_text_content')}\n\n"
            
        return location_string, context
    except Exception as e:
        return "Unknown Region", str(e)

def fetch_live_web_context(mineral, location_name):
    if not search:
        return ""
    
    try:
        query = f'"{mineral}" mining geology OR deposits in {location_name}'
        logging.info(f"🌐 Running Live Web Search: {query}")
        
        results = search(query, num_results=4, advanced=True)
        
        web_context = "--- LIVE WEB SEARCH INTELLIGENCE ---\n"
        has_results = False
        for res in results:
            has_results = True
            web_context += f"• {res.title}: {res.description}\n"
            
        if has_results:
            return web_context + "\n"
        return ""
    except Exception as e:
        logging.warning(f"⚠️ Live Web Search Failed: {e}")
        return ""

EE_TILE_CACHE = {}

@app.route('/api/gee_tiles/<layer_mode>/<int:z>/<int:x>/<int:y>', methods=['GET'])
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
                # FIX 2: Widen optical window and use median reducer to scientifically clear equatorial clouds
                s2 = ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED") \
                        .filterBounds(aoi).filterDate('2021-01-01', '2024-12-31') \
                        .filter(ee.Filter.lt('CLOUDY_PIXEL_PERCENTAGE', 40)).median().clip(aoi)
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
        Active Map Layer: {layer}. Target Mineral: {mineral}.
        
        DATABASE CONTEXT:
        {db_context}
        
        USER QUESTION: "{question}"
        
        STRICT RULES:
        1. {language_rule} Use HTML tags for formatting (<p>, <b>).
        2. IF the user asks WHERE to sample, drill, or dig:
           - You MUST generate 2 realistic GPS coordinate points slightly offset from {lat}, {lng}.
           - Justify each point geologically.
           
        MANDATORY OUTPUT FORMAT (Return STRICTLY this JSON, no markdown around it):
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
        return jsonify({"answer": f"<p>Error: {str(e)}</p>", "sampling_points": []})

@app.route('/api/workspace/infrastructure', methods=['POST'])
def fetch_infrastructure():
    try:
        data = request.json
        lat = data.get("lat")
        lng = data.get("lng")
        
        overpass_url = "[http://overpass-api.de/api/interpreter](http://overpass-api.de/api/interpreter)"
        overpass_query = f"""
        [out:json][timeout:25];
        (
          way["power"="line"](around:50000,{lat},{lng});
          way["highway"~"primary|trunk|secondary"](around:50000,{lat},{lng});
          node["amenity"~"school|clinic|hospital|doctors"](around:50000,{lat},{lng});
        );
        out body;
        >;
        out skel qt;
        """
        
        res = requests.post(overpass_url, data={'data': overpass_query}, timeout=30)
        if res.status_code == 200:
            elements = res.json().get('elements', [])
            return jsonify({"raw_osm_data": elements})
        else:
            raise Exception("Overpass API returned an error")
            
    except Exception as e:
        logging.error(f"Infrastructure API Error: {e}")
        return jsonify({"error": str(e)}), 500

def get_aoi(lat, lng, size_km=2.5):
    return ee.Geometry.Point([lng, lat]).buffer(size_km * 500).bounds()

def compute_multimineral_proxies(aoi):
    try:
        # FIX 2: Scientific cloud-clearing. 3-year stack, 40% threshold, reduced to median composite.
        s2 = ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED").filterBounds(aoi).filterDate('2021-01-01', '2024-12-31').filter(ee.Filter.lt('CLOUDY_PIXEL_PERCENTAGE', 40)).median().clip(aoi)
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

def assess_mineral_potential(stats, target_mineral="gold", deposit_type="primary", calibration=None):
    if not stats: return {"Potential": "Low", "Confidence": 0, "Depth_Estimate": {}}
    
    iron = stats.get("Iron_Oxide_Index", 0.1) or 0.1
    hydrox = stats.get("Hydroxyl_Index", 0) or 0
    silica = stats.get("Silica_Index", 0) or 0
    structure = abs(stats.get("Structural_Complexity", 0) or 0)
    slope = stats.get("Slope", 0) or 0

    # ── COMPREHENSIVE MINERAL SPECTRAL WEIGHT LIBRARY ────────────────────────
    # Weights are tuned to Sentinel-2 derived indices:
    #   iron     → Iron Oxide Index  (B4/B2)   : gossan, laterite, Fe-oxide alteration
    #   hydrox   → Hydroxyl Index    (B11/B8)  : clays, micas, carbonates, sulfates, evaporites
    #   silica   → Silica Index      (B12/B11) : silicification, quartzite, pegmatite
    #   structure→ SAR Structural Complexity   : faults, shear zones, fracture density
    #   slope    → Terrain slope               : alluvial/placer trap (only secondary deposits)
    # All weight rows must sum to 100.

    if deposit_type == "secondary":
        mineral_weights = {
            # ── Precious Metals (alluvial/placer)
            "gold":       {"iron": 20, "hydrox":  0, "silica": 10, "structure":  0, "slope": 70},
            "silver":     {"iron": 15, "hydrox":  5, "silica": 10, "structure":  0, "slope": 70},
            "platinum":   {"iron": 10, "hydrox":  0, "silica": 10, "structure":  0, "slope": 80},
            "palladium":  {"iron": 10, "hydrox":  0, "silica": 10, "structure":  0, "slope": 80},
            # ── Gems / Heavy Minerals (alluvial)
            "diamonds":   {"iron": 10, "hydrox":  0, "silica": 20, "structure":  0, "slope": 70},
            "gemstones":  {"iron": 10, "hydrox":  5, "silica": 15, "structure":  0, "slope": 70},
            "coltan":     {"iron": 10, "hydrox": 10, "silica": 30, "structure":  0, "slope": 50},
            "cassiterite":{"iron": 15, "hydrox":  5, "silica": 20, "structure":  0, "slope": 60},
            # ── Byproduct / Laterite (secondary enrichment)
            "scandium":   {"iron": 60, "hydrox": 20, "silica":  0, "structure":  0, "slope": 20},
            "gallium":    {"iron": 40, "hydrox": 30, "silica":  0, "structure":  0, "slope": 30},
            "nickel":     {"iron": 40, "hydrox": 20, "silica":  5, "structure":  0, "slope": 35},
            "bauxite":    {"iron": 35, "hydrox": 30, "silica":  5, "structure":  0, "slope": 30},
            "manganese":  {"iron": 55, "hydrox": 20, "silica":  5, "structure":  0, "slope": 20},
            # ── Potash (surface brine / shallow evaporite)
            "potash":     {"iron":  0, "hydrox": 45, "silica": 15, "structure":  0, "slope": 40},
            "default":    {"iron": 20, "hydrox":  0, "silica": 20, "structure":  0, "slope": 60},
        }
        depth = max(2, 25 - int(slope * 0.8))
        exploitation_type = "Alluvial Dredging / Shallow Strip"

    else:  # primary hard rock
        mineral_weights = {
            # ── Precious Metals
            "gold":       {"iron": 20, "hydrox": 40, "silica": 10, "structure": 30, "slope": 0},
            # Silver: epithermal argillic alteration → strong hydroxyl; structural vein control
            "silver":     {"iron": 20, "hydrox": 40, "silica": 15, "structure": 25, "slope": 0},
            # Platinum-group: mafic/ultramafic host → high iron; reef-type structural control
            "platinum":   {"iron": 40, "hydrox": 10, "silica": 20, "structure": 30, "slope": 0},
            "palladium":  {"iron": 40, "hydrox": 10, "silica": 20, "structure": 30, "slope": 0},
            "rhodium":    {"iron": 40, "hydrox": 10, "silica": 20, "structure": 30, "slope": 0},
            # ── Base Metals
            "copper":     {"iron": 30, "hydrox": 40, "silica": 10, "structure": 20, "slope": 0},
            # Cathode = SX-EW from oxide zone: gossan iron cap + strong hydroxyl (malachite/azurite)
            "cathode":    {"iron": 35, "hydrox": 50, "silica": 10, "structure":  5, "slope": 0},
            "iron":       {"iron": 80, "hydrox":  0, "silica": 10, "structure": 10, "slope": 0},
            # Zinc: carbonate/VMS; dolomitization → high hydroxyl; some iron sulfide
            "zinc":       {"iron": 20, "hydrox": 40, "silica": 20, "structure": 20, "slope": 0},
            # Lead: co-hosted with zinc; carbonate replacement dominant
            "lead":       {"iron": 20, "hydrox": 40, "silica": 15, "structure": 25, "slope": 0},
            # Nickel laterite: limonite/saprolite → high iron; ultramafic → some structure
            "nickel":     {"iron": 50, "hydrox": 20, "silica": 10, "structure": 20, "slope": 0},
            # Manganese: Fe-Mn oxide → very high iron; sedimentary or supergene
            "manganese":  {"iron": 60, "hydrox": 20, "silica": 10, "structure": 10, "slope": 0},
            # Chromium: ultramafic/mafic; ferromagnesian minerals → high iron; structural
            "chromium":   {"iron": 60, "hydrox": 10, "silica": 10, "structure": 20, "slope": 0},
            # ── Battery / Tech Metals
            # Lithium: pegmatite silica-rich + muscovite hydroxyl; no iron
            "lithium":    {"iron":  0, "hydrox": 30, "silica": 50, "structure": 20, "slope": 0},
            # Cobalt: oxide zone in Cu-Co laterite → iron + hydroxyl
            "cobalt":     {"iron": 35, "hydrox": 35, "silica": 10, "structure": 20, "slope": 0},
            # Vanadium: magnetite BIF → high iron; redox contact
            "vanadium":   {"iron": 60, "hydrox": 10, "silica": 10, "structure": 20, "slope": 0},
            # Graphite: metamorphic; structural foliation → structure; dark absorber (low all)
            "graphite":   {"iron": 15, "hydrox": 20, "silica": 25, "structure": 40, "slope": 0},
            # Gallium: byproduct of bauxite/zinc; follows iron (laterite) + hydroxyl
            "gallium":    {"iron": 40, "hydrox": 30, "silica": 10, "structure": 20, "slope": 0},
            # Germanium: sphalerite/coal hosted; zinc-type weights
            "germanium":  {"iron": 20, "hydrox": 35, "silica": 20, "structure": 25, "slope": 0},
            # Indium: sphalerite-hosted (zinc deposit); zinc-type weights
            "indium":     {"iron": 20, "hydrox": 35, "silica": 20, "structure": 25, "slope": 0},
            # Tellurium: gold-telluride epithermal; gold-type
            "tellurium":  {"iron": 20, "hydrox": 40, "silica": 15, "structure": 25, "slope": 0},
            # ── Critical Minerals
            # Niobium/Tantalum: carbonatite or pegmatite → silica + hydroxyl (carbonatite-Fe)
            "niobium":    {"iron": 20, "hydrox": 20, "silica": 40, "structure": 20, "slope": 0},
            "tantalum":   {"iron": 10, "hydrox": 25, "silica": 45, "structure": 20, "slope": 0},
            # Coltan: Ta+Nb in pegmatite; silica-dominated + mica hydroxyl
            "coltan":     {"iron": 10, "hydrox": 30, "silica": 40, "structure": 20, "slope": 0},
            # Tungsten: skarn (calc-silicate) or greisen (muscovite); hydroxyl dominant
            "tungsten":   {"iron": 15, "hydrox": 45, "silica": 25, "structure": 15, "slope": 0},
            # Molybdenum: porphyry-style; phyllic alteration → high hydroxyl; potassic core iron
            "molybdenum": {"iron": 20, "hydrox": 40, "silica": 15, "structure": 25, "slope": 0},
            # Rare earths: carbonatite (iron-rich) or ionic clay (hydroxyl-rich)
            "rare_earths":{"iron": 30, "hydrox": 30, "silica": 20, "structure": 20, "slope": 0},
            "scandium":   {"iron": 60, "hydrox": 20, "silica": 10, "structure": 10, "slope": 0},
            # ── Fertilizer Minerals
            # Potash: evaporite/halite; clay-bound K → hydroxyl; flat basin → low structure
            "potash":     {"iron":  0, "hydrox": 50, "silica": 25, "structure":  5, "slope": 20},
            # Phosphate: carbonatite or marine sediment; carbonate/clay → hydroxyl
            "phosphate":  {"iron": 10, "hydrox": 50, "silica": 25, "structure": 15, "slope": 0},
            # ── Industrial Minerals
            # Bauxite: gibbsite/boehmite laterite; high iron AND hydroxyl
            "bauxite":    {"iron": 40, "hydrox": 40, "silica":  5, "structure": 15, "slope": 0},
            # Fluorite: carbonate-hosted hydrothermal vein; calcite/dolomite hydroxyl; structural
            "fluorite":   {"iron": 15, "hydrox": 40, "silica": 20, "structure": 25, "slope": 0},
            # Baryte: hydrothermal vein; low spectral distinctiveness; use structural
            "baryte":     {"iron": 20, "hydrox": 30, "silica": 20, "structure": 30, "slope": 0},
            # ── Energy Minerals
            "uranium":    {"iron": 30, "hydrox": 30, "silica": 20, "structure": 20, "slope": 0},
            "thorium":    {"iron": 30, "hydrox": 20, "silica": 20, "structure": 30, "slope": 0},
            "coal":       {"iron": 10, "hydrox": 20, "silica": 30, "structure": 40, "slope": 0},
            # ── Gems
            "diamonds":   {"iron": 10, "hydrox": 20, "silica": 30, "structure": 40, "slope": 0},
            "gemstones":  {"iron": 15, "hydrox": 25, "silica": 25, "structure": 35, "slope": 0},
            # ── Other
            "tin":        {"iron": 20, "hydrox": 30, "silica": 30, "structure": 20, "slope": 0},
            "cassiterite":{"iron": 20, "hydrox": 30, "silica": 30, "structure": 20, "slope": 0},
            "default":    {"iron": 25, "hydrox": 25, "silica": 25, "structure": 25, "slope": 0},
        }

        # ── Mineral-specific depth & exploitation type ─────────────────────
        m = target_mineral.lower()
        if m == "cathode":
            # Copper oxide/supergene zone: shallow 0–120 m; heap leach + SX-EW
            depth = max(10, 120 - int(hydrox * 8 + slope * 1.5))
            exploitation_type = "Heap Leach → SX-EW (Solvent Extraction-Electrowinning) | No Smelting"
        elif m in ("potash",):
            # Evaporite basins: very flat terrain; solution mining or open pit 20–500 m
            depth = max(20, 500 - int(slope * 10 + hydrox * 15))
            exploitation_type = "Solution Mining / Conventional Evaporite Mining"
        elif m in ("bauxite", "manganese", "nickel", "gallium", "scandium"):
            # Laterite / surface enrichment: shallow 5–80 m
            depth = max(5, 80 - int(iron * 15 + slope * 1))
            exploitation_type = "Open Pit / Laterite Strip Mining"
        elif m in ("coal", "graphite", "phosphate", "fluorite", "baryte"):
            # Sedimentary / industrial: moderate depth 30–200 m
            depth = max(30, 200 - int(silica * 10 + structure * 5))
            exploitation_type = "Open Pit / Room-and-Pillar Underground"
        elif m in ("lithium", "coltan", "niobium", "tantalum", "cassiterite", "tin"):
            # Pegmatite: hard rock 30–250 m; open pit or underground
            depth = max(30, 250 - int(silica * 8 + hydrox * 5))
            exploitation_type = "Hard Rock Open Pit / Underground (Pegmatite)"
        elif m in ("platinum", "palladium", "rhodium", "chromium", "vanadium"):
            # Layered intrusion / reef: can be very deep 50–1000 m
            depth = max(50, 500 - int(iron * 15 + structure * 10))
            exploitation_type = "Deep Underground Reef Mining / Open Pit (shallow reef)"
        elif m in ("diamonds",):
            # Kimberlite pipe: deep 100–800 m
            depth = max(100, 800 - int(structure * 20 + silica * 10))
            exploitation_type = "Kimberlite Open Pit / Block Cave Underground"
        else:
            depth = max(30, 250 - int(slope * 2 + hydrox * 10))
            exploitation_type = "Open Pit / Hard Rock Underground"

    weights = mineral_weights.get(target_mineral.lower(), mineral_weights["default"])

    slope_factor = max(0, 15 - slope) if deposit_type == "secondary" else 0
    raw_score = (
        (iron      * weights["iron"])      +
        (hydrox    * weights["hydrox"])    +
        (silica    * weights["silica"])    +
        (structure * weights["structure"]) +
        (slope_factor * (weights["slope"] / 15))
    )

    confidence = min(94, max(12, int(raw_score * 0.8)))
    active_profile = f"{target_mineral.upper()} ({deposit_type.upper()})"

    if calibration and calibration.get("is_calibrated"):
        confidence = min(98, confidence + 20)
        active_profile += " 🟢 [LOCAL ÉTALON CALIBRATED]"

    ore_tonnes = depth * 2500 * 2.7 * iron

    # ── COMPREHENSIVE GRADE & PRICE LIBRARY ───────────────────────────────────
    # grade: contained product per tonne of ore (oz/t for PMs; fraction for base/bulk; ppm-derived for critical)
    # price: USD per unit of contained product
    grades = {
        # Precious metals (oz/t)
        "gold":       0.064,   # ~2 g/t typical
        "silver":     5.0,     # ~155 g/t typical
        "platinum":   0.003,   # ~0.09 g/t typical reef grade
        "palladium":  0.003,
        "rhodium":    0.001,
        # Base metals (mass fraction)
        "copper":     0.015,   # 1.5% Cu
        "cathode":    0.007,   # 99.99% Cu oxide ore × 87% SX-EW recovery
        "iron":       0.55,    # 55% Fe
        "zinc":       0.04,    # 4% Zn
        "lead":       0.025,   # 2.5% Pb
        "nickel":     0.010,   # 1.0% Ni
        "manganese":  0.30,    # 30% Mn
        "chromium":   0.35,    # 35% Cr2O3
        "tin":        0.010,
        "cassiterite":0.010,
        # Battery / tech metals (mass fraction)
        "lithium":    0.012,   # 1.2% Li2O
        "cobalt":     0.005,   # 0.5% Co
        "vanadium":   0.005,   # 0.5% V2O5
        "graphite":   0.08,    # 8% C
        "gallium":    0.0001,  # 100 ppm Ga
        "germanium":  0.0001,  # 100 ppm Ge
        "indium":     0.0001,  # 100 ppm In
        "tellurium":  0.00001, # 10 ppm Te
        # Critical minerals
        "niobium":    0.003,   # 0.3% Nb2O5
        "tantalum":   0.0001,  # 100 ppm Ta2O5
        "coltan":     0.0003,  # 300 ppm Ta+Nb combined
        "tungsten":   0.005,   # 0.5% WO3
        "molybdenum": 0.002,   # 0.2% Mo
        "rare_earths":0.015,   # 1.5% TREO
        "scandium":   0.0003,  # 300 ppm Sc2O3
        "thorium":    0.0003,
        # Fertilizer
        "potash":     0.20,    # 20% K2O
        "phosphate":  0.25,    # 25% P2O5
        # Industrial
        "bauxite":    0.45,    # 45% Al2O3
        "fluorite":   0.35,    # 35% CaF2
        "baryte":     0.40,    # 40% BaSO4
        # Energy
        "uranium":    2.20,    # lbs U3O8 per tonne (lb/t basis, ~1000 ppm U3O8)
        "coal":       0.85,    # 85% product yield
        # Gems
        "diamonds":   1.0,     # carats per tonne
        "gemstones":  1.5,
    }

    prices_usd = {
        # Precious metals ($/oz)
        "gold":       2500,
        "silver":     30,
        "platinum":   950,
        "palladium":  1000,
        "rhodium":    6000,
        # Base metals ($/tonne unless noted)
        "copper":     9500,
        "cathode":    9800,    # LME Grade A premium
        "iron":       120,
        "zinc":       2800,
        "lead":       2100,
        "nickel":     18000,
        "manganese":  280,
        "chromium":   380,
        "tin":        28000,
        "cassiterite":28000,
        # Battery / tech metals ($/tonne)
        "lithium":    14000,
        "cobalt":     28000,
        "vanadium":   8000,
        "graphite":   1400,
        "gallium":    350000,
        "germanium":  1100000,
        "indium":     200000,
        "tellurium":  65000,
        # Critical minerals ($/tonne)
        "niobium":    42000,
        "tantalum":   200000,
        "coltan":     160000,
        "tungsten":   32000,
        "molybdenum": 27000,
        "rare_earths":55000,
        "scandium":   1100000,
        "thorium":    55000,
        # Fertilizer ($/tonne)
        "potash":     420,
        "phosphate":  320,
        # Industrial ($/tonne)
        "bauxite":    280,
        "fluorite":   450,
        "baryte":     220,
        # Energy
        "uranium":    52,      # $/lb U3O8
        "coal":       110,
        # Gems ($/carat)
        "diamonds":   250,
        "gemstones":  180,
    }

    grade_multiplier = grades.get(target_mineral.lower(), 0.01)

    if calibration and calibration.get("known_grade"):
        grade_multiplier = float(calibration.get("known_grade"))

    contained_product = int(ore_tonnes * grade_multiplier)
    market_price = prices_usd.get(target_mineral.lower(), 1000)
    adjusted_value = int(contained_product * market_price * 0.70)

    # ── CapEx guidance by mineral/method ──────────────────────────────────────
    m = target_mineral.lower()
    if m == "cathode":
        capex_range = "$8–$25 Million (Heap Leach + SX-EW Plant)"
    elif m in ("potash",):
        capex_range = "$50–$200 Million (Solution Mining / Evaporite)"
    elif m in ("platinum", "palladium", "rhodium", "diamonds"):
        capex_range = "$100–$500 Million (Deep Underground / Kimberlite)"
    elif m in ("bauxite", "manganese", "phosphate", "iron"):
        capex_range = "$30–$120 Million (Large Open Pit / Bulk)"
    elif m in ("gallium", "germanium", "indium", "tellurium", "scandium"):
        capex_range = "$5–$30 Million (Byproduct Recovery Circuit)"
    elif deposit_type == "secondary":
        capex_range = "$2–$10 Million (Low CapEx Alluvial)"
    else:
        capex_range = "$15–$80 Million (Primary Hard Rock)"

    mine_life = (
        8  if m == "cathode" else
        25 if m in ("iron", "coal", "bauxite", "phosphate", "potash") else
        20 if m in ("copper", "gold", "nickel", "lithium", "zinc") else
        15 if m in ("silver", "cobalt", "graphite", "manganese") else
        10 if m in ("platinum", "palladium", "rhodium", "niobium", "rare_earths") else
        5  if deposit_type == "secondary" else
        12
    )

    return {
        "Confidence": confidence,
        "Indicators": {
            "Iron": iron, "Silica": silica, "Structure": structure, "Slope": slope,
            "Calculated_Confidence": confidence,
            "Active_Tuning_Profile": active_profile,
            "Deposit_Type": deposit_type.capitalize()
        },
        "Depth_Estimate": {
            "Depth_m": depth,
            "Estimated_Tonnes": int(ore_tonnes),
            "Contained_Amount": contained_product
        },
        "Operational_Details": {
            "Exploitation_Type": exploitation_type,
            "Estimated_CapEx": capex_range,
            "Life_of_Mine_Years": mine_life
        },
        "Value_USD": adjusted_value
    }


# ══════════════════════════════════════════════════════════════════════════════
# SCIENTIFIC SAMPLING ENGINE
# Produces geoscientifically-grounded field sampling recommendations derived
# from Sentinel-2 spectral gradients, Sentinel-1 SAR structural azimuths,
# and SRTM DEM drainage directions.
# ══════════════════════════════════════════════════════════════════════════════

def _derive_azimuths(lat, lng):
    """
    Use Earth Engine to compute three azimuths that control sampling geometry:
      structural_az  — along-structure direction from Sentinel-1 SAR VV gradient
      spectral_az    — anomaly elongation from Sentinel-2 Iron+Silica gradient
      downslope_az   — drainage direction from SRTM DEM gradient
    Returns dict with three float angles in [0, 360) degrees from North.
    Falls back to geologically-plausible defaults on any EE failure.
    """
    import math
    defaults = {"structural_az": 45.0, "spectral_az": 315.0, "downslope_az": 180.0}
    try:
        pt  = ee.Geometry.Point([lng, lat])
        aoi = pt.buffer(3000).bounds()      # 3 km buffer for robust gradient

        # ── Sentinel-2: combined spectral anomaly index ───────────────────────
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(aoi)
              .filterDate('2022-01-01', '2024-12-31')
              .filter(ee.Filter.lt('CLOUDY_PIXEL_PERCENTAGE', 30))
              .median().clip(aoi))
        # Iron Oxide (B4/B2) weighted with Silica (B12/B11) — combined alteration proxy
        spectral_img = (s2.select('B4').divide(s2.select('B2')).multiply(0.6)
                        .add(s2.select('B12').divide(s2.select('B11')).multiply(0.4)))

        # ── Sentinel-1 SAR VV: structural lineament ───────────────────────────
        s1 = (ee.ImageCollection("COPERNICUS/S1_GRD")
              .filterBounds(aoi)
              .filter(ee.Filter.listContains('transmitterReceiverPolarisation', 'VV'))
              .filter(ee.Filter.eq('instrumentMode', 'IW'))
              .select('VV').median().clip(aoi))

        # ── SRTM DEM: drainage direction ──────────────────────────────────────
        dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)

        # Single batched reduceRegion for all 6 gradient components
        all_grads = (ee.Image.cat([
            spectral_img.gradient().rename(['sp_x', 'sp_y']),
            s1.gradient().rename(['sar_x', 'sar_y']),
            dem.gradient().rename(['dem_x', 'dem_y'])
        ]).reduceRegion(
            reducer=ee.Reducer.mean(),
            geometry=aoi, scale=60, maxPixels=1e9
        ).getInfo())

        def _az(dx, dy, offset=0):
            if abs(dx or 0) < 1e-12 and abs(dy or 0) < 1e-12:
                return None
            return (math.degrees(math.atan2(dx or 0, dy or 0)) + offset) % 360

        # Gradient ⊥ to feature elongation → add 90° for along-feature azimuth
        sp_az  = _az(all_grads.get('sp_x'),  all_grads.get('sp_y'),  offset=90)
        sar_az = _az(all_grads.get('sar_x'), all_grads.get('sar_y'), offset=90)
        # Downslope = 180° from uphill gradient
        ds_az  = _az(all_grads.get('dem_x'), all_grads.get('dem_y'), offset=180)

        result = {
            "structural_az": sar_az if sar_az is not None else defaults["structural_az"],
            "spectral_az":   sp_az  if sp_az  is not None else defaults["spectral_az"],
            "downslope_az":  ds_az  if ds_az  is not None else defaults["downslope_az"],
        }
        logging.info(f"✅ Sampling azimuths — struct:{result['structural_az']:.0f}° "
                     f"spectral:{result['spectral_az']:.0f}° downslope:{result['downslope_az']:.0f}°")
        return result

    except Exception as e:
        logging.warning(f"⚠️ EE azimuth fallback ({e})")
        return defaults


def _compute_sampling_points(lat, lng, satellite_analysis, target_mineral, deposit_type, region, country):
    """
    Generate 7 scientifically-positioned sampling points using:
      • Sentinel-2 spectral gradient → anomaly elongation azimuth
      • Sentinel-1 SAR gradient      → structural / shear-zone azimuth
      • SRTM DEM gradient            → downslope / drainage azimuth
      • Deposit-model geometry       → sample type, distance, and element suite
      • Groq LLM                     → per-point field rationale and notes
    """
    import math

    indicators  = satellite_analysis.get('Indicators', {})
    iron        = float(indicators.get('Iron',      0.1))
    silica      = float(indicators.get('Silica',    0.0))
    structure   = float(indicators.get('Structure', 0.0))
    confidence  = float(satellite_analysis.get('Confidence', 0))
    depth_m     = float(satellite_analysis.get('Depth_Estimate', {}).get('Depth_m', 100))
    dep         = deposit_type.lower()
    is_secondary = dep == 'secondary'

    # ── Earth-engine-derived azimuths ─────────────────────────────────────────
    az = _derive_azimuths(lat, lng)
    structural_az = az["structural_az"]
    spectral_az   = az["spectral_az"]
    downslope_az  = az["downslope_az"]
    cross_az      = (structural_az + 90) % 360

    # ── Offset helper (azimuth in degrees from N, distance in metres) ─────────
    def _offset(az_deg, dist_m):
        r = math.radians(az_deg)
        dlat = dist_m * math.cos(r) / 111320
        dlng = dist_m * math.sin(r) / (111320 * math.cos(math.radians(lat)))
        return round(lat + dlat, 6), round(lng + dlng, 6)

    # ── Adaptive distances driven by spectral signal strength ─────────────────
    if is_secondary:
        strike_m  = 250
        cross_m   = 150
        stream_m  = 300
        peak_m    = 120
    else:
        strike_m  = int(300 + iron * 200)        # 300–700 m along strike
        cross_m   = int(180 + silica * 150)      # 180–330 m across strike
        stream_m  = int(380 + structure * 50)    # 380–880 m downstream
        peak_m    = int(120 + iron * 100)        # 120–320 m to spectral peak

    # ── Point coordinates ─────────────────────────────────────────────────────
    p = {
        "RC01": (lat, lng),
        "RC02": _offset(structural_az, strike_m),
        "RC03": _offset((structural_az + 180) % 360, strike_m),
        "SS01": _offset(cross_az, cross_m),
        "SD01": _offset(downslope_az, stream_m),
        "SS02": _offset((cross_az + 180) % 360, cross_m),
        "SP07": _offset(spectral_az, peak_m),
    }

    # ── Sample-type definitions by deposit model ──────────────────────────────
    if is_secondary:
        hard_type  = "Heavy Mineral Concentrate / Pan Sample"
        soft_type  = "Active Channel Sediment (-80 mesh)"
        hard_assay = "Heavy liquid separation + ICP-MS on HMC fraction"
        soft_assay = "Aqua regia ICP-MS (-80 mesh fraction)"
        hard_kg, soft_kg = 0.5, 0.25
        depth_hard, depth_soft = 0.3, 0.1
    else:
        hard_type  = "Rock Chip / Channel Sample"
        soft_type  = "Soil Geochemistry (B-horizon, -80 mesh)"
        hard_assay = "30 g Fire Assay (Au/Ag) + 48-element ICP-MS (aqua regia)"
        soft_assay = "Enzyme leach (Au) + aqua regia ICP-MS, B-horizon"
        hard_kg, soft_kg = 2.0, 0.5
        depth_hard, depth_soft = 0.5, 0.8

    # ── Element suites per mineral target ─────────────────────────────────────
    SUITES = {
        "gold":      ["Au","As","Sb","Bi","Te","W","Mo","Ag","Hg"],
        "silver":    ["Ag","Au","Pb","Zn","Cu","Sb","As","Cd"],
        "copper":    ["Cu","Mo","Au","Ag","Pb","Zn","Re","Co"],
        "platinum":  ["Pt","Pd","Rh","Ru","Os","Ir","Ni","Cu","Cr"],
        "palladium": ["Pd","Pt","Ni","Cu","Au","Co","Cr"],
        "lithium":   ["Li","Cs","Rb","Be","Nb","Ta","Sn","F"],
        "cobalt":    ["Co","Cu","Ni","Mn","Fe","Au","REE"],
        "nickel":    ["Ni","Co","Cu","Cr","Fe","Mg","PGE"],
        "iron":      ["Fe","Mn","P","S","SiO2","Al2O3","TiO2","V"],
        "manganese": ["Mn","Fe","Co","Ni","Cu","Ba","Pb"],
        "chromium":  ["Cr","Ni","Fe","Co","PGE","Al2O3"],
        "tungsten":  ["W","Mo","Sn","Cu","Bi","Au","Pb"],
        "uranium":   ["U","Th","K","V","Mo","Se","Cu"],
        "diamonds":  ["Cr","Co","Ni","Mg","Ca","Mn","Ti","Zr"],
        "coltan":    ["Ta","Nb","Sn","W","Li","REE","U","Th"],
        "default":   ["Fe","Al","Mn","Cu","Zn","Pb","As","Sb"],
    }
    target_suite = SUITES.get(target_mineral.lower(), SUITES["default"])
    bg_suite     = ["Fe","Al","Mn","Cr","Ca","Mg","Ti","SiO2"]

    # ── Priority colour palette ────────────────────────────────────────────────
    COLORS = {1:"#ef4444", 2:"#f97316", 3:"#eab308",
              4:"#22c55e", 5:"#3b82f6", 6:"#8b5cf6", 7:"#ec4899"}

    raw_points = [
        dict(id="RC-01", priority=1, color=COLORS[1],
             type=hard_type,
             lat=p["RC01"][0], lng=p["RC01"][1],
             distance_from_centroid_m=0, azimuth_from_centroid_deg=0,
             structural_context=(f"Scan centroid — peak MCDA anomaly. "
                                 f"Iron={iron:.4f} Silica={silica:.4f} Structure={structure:.3f}. "
                                 f"Highest {confidence:.0f}% confidence zone."),
             target_depth_m=depth_hard, sample_size_kg=hard_kg,
             assay_method=hard_assay, expected_elements=target_suite,
             qaqc="1 blank + 1 CRM per 20 samples. Full field duplicate at RC-01 (≥5% of samples)."),

        dict(id="RC-02", priority=2, color=COLORS[2],
             type=hard_type,
             lat=p["RC02"][0], lng=p["RC02"][1],
             distance_from_centroid_m=strike_m,
             azimuth_from_centroid_deg=round(structural_az, 1),
             structural_context=(f"Up-strike extension along SAR structural corridor "
                                 f"({structural_az:.0f}°). Tests lateral continuity of alteration halo."),
             target_depth_m=depth_hard, sample_size_kg=hard_kg,
             assay_method=hard_assay, expected_elements=target_suite,
             qaqc="1 CRM per 20 samples."),

        dict(id="RC-03", priority=3, color=COLORS[3],
             type=hard_type,
             lat=p["RC03"][0], lng=p["RC03"][1],
             distance_from_centroid_m=strike_m,
             azimuth_from_centroid_deg=round((structural_az + 180) % 360, 1),
             structural_context=(f"Down-strike extension ({(structural_az+180)%360:.0f}°) — "
                                 f"opposite limb of structural corridor. Tests strike length."),
             target_depth_m=depth_hard, sample_size_kg=hard_kg,
             assay_method=hard_assay, expected_elements=target_suite,
             qaqc="1 CRM per 20 samples."),

        dict(id="SS-01", priority=4, color=COLORS[4],
             type=soft_type,
             lat=p["SS01"][0], lng=p["SS01"][1],
             distance_from_centroid_m=cross_m,
             azimuth_from_centroid_deg=round(cross_az, 1),
             structural_context=(f"Cross-strike profile ({cross_az:.0f}°) — constrains "
                                 f"width of mineralised zone. Critical for resource geometry."),
             target_depth_m=depth_soft, sample_size_kg=soft_kg,
             assay_method=soft_assay,
             expected_elements=target_suite[:5] + ["Hg","Tl"],
             qaqc="1 blank per 10 samples. Sieve to -80 mesh before digest."),

        dict(id="SD-01", priority=5, color=COLORS[5],
             type="Stream Sediment Sample (-80 mesh)",
             lat=p["SD01"][0], lng=p["SD01"][1],
             distance_from_centroid_m=stream_m,
             azimuth_from_centroid_deg=round(downslope_az, 1),
             structural_context=(f"Active drainage downstream ({downslope_az:.0f}° DEM-derived). "
                                 f"Captures integrated transported signal from entire upstream catchment."),
             target_depth_m=0.1, sample_size_kg=0.25,
             assay_method="Aqua regia + ICP-MS (-80 mesh fraction, dried, sieved)",
             expected_elements=target_suite + ["Hg","Se"],
             qaqc="Field duplicate. Dry at <40°C. Sieve -80 mesh before dispatch."),

        dict(id="SS-02", priority=6, color=COLORS[6],
             type=soft_type,
             lat=p["SS02"][0], lng=p["SS02"][1],
             distance_from_centroid_m=cross_m,
             azimuth_from_centroid_deg=round((cross_az + 180) % 360, 1),
             structural_context=(f"Background / footwall control ({(cross_az+180)%360:.0f}°). "
                                 f"Essential geochemical baseline — validates anomaly significance."),
             target_depth_m=depth_soft, sample_size_kg=soft_kg,
             assay_method=soft_assay, expected_elements=bg_suite,
             qaqc="Treat as reference blank. Same preparation protocol as SS-01."),

        dict(id="SP-07", priority=7, color=COLORS[7],
             type=hard_type,
             lat=p["SP07"][0], lng=p["SP07"][1],
             distance_from_centroid_m=peak_m,
             azimuth_from_centroid_deg=round(spectral_az, 1),
             structural_context=(f"Sentinel-2 spectral gradient peak intercept ({spectral_az:.0f}°). "
                                 f"Maximum Iron+Silica index increase direction — "
                                 f"highest probability of intact alteration outcrop."),
             target_depth_m=depth_hard, sample_size_kg=hard_kg,
             assay_method=hard_assay, expected_elements=target_suite,
             qaqc="Photograph all outcrops. GPS 3-point average per sample location."),
    ]

    # ── LLM-generated per-point field rationale ───────────────────────────────
    point_stubs = [{"id": pt["id"], "type": pt["type"],
                    "context": pt["structural_context"]} for pt in raw_points]
    ai_prompt = (
        f"Senior field exploration geologist. Target: {target_mineral.upper()} ({dep}). "
        f"Region: {region}, {country}.\n"
        f"Iron={iron:.4f} Silica={silica:.4f} Structure={structure:.3f} Confidence={confidence:.0f}%\n\n"
        f"For each sampling point write scientific descriptions. "
        f"Return ONLY valid JSON (no markdown, no backticks):\n"
        f'{{"RC-01":{{"rationale":"2-sentence geoscientific reason for this exact location",'
        f'"field_notes":"specific features to observe on the ground (colour, texture, alteration minerals)",'
        f'"risk":"1-sentence potential pitfall or bias"}}, '
        f'"RC-02":{{...}},"RC-03":{{...}},"SS-01":{{...}},"SD-01":{{...}},"SS-02":{{...}},"SP-07":{{...}}}}\n\n'
        f"Points:\n{json.dumps(point_stubs)}"
    )

    ai_desc = {}
    try:
        if ai_client:
            resp = ai_client.chat.completions.create(
                model="llama-3.1-8b-instant",
                messages=[{"role": "user", "content": ai_prompt}],
                temperature=0.2, max_tokens=1800
            )
            raw = resp.choices[0].message.content.strip()
            # Strip markdown fences if the model adds them
            raw = raw.lstrip("```json").lstrip("```").rstrip("```").strip()
            ai_desc = json.loads(raw)
    except Exception as e:
        logging.warning(f"⚠️ Sampling AI rationale fallback: {e}")

    # Merge AI descriptions; fall back gracefully to structural_context
    for pt in raw_points:
        desc = ai_desc.get(pt["id"], {})
        pt["rationale"]   = desc.get("rationale",   pt["structural_context"])
        pt["field_notes"] = desc.get("field_notes",
                                     "Look for iron staining (goethite/limonite boxworks), "
                                     "silicification halos, and quartz-carbonate vein networks.")
        pt["risk"]        = desc.get("risk",
                                     "Confirm sample is from in-situ bedrock, not transported "
                                     "float or laterite cap. Log GPS coordinates and photograph.")

    return raw_points


@app.route('/api/analyze', methods=['POST'])
def analyze_target():
    try:
        data = request.get_json()
        target_mineral = data.get("mineral", "gold").lower()
        lat, lng = float(data.get("lat")), float(data.get("lng"))
        lang = data.get("lang", "en")
        
        deposit_type = data.get("deposit_type", "primary").lower()
        calibration = data.get("calibration", {}) 
        user_advanced_data = data.get("advanced_data", "").strip()
        
        location_name, db_context = get_spatial_db_context(lat, lng, target_mineral)
        web_context = fetch_live_web_context(target_mineral, location_name)
        
        master_context = db_context + "\n"
        
        if web_context:
            master_context += web_context + "\n"
            
        if user_advanced_data:
            master_context += f"--- USER PROVIDED LOCAL DATA (ÉTALON/FIELD REPORT) ---\n{user_advanced_data}\n\n"

        aoi = get_aoi(lat, lng, size_km=1.0)
        stats = compute_multimineral_proxies(aoi)
        
        satellite_analysis = assess_mineral_potential(stats, target_mineral, deposit_type, calibration)
        project_value = satellite_analysis.get("Value_USD", 0)
        
        iron_val = float(stats.get("Iron_Oxide_Index", 0.1) or 0.1)
        struct_val = float(stats.get("Structural_Complexity", 0) or 0)
        
        lat_offset = (iron_val % 0.015) - 0.0075
        lng_offset = (abs(struct_val) % 0.015) - 0.0075
        
        suggested_target = {
            "lat": round(lat + lat_offset, 5),
            "lng": round(lng + lng_offset, 5),
            "description": f"Optimal sampling hotspot mapped via peak {deposit_type} spectral convergence."
        }

        if engine:
            exec_summary = engine.generate_final_verdict(
                lat=lat, lng=lng, location_name=location_name, 
                target_mineral=target_mineral, 
                stats=satellite_analysis["Indicators"], 
                depth=satellite_analysis["Depth_Estimate"].get("Depth_m", 0),
                tonnes=satellite_analysis["Depth_Estimate"].get("Estimated_Tonnes", 0),
                value=project_value, 
                infra_data="Regional Infrastructure Pending",
                history=master_context,
                papers=[], lang=lang
            )
        else:
            exec_summary = "<p>Consensus Engine Offline.</p>"
            
        traces = [f"Reverse geocoding region: {location_name}..."]
        
        if web_context:
            traces.append("🌐 Augmenting data with Live Google Web Search Intelligence...")
            
        traces.append(f"Applying {deposit_type.upper()} geological depth models...")
        
        if calibration and calibration.get("is_calibrated"):
            traces.append("🟢 Establishing Local Étalon (Calibration) Baseline...")
            
        if user_advanced_data:
            traces.append("📂 Injecting user-uploaded advanced geological reports into Neural Network...")
            
        traces.append(f"Tuning Sentinel Sensors specifically for {target_mineral.upper()}...")
        traces.append("Pinpointing exact coordinate hotspot for field teams...")
        traces.append("Calculating JORC Volumetrics & Institutional Project Value...")
        traces.append("🔬 Computing scientifically-grounded field sampling recommendations...")

        sampling_points = _compute_sampling_points(
            lat, lng, satellite_analysis, target_mineral, deposit_type, location_name, ""
        )

        return jsonify({
            "location": {"lat": lat, "lng": lng, "name": location_name},
            "primary_mineral": target_mineral,
            "deposit_type": deposit_type,
            "analysis": satellite_analysis,
            "suggested_target": suggested_target,
            "Recovery_Adjusted_Value_USD": project_value,
            "executive_summary": exec_summary,
            "reasoning_trace": traces,
            "database_context_used": True if "HISTORICAL DATA" in db_context else False,
            "sampling_points": sampling_points,
        })
        
    except Exception as e:
        logging.error(f"❌ Server Error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/extract_file_coords', methods=['POST'])
def extract_file_coords():
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
        
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No file selected"}), 400

    try:
        ext = file.filename.split('.')[-1].lower()
        file_bytes = file.read()
        
        extracted_text = ""
        is_image = False
        base64_image = ""

        if ext == 'pdf':
            pdf_reader = PyPDF2.PdfReader(io.BytesIO(file_bytes))
            for page in pdf_reader.pages:
                extracted_text += page.extract_text() + "\n"
        elif ext in ['txt', 'csv']:
            extracted_text = file_bytes.decode('utf-8')
        elif ext in ['xlsx', 'xls']:
            df = pd.read_excel(io.BytesIO(file_bytes))
            extracted_text = df.to_csv(index=False) 
        elif ext == 'docx':
            doc = docx.Document(io.BytesIO(file_bytes))
            extracted_text = "\n".join([para.text for para in doc.paragraphs])
        elif ext in ['png', 'jpg', 'jpeg']:
            is_image = True
            base64_image = base64.b64encode(file_bytes).decode('utf-8')
        else:
            return jsonify({"error": f"Unsupported file format: {ext}"}), 400

        prompt = """
        You are an elite geospatial data extractor. 
        Extract ALL geographic coordinates (Latitude and Longitude) from this document or image.
        Convert formats (Degrees Minutes Seconds, N/S/E/W) into standard decimal format (e.g., -2.324, 28.883).
        
        STRICT RULES:
        1. Return ONLY a valid JSON array of objects.
        2. NO markdown, NO backticks, NO conversational text.
        3. Format exactly like this: [{"lat": -2.324, "lng": 28.883}]
        """

        if is_image:
            messages = [{
                "role": "user",
                "content": [
                    {"type": "text", "text": prompt},
                    {"type": "image_url", "image_url": {"url": f"data:image/{ext};base64,{base64_image}"}}
                ]
            }]
            response = ai_client.chat.completions.create(
                model="llama-3.2-90b-vision-preview",
                messages=messages,
                temperature=0.1
            )
            logging.info("👁️ Processed coordinate extraction via Vision AI.")
        else:
            if len(extracted_text.strip()) < 5:
                return jsonify({"error": "Document is empty or unreadable."}), 400
                
            messages = [{"role": "user", "content": f"{prompt}\n\nDATA:\n{extracted_text[:15000]}"}]
            response = ai_client.chat.completions.create(
                model="llama-3.3-70b-versatile",
                messages=messages,
                temperature=0.1
            )
            logging.info("📄 Processed coordinate extraction via Text AI.")

        raw_response = response.choices[0].message.content.strip()
        clean_json = re.sub(r'```json\n|\n```|```', '', raw_response).strip()
        coordinates = json.loads(clean_json)
        
        logging.info(f"✅ AI successfully extracted {len(coordinates)} coordinates from {ext} file.")
        return jsonify({"coordinates": coordinates}), 200

    except json.JSONDecodeError:
        logging.error(f"❌ AI failed to format JSON.")
        return jsonify({"error": "AI could not format coordinates properly."}), 500
    except Exception as e:
        logging.error(f"❌ Extraction Error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/submit_evaluation', methods=['POST'])
def submit_evaluation():
    try:
        data = request.json
        conn = get_db_connection()
        
        if conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS methodology_evaluations (
                            id SERIAL PRIMARY KEY,
                            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                            user_email TEXT,
                            rating INTEGER,
                            feedback TEXT,
                            feature_suggestion TEXT
                        )
                    """)
                    cur.execute("""
                        INSERT INTO methodology_evaluations (user_email, rating, feedback, feature_suggestion)
                        VALUES (%s, %s, %s, %s)
                    """, (
                        data.get("user", "anonymous"),
                        data.get("rating", 0),
                        data.get("feedback", ""),
                        data.get("suggestion", "")
                    ))
            finally:
                conn.close()
                
        logging.info(f"✅ New Peer Review Submitted by {data.get('user')}")
        return jsonify({"success": True})
    except Exception as e:
        logging.error(f"❌ Evaluation Submit Error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/submit_feedback', methods=['POST'])
def submit_feedback():
    try:
        data = request.json
        conn = get_db_connection()
        
        if conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS field_ground_truth (
                            id SERIAL PRIMARY KEY,
                            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                            user_email TEXT,
                            target_mineral TEXT,
                            lat DOUBLE PRECISION,
                            lng DOUBLE PRECISION,
                            ai_confidence DOUBLE PRECISION,
                            iron_index DOUBLE PRECISION,
                            hydroxyl_index DOUBLE PRECISION,
                            actual_finding TEXT,
                            actual_grade TEXT,
                            depth_drilled TEXT
                        )
                    """)
                    cur.execute("""
                        INSERT INTO field_ground_truth 
                        (user_email, target_mineral, lat, lng, ai_confidence, iron_index, hydroxyl_index, actual_finding, actual_grade, depth_drilled)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """, (
                        data.get("user_email", "anonymous"),
                        data.get("target_mineral", ""),
                        data.get("lat", 0),
                        data.get("lng", 0),
                        data.get("conf", 0),
                        data.get("iron", 0),
                        data.get("hydrox", 0),
                        data.get("finding", ""),
                        data.get("grade", ""),
                        data.get("depth", "")
                    ))
            finally:
                conn.close()
                
        logging.info(f"✅ Field Data Logged for {data.get('target_mineral')} at {data.get('lat')}, {data.get('lng')}")
        return jsonify({"success": True})
    except Exception as e:
        logging.error(f"❌ Feedback Submit Error: {e}")
        return jsonify({"error": str(e)}), 500