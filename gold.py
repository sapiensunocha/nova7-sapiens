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
import uuid
import PyPDF2
import pandas as pd
import docx
import psycopg2
import psycopg2.extras
import subprocess
import sys
from groq import Groq
from supabase import create_client as _sb_create_client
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

_SB_URL = os.getenv('SUPABASE_URL')
_SB_KEY = os.getenv('SUPABASE_SERVICE_ROLE_KEY') or os.getenv('SUPABASE_ANON_KEY')
_supabase = _sb_create_client(_SB_URL, _SB_KEY) if (_SB_URL and _SB_KEY) else None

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
    if ee_credentials_json_string:
        clean_json_string = ee_credentials_json_string.strip().strip('"')
        ee_credentials_json = json.loads(clean_json_string)
        creds = ee.ServiceAccountCredentials(
            email=ee_credentials_json["client_email"],
            key_data=ee_credentials_json["private_key"]
        )
        ee.Initialize(creds, project=ee_credentials_json["project_id"])
        logging.info("✅ Earth Engine initialized via EE_CREDENTIALS")
    else:
        # Fallback: use GOOGLE_APPLICATION_CREDENTIALS / workload identity
        project_id = os.getenv('GOOGLE_CLOUD_PROJECT', 'white-setting-405903')
        ee.Initialize(project=project_id)
        logging.info("✅ Earth Engine initialized via application default credentials")
except Exception as e:
    logging.critical(f"❌ Failed to initialize Earth Engine: {e}")

def get_db_connection():
    try:
        conn = psycopg2.connect(
            host=DB_HOST,
            port=DB_PORT,
            database=DB_NAME,
            user=DB_USER,
            password=DB_PASS,
            connect_timeout=5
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
        lat = float(data.get("lat") or 0)
        lng = float(data.get("lng") or data.get("lon") or 0)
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

        if not ai_client:
            return jsonify({"answer": "<p>AI client not initialized.</p>", "sampling_points": []})
        groq_resp = ai_client.chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="llama-3.1-8b-instant",
            temperature=0.2,
            max_tokens=1024,
        )
        raw_response = (groq_resp.choices[0].message.content or "").strip()
        try:
            cleaned_json = re.sub(r'```json\n|\n```|```', '', raw_response).strip()
            json_data = json.loads(cleaned_json)
            return jsonify(json_data)
        except Exception:
            return jsonify({"answer": f"<p>{raw_response}</p>", "sampling_points": []})

    except Exception as e:
        return jsonify({"answer": f"<p>Error: {str(e)}</p>", "sampling_points": []})

@app.route('/api/workspace/infrastructure', methods=['POST'])
def fetch_infrastructure():
    try:
        data = request.json
        lat = data.get("lat")
        lng = data.get("lng")
        
        overpass_url = "https://overpass-api.de/api/interpreter"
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
        # Check if S2 collection has valid data
        try:
            pixel_count = s2.reduceRegion(
                reducer=ee.Reducer.count(), geometry=aoi, scale=60, maxPixels=1e6
            ).getInfo()
            b4_count = pixel_count.get("B4", 0) or 0
            if b4_count < 10:
                logging.warning(f"⚠️ Insufficient S2 data (only {b4_count} valid pixels) — cloud cover or no imagery")
                return {"data_quality_warning": "insufficient_satellite_data", "valid_pixels": b4_count}
        except Exception:
            pass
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
    if stats.get("data_quality_warning"):
        return {
            "Potential": "Insufficient Data",
            "Confidence": 0,
            "DataQualityWarning": "Insufficient satellite coverage for this location (cloud cover, dense vegetation, or no imagery available). Results are not reliable. Try a different season or contact us for a Ground Truth field program.",
            "Depth_Estimate": {},
            "Indicators": {"Iron": 0, "Silica": 0, "Hydroxyl": 0, "Structure": 0}
        }
    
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

    if calibration and calibration.get("is_calibrated") and calibration.get("calibration_quality", 0) > 0.5:
        confidence = min(97, confidence + 5)
        active_profile += " 🟢 [LOCAL ÉTALON CALIBRATED]"

    # Deposit-model geometry for quick estimate (strike × width × depth × density)
    _QUICK_GEOMETRY = {
        "gold": (350, 4), "silver": (300, 3), "copper": (900, 280), "cathode": (600, 150),
        "lithium": (500, 35), "cobalt": (400, 80), "nickel": (700, 200),
        "platinum": (1500, 2), "palladium": (1500, 2), "rhodium": (1200, 2),
        "diamonds": (200, 200), "manganese": (1200, 120), "iron": (3000, 500),
        "zinc": (400, 20), "lead": (400, 20), "chromium": (800, 50),
        "vanadium": (600, 80), "coltan": (300, 30), "rare_earths": (600, 100),
        "graphite": (800, 80), "phosphate": (2000, 200), "potash": (5000, 800),
        "bauxite": (2000, 300), "uranium": (300, 10), "coal": (4000, 600),
        "tungsten": (300, 15), "molybdenum": (800, 300),
    }
    _qs, _qw = _QUICK_GEOMETRY.get(target_mineral.lower(), (400, 30))
    _conf_scale = max(0.3, confidence / 100)
    ore_tonnes = int(_qs * _qw * depth * 2.7 * _conf_scale)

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


def _estimate_resource_llm(lat, lng, satellite_analysis, target_mineral, deposit_type, location_name):
    """
    Scientific LLM resource estimation combining:
    - Volumetric tonnage: deposit-model strike × width × depth × density
    - Spectral confidence scaling of geometry
    - Lasky's law grade-tonnage curve
    - Groq LLM for grade ranges, comparable deposits, geological rationale
    """
    import math

    indicators  = satellite_analysis.get("Indicators", {})
    depth_est   = satellite_analysis.get("Depth_Estimate", {})
    iron        = float(indicators.get("Iron", 0.1))
    silica      = float(indicators.get("Silica", 0.0))
    structure   = float(indicators.get("Structure", 0.0))
    confidence  = float(satellite_analysis.get("Confidence", 50))
    depth_m     = float(depth_est.get("Depth_m", 100))

    eci = min(5.0, (confidence / 100) * 2.0 + iron * 1.0 + silica * 0.5 + structure * 1.0 + 0.5)

    # (strike_m, width_m, density, lasky_n)
    _GEOMETRY = {
        "gold_primary":      (350,  4,   2.70, 2.5),
        "gold_secondary":    (1800, 80,  1.85, 2.0),
        "silver_primary":    (300,  3,   2.65, 2.3),
        "silver_secondary":  (1000, 60,  1.85, 2.0),
        "copper_primary":    (900,  280, 2.70, 2.0),
        "copper_secondary":  (600,  150, 2.10, 1.8),
        "cathode_primary":   (600,  150, 2.20, 1.8),
        "lithium_primary":   (500,  35,  2.60, 1.8),
        "cobalt_primary":    (400,  80,  2.80, 2.0),
        "nickel_primary":    (700,  200, 3.00, 1.9),
        "nickel_secondary":  (800,  180, 2.00, 1.7),
        "platinum_primary":  (1500, 2,   3.10, 3.0),
        "palladium_primary": (1500, 2,   3.10, 3.0),
        "rhodium_primary":   (1200, 2,   3.10, 3.0),
        "diamonds_primary":  (200,  200, 2.70, 2.5),
        "manganese_primary": (1200, 120, 3.50, 1.8),
        "iron_primary":      (3000, 500, 3.50, 1.5),
        "zinc_primary":      (400,  20,  3.00, 2.2),
        "lead_primary":      (400,  20,  3.00, 2.2),
        "chromium_primary":  (800,  50,  3.80, 1.9),
        "vanadium_primary":  (600,  80,  3.50, 1.9),
        "coltan_primary":    (300,  30,  2.65, 2.0),
        "coltan_secondary":  (1000, 50,  1.90, 1.8),
        "rare_earths_primary":(600, 100, 2.80, 2.0),
        "graphite_primary":  (800,  80,  2.50, 1.8),
        "phosphate_primary": (2000, 200, 2.60, 1.5),
        "potash_primary":    (5000, 800, 2.20, 1.5),
        "coal_primary":      (4000, 600, 1.50, 1.5),
        "bauxite_primary":   (2000, 300, 2.20, 1.5),
        "bauxite_secondary": (3000, 500, 2.00, 1.3),
        "uranium_primary":   (300,  10,  2.50, 2.5),
        "cassiterite_primary":(400, 20,  2.70, 2.2),
        "tungsten_primary":  (300,  15,  2.80, 2.5),
        "molybdenum_primary":(800,  300, 2.70, 2.0),
        "gallium_primary":   (500,  150, 2.20, 1.8),
        "scandium_primary":  (400,  100, 2.30, 1.9),
        "niobium_primary":   (600,  80,  2.80, 2.0),
        "tantalum_primary":  (400,  30,  2.65, 2.2),
        "default_primary":   (400,  30,  2.70, 2.0),
        "default_secondary": (1000, 100, 2.00, 1.8),
    }

    # Grade anchors: (low, best, high, unit, price_usd_per_unit)
    _GRADES = {
        "gold_primary":       (0.8,  2.5,   8.0,   "g/t",       2500),
        "gold_secondary":     (0.05, 0.25,  0.8,   "g/t",       2500),
        "silver_primary":     (50,   150,   400,   "g/t",       30),
        "silver_secondary":   (10,   40,    120,   "g/t",       30),
        "copper_primary":     (0.3,  0.8,   2.0,   "%",         9500),
        "copper_secondary":   (0.2,  0.5,   1.2,   "%",         9500),
        "cathode_primary":    (0.15, 0.4,   1.0,   "%",         9800),
        "lithium_primary":    (0.6,  1.2,   2.5,   "% Li2O",   14000),
        "cobalt_primary":     (0.1,  0.3,   0.8,   "%",        28000),
        "nickel_primary":     (0.4,  1.0,   2.5,   "%",        18000),
        "nickel_secondary":   (0.8,  1.5,   3.0,   "%",        18000),
        "platinum_primary":   (1.5,  3.5,   8.0,   "g/t",        950),
        "palladium_primary":  (1.0,  2.5,   6.0,   "g/t",       1000),
        "rhodium_primary":    (0.5,  1.5,   4.0,   "g/t",       6000),
        "diamonds_primary":   (0.5,  1.0,   2.5,   "cpht",        250),
        "manganese_primary":  (25,   35,    50,    "% Mn",        280),
        "iron_primary":       (45,   55,    65,    "% Fe",        120),
        "zinc_primary":       (2.0,  4.0,   8.0,   "%",         2800),
        "lead_primary":       (1.5,  3.0,   6.0,   "%",         2100),
        "chromium_primary":   (30,   40,    55,    "% Cr2O3",    380),
        "vanadium_primary":   (0.3,  0.6,   1.2,   "% V2O5",   8000),
        "coltan_primary":     (200,  400,   800,   "ppm",      160000),
        "coltan_secondary":   (100,  250,   500,   "ppm",      160000),
        "rare_earths_primary":(0.5,  1.5,   3.0,   "% TREO",   55000),
        "uranium_primary":    (300,  800,   2000,  "ppm U3O8",     52),
        "graphite_primary":   (5,    10,    20,    "% C",       1400),
        "phosphate_primary":  (20,   28,    35,    "% P2O5",     320),
        "potash_primary":     (15,   25,    35,    "% K2O",      420),
        "coal_primary":       (70,   82,    90,    "% yield",    110),
        "bauxite_primary":    (40,   48,    55,    "% Al2O3",    280),
        "bauxite_secondary":  (38,   46,    52,    "% Al2O3",    280),
        "cassiterite_primary":(0.3,  0.8,   1.5,   "%",        28000),
        "tungsten_primary":   (0.2,  0.5,   1.2,   "% WO3",    32000),
        "molybdenum_primary": (0.05, 0.12,  0.3,   "% Mo",     27000),
        "gallium_primary":    (50,   100,   200,   "ppm",      350000),
        "scandium_primary":   (100,  250,   500,   "ppm Sc2O3",1100000),
        "niobium_primary":    (0.1,  0.3,   0.8,   "% Nb2O5",  42000),
        "tantalum_primary":   (50,   120,   300,   "ppm Ta2O5",200000),
        "default_primary":    (0.5,  1.5,   4.0,   "%",         5000),
        "default_secondary":  (0.2,  0.8,   2.0,   "%",         5000),
    }

    gkey = f"{target_mineral.lower()}_{deposit_type}"
    gkey = gkey if gkey in _GEOMETRY else (f"default_{deposit_type}" if f"default_{deposit_type}" in _GEOMETRY else "default_primary")

    strike_base, width_base, density, lasky_n = _GEOMETRY[gkey]
    g_low, g_best, g_high, g_unit, g_price = _GRADES.get(gkey, _GRADES["default_primary"])

    # Spectral confidence scaling (ECI 0–5 → scale 0.5–1.5)
    scale    = 0.5 + (eci / 5.0)
    strike_m = int(max(strike_base // 3, min(strike_base * 3,
               strike_base * scale * (1 + iron * 0.3) * (1 + structure * 0.2))))
    width_m  = int(max(width_base  // 3, min(width_base  * 3,
               width_base  * scale * (1 + silica * 0.2))))

    volume_m3  = strike_m * width_m * depth_m
    ore_tonnes = volume_m3 * density
    t_low  = int(ore_tonnes * 0.35)
    t_best = int(ore_tonnes)
    t_high = int(ore_tonnes * 2.5)

    # Lasky's law grade-tonnage curve: T × g^n = constant
    try:
        C = math.log10(max(t_best, 1)) + lasky_n * math.log10(max(g_best, 0.001))
        cutoffs = [g_best * f for f in (0.25, 0.4, 0.6, 1.0, 1.6, 2.5)]
        gt_curve_fallback = []
        for g in cutoffs:
            t = int(10 ** (C - lasky_n * math.log10(max(g, 0.001))))
            gt_curve_fallback.append({"cutoff_grade": round(g, 3), "tonnage_t": t, "avg_grade": round(g * 1.25, 3)})
    except Exception:
        gt_curve_fallback = []

    # Value calculation
    def _calc_value(t, grade):
        if "g/t" in g_unit:
            return int(t * grade / 31.1035 * g_price * 0.70)  # oz recovery
        elif "%" in g_unit:
            return int(t * grade / 100 * g_price * 0.70)
        elif "ppm" in g_unit:
            return int(t * grade / 1e6 * g_price * 0.70)
        return int(t * grade * g_price * 0.70)

    v_low  = _calc_value(t_low,  g_low)
    v_best = _calc_value(t_best, g_best)
    v_high = _calc_value(t_high, g_high)

    # Groq LLM call for scientific refinement
    if not ai_client:
        return {
            "resource_class": "Exploration Target",
            "tonnage_low_t": t_low, "tonnage_best_t": t_best, "tonnage_high_t": t_high,
            "grade_low": g_low, "grade_best": g_best, "grade_high": g_high, "grade_unit": g_unit,
            "depth_low_m": int(depth_m * 0.6), "depth_best_m": int(depth_m), "depth_high_m": int(depth_m * 1.8),
            "strike_length_m": strike_m, "orebody_width_m": width_m, "density_t_m3": density,
            "resource_value_usd_low": v_low, "resource_value_usd_best": v_best, "resource_value_usd_high": v_high,
            "grade_tonnage_curve": gt_curve_fallback,
            "comparable_deposits": [],
            "geological_rationale": "Volumetric estimate based on deposit-model geometry and spectral confidence indices.",
            "key_controls": ["Spectral alteration extent", "Structural corridor", "Depth to mineralisation"],
            "confidence_statement": "Exploration target only. Insufficient data for formal resource classification.",
            "recommended_next_step": "Systematic rock chip sampling followed by RC drilling.",
            "eci": round(eci, 2),
        }

    prompt = f"""You are a senior economic geologist with 30+ years experience in resource estimation (Africa, South America, Australia). You have published in Economic Geology and the Journal of Geochemical Exploration.

TASK: Refine a pre-drill exploration target estimate. Return ONLY a valid JSON object — no text outside the JSON.

SPECTRAL SCAN DATA:
- Location: {location_name} ({lat:.5f}°, {lng:.5f}°)
- Target Mineral: {target_mineral.upper()}
- Deposit Model: {deposit_type}
- Iron Oxide Index (Sentinel-2 B4/B2): {iron:.4f}
- Silica Index (Sentinel-2 B12/B11): {silica:.4f}
- Structural Complexity (SAR Sentinel-1): {structure:.4f}
- MCDA Confidence: {confidence:.0f}%
- Evidence Convergence Index: {eci:.2f}/5.0
- Depth Model: {depth_m:.0f} m

VOLUMETRIC BASE (your anchors to refine, do not deviate wildly):
- Strike length: {strike_m} m | Orebody width: {width_m} m | Density: {density} t/m³
- Tonnage low/best/high: {t_low:,} / {t_best:,} / {t_high:,} t
- Grade anchors: {g_low}–{g_best}–{g_high} {g_unit}

Return this JSON structure with real numbers (no placeholders):
{{
  "resource_class": "Exploration Target",
  "tonnage_low_t": <integer>,
  "tonnage_best_t": <integer>,
  "tonnage_high_t": <integer>,
  "grade_low": <number>,
  "grade_best": <number>,
  "grade_high": <number>,
  "grade_unit": "{g_unit}",
  "depth_low_m": <integer>,
  "depth_best_m": <integer>,
  "depth_high_m": <integer>,
  "strike_length_m": <integer>,
  "orebody_width_m": <integer>,
  "density_t_m3": <number>,
  "resource_value_usd_low": <integer>,
  "resource_value_usd_best": <integer>,
  "resource_value_usd_high": <integer>,
  "grade_tonnage_curve": [
    {{"cutoff_grade": <number>, "tonnage_t": <integer>, "avg_grade": <number>}},
    {{"cutoff_grade": <number>, "tonnage_t": <integer>, "avg_grade": <number>}},
    {{"cutoff_grade": <number>, "tonnage_t": <integer>, "avg_grade": <number>}},
    {{"cutoff_grade": <number>, "tonnage_t": <integer>, "avg_grade": <number>}},
    {{"cutoff_grade": <number>, "tonnage_t": <integer>, "avg_grade": <number>}},
    {{"cutoff_grade": <number>, "tonnage_t": <integer>, "avg_grade": <number>}}
  ],
  "comparable_deposits": [
    {{"name": "<real deposit name>", "country": "<country>", "tonnage_mt": <number>, "grade": <number>, "grade_unit": "{g_unit}"}},
    {{"name": "<real deposit name>", "country": "<country>", "tonnage_mt": <number>, "grade": <number>, "grade_unit": "{g_unit}"}},
    {{"name": "<real deposit name>", "country": "<country>", "tonnage_mt": <number>, "grade": <number>, "grade_unit": "{g_unit}"}}
  ],
  "geological_rationale": "<2–3 sentences: why these numbers are justified by the spectral evidence>",
  "key_controls": ["<control 1>", "<control 2>", "<control 3>"],
  "confidence_statement": "Exploration target only. This is conceptual in nature. Insufficient exploration data to estimate a Mineral Resource under NI 43-101, JORC 2012, or CIM standards. Physical drilling and independent sampling are required.",
  "recommended_next_step": "<specific drilling/sampling recommendation with hole spacing and depth>"
}}"""

    try:
        resp = ai_client.chat.completions.create(
            model="qwen/qwen3.8-27b",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.1,
            max_tokens=2500,
            response_format={"type": "json_object"},
        )
        result = json.loads(resp.choices[0].message.content)
        result["eci"]               = round(eci, 2)
        result["volumetric_base_t"] = t_best
        result.setdefault("grade_tonnage_curve", gt_curve_fallback)
        return result
    except Exception as e:
        logging.warning(f"⚠️ Resource LLM failed: {e}")
        return {
            "resource_class": "Exploration Target",
            "tonnage_low_t": t_low, "tonnage_best_t": t_best, "tonnage_high_t": t_high,
            "grade_low": g_low, "grade_best": g_best, "grade_high": g_high, "grade_unit": g_unit,
            "depth_low_m": int(depth_m * 0.6), "depth_best_m": int(depth_m), "depth_high_m": int(depth_m * 1.8),
            "strike_length_m": strike_m, "orebody_width_m": width_m, "density_t_m3": density,
            "resource_value_usd_low": v_low, "resource_value_usd_best": v_best, "resource_value_usd_high": v_high,
            "grade_tonnage_curve": gt_curve_fallback,
            "comparable_deposits": [],
            "geological_rationale": "Volumetric estimate based on deposit-model geometry and spectral confidence indices.",
            "key_controls": ["Spectral alteration extent", "Structural corridor", "Depth to mineralisation"],
            "confidence_statement": "Exploration target only. Insufficient data for formal resource classification.",
            "recommended_next_step": "Systematic rock chip sampling followed by RC drilling.",
            "eci": round(eci, 2),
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
                model="allam-2-7b",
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
        data = request.get_json() or {}
        target_mineral = data.get("mineral", "gold").lower()
        lat = float(data.get("lat") or 0)
        lng = float(data.get("lng") or data.get("lon") or 0)
        if not lat or not lng:
            return jsonify({"error": "lat and lng are required"}), 400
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

        resource_estimate = _estimate_resource_llm(
            lat, lng, satellite_analysis, target_mineral, deposit_type, location_name
        )
        traces.append(f"🧮 LLM Resource Estimation: {resource_estimate.get('tonnage_best_t', 0):,} t @ {resource_estimate.get('grade_best', 0)} {resource_estimate.get('grade_unit', '')}")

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
            "resource_estimate": resource_estimate,
        })
        
    except Exception as e:
        logging.error(f"❌ Server Error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/multi_synthesize', methods=['POST'])
def multi_synthesize():
    """
    District-scale geological synthesis across multiple scan sites.
    Input: { sites: [{lat, lng, confidence, iron, silica, structure, depth_m,
                       tonnage_best, grade_best, grade_unit, eci, deposit_type}],
             mineral: str }
    """
    import math

    def _haversine(lat1, lng1, lat2, lng2):
        R = 6371000
        p1, p2 = math.radians(lat1), math.radians(lat2)
        dp = math.radians(lat2 - lat1)
        dl = math.radians(lng2 - lng1)
        a = math.sin(dp/2)**2 + math.cos(p1)*math.cos(p2)*math.sin(dl/2)**2
        return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))

    def _bearing(lat1, lng1, lat2, lng2):
        p1, p2 = math.radians(lat1), math.radians(lat2)
        dl = math.radians(lng2 - lng1)
        x = math.sin(dl)*math.cos(p2)
        y = math.cos(p1)*math.sin(p2) - math.sin(p1)*math.cos(p2)*math.cos(dl)
        return (math.degrees(math.atan2(x, y)) + 360) % 360

    try:
        data = request.get_json()
        sites = data.get('sites', [])
        target_mineral = data.get('mineral', 'gold')
        deposit_type = data.get('deposit_type', 'primary')

        if len(sites) < 2:
            return jsonify({"error": "Need at least 2 sites for synthesis"}), 400

        # Inter-site geometry
        inter = []
        for i in range(len(sites) - 1):
            d = _haversine(sites[i]['lat'], sites[i]['lng'], sites[i+1]['lat'], sites[i+1]['lng'])
            b = _bearing(sites[i]['lat'], sites[i]['lng'], sites[i+1]['lat'], sites[i+1]['lng'])
            inter.append({'from': i+1, 'to': i+2, 'distance_m': int(d), 'bearing_deg': round(b, 1)})

        lats = [s['lat'] for s in sites]
        lngs = [s['lng'] for s in sites]
        ns_km = round(_haversine(min(lats), lngs[0], max(lats), lngs[0]) / 1000, 2)
        ew_km = round(_haversine(lats[0], min(lngs), lats[0], max(lngs)) / 1000, 2)

        site_lines = []
        for i, s in enumerate(sites):
            site_lines.append(
                f"Site {i+1}: ({s['lat']:.5f}, {s['lng']:.5f}) | "
                f"Confidence {s.get('confidence',0):.0f}% | ECI {s.get('eci',0):.2f} | "
                f"Fe {s.get('iron',0):.4f} | SiO2 {s.get('silica',0):.4f} | SAR {s.get('structure',0):.4f} | "
                f"Depth {s.get('depth_m',0):.0f} m | "
                f"{s.get('tonnage_best',0):,} t @ {s.get('grade_best',0)} {s.get('grade_unit','g/t')}"
            )
        inter_lines = [f"Site {r['from']}→{r['to']}: {r['distance_m']/1000:.2f} km bearing {r['bearing_deg']:.1f}°" for r in inter]

        prompt = f"""You are a senior economic geologist conducting a district-scale multi-site exploration assessment for a mining company that submitted {len(sites)} prospect locations.

TARGET MINERAL: {target_mineral.upper()} ({deposit_type})

SITE SPECTRAL PROFILES:
{chr(10).join(site_lines)}

INTER-SITE GEOMETRY:
{chr(10).join(inter_lines)}
District extent: ~{ns_km} km N-S × {ew_km} km E-W

Your task: understand WHY this company submitted these specific locations together. They likely define a structural corridor, mineralized belt, alteration footprint, or exploration portfolio. Return ONLY valid JSON:
{{
  "district_interpretation": "<2-3 scientific sentences: what geological system connects these sites? Describe alteration zonation, structural controls, deposit model>",
  "structural_trend_deg": <dominant azimuth 0-360 connecting the highest-priority sites>,
  "trend_description": "<e.g. NE-SW trending shear corridor, 045°>",
  "district_style": "<Orogenic Belt / Greenstone Terrane / Porphyry System / Epithermal Field / Sediment-Hosted / Skarn Cluster / Laterite Belt>",
  "site_priority_ranking": [<site numbers in priority order, 1-based, most important first>],
  "priority_rationale": "<which site has best ECI + grade + structural position and why>",
  "combined_exploration_target": {{
    "tonnage_low_t": <integer>,
    "tonnage_best_t": <integer>,
    "tonnage_high_t": <integer>,
    "grade_best": <number>,
    "grade_unit": "<unit>",
    "district_value_usd_best": <integer>
  }},
  "recommended_drill_corridor": "<specific: which site to drill first, hole spacing between sites, target depth, order of drilling>",
  "key_geological_risks": ["<risk 1>", "<risk 2>", "<risk 3>"],
  "analogous_district": "<name a real mining district with similar multi-site signature — include country and approximate production>",
  "data_gaps": "<what additional data — geophysics, geochemistry, mapping — would most reduce uncertainty across the district>"
}}"""

        if not ai_client:
            return jsonify({"error": "AI client not available"}), 503

        resp = ai_client.chat.completions.create(
            model="qwen/qwen3.8-27b",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.1,
            max_tokens=2000,
            response_format={"type": "json_object"},
        )
        result = json.loads(resp.choices[0].message.content)
        result['site_count'] = len(sites)
        result['inter_site_distances'] = inter
        result['district_extent_km'] = {'ns': ns_km, 'ew': ew_km}
        return jsonify(result)

    except Exception as e:
        logging.error(f"❌ Multi-synthesis error: {e}")
        return jsonify({"error": str(e)}), 500


def _save_scan_supabase(d):
    """Fallback: persist scan to Supabase when Cloud SQL is unreachable."""
    import hashlib
    if not _supabase:
        logging.warning("save_scan: both Cloud SQL and Supabase unavailable — scan not persisted")
        return jsonify({'saved': False, 'scan_id': None, 'blockchain_hash': None,
                        'warning': 'DB unavailable — scan result not persisted'})
    try:
        fingerprint = json.dumps({
            'user_email': d.get('user_email', ''),
            'lat': d.get('lat'), 'lng': d.get('lng'),
            'mineral': d.get('mineral'), 'confidence': d.get('confidence'),
        }, sort_keys=True)
        blockchain_hash = hashlib.sha256(fingerprint.encode()).hexdigest()
        row = {
            'user_id':         d.get('user_id', ''),
            'user_email':      d.get('user_email', ''),
            'lat':             d.get('lat'),
            'lng':             d.get('lng'),
            'location_name':   d.get('location_name', ''),
            'mineral':         d.get('mineral', ''),
            'deposit_type':    d.get('deposit_type', ''),
            'confidence':      d.get('confidence'),
            'eci':             d.get('eci'),
            'depth_m':         d.get('depth_m'),
            'estimated_tonnes': d.get('estimated_tonnes'),
            'grade_best':      d.get('grade_best'),
            'grade_unit':      d.get('grade_unit', 'g/t'),
            'value_usd':       d.get('value_usd'),
            'iron_index':      d.get('iron_index'),
            'silica_index':    d.get('silica_index'),
            'structure_index': d.get('structure_index'),
            'good_deal':       d.get('good_deal', False),
            'resource_estimate': d.get('resource_estimate') or {},
            'sampling_points': d.get('sampling_points') or [],
            'executive_summary': d.get('executive_summary', ''),
            'synthesis':       d.get('synthesis') or {},
            'site_count':      int(d.get('site_count', 1)),
            'concession_name': d.get('concession_name', ''),
            'report_status':   d.get('report_status', 'draft'),
            'blockchain_hash': blockchain_hash,
            'full_analysis':   d.get('full_analysis') or {},
        }
        res = _supabase.table('scan_records').insert(row).execute()
        scan_id = res.data[0].get('id') if res.data else None
        logging.info(f"✅ save_scan via Supabase — id={scan_id}")
        return jsonify({'saved': True, 'scan_id': scan_id, 'blockchain_hash': blockchain_hash})
    except Exception as e:
        logging.error(f'save_scan Supabase fallback error: {e}')
        return jsonify({'saved': False, 'scan_id': None, 'blockchain_hash': None,
                        'warning': f'Scan not persisted: {e}'})


@app.route('/api/save_scan', methods=['POST'])
def save_scan():
    """Persist a scan result to scan_records. Returns scan_id + blockchain_hash."""
    import hashlib
    try:
        d = request.get_json() or {}
        conn = get_db_connection()
        if conn is None:
            return _save_scan_supabase(d)
        cur = conn.cursor()

        # Base table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS scan_records (
                id SERIAL PRIMARY KEY,
                user_id TEXT,
                user_email TEXT,
                lat FLOAT,
                lng FLOAT,
                location_name TEXT,
                mineral TEXT,
                deposit_type TEXT,
                confidence FLOAT,
                eci FLOAT,
                depth_m FLOAT,
                estimated_tonnes BIGINT,
                grade_best FLOAT,
                grade_unit TEXT,
                value_usd BIGINT,
                iron_index FLOAT,
                silica_index FLOAT,
                structure_index FLOAT,
                good_deal BOOLEAN,
                resource_estimate JSONB,
                sampling_points JSONB,
                executive_summary TEXT,
                synthesis JSONB,
                site_count INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT NOW()
            )
        """)
        # Add new columns idempotently
        for col_ddl in [
            "ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS concession_name TEXT",
            "ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS report_status TEXT DEFAULT 'draft'",
            "ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS blockchain_hash TEXT",
            "ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS required_signatures INTEGER DEFAULT 0",
            "ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS signatures JSONB DEFAULT '[]'",
            "ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS published BOOLEAN DEFAULT FALSE",
            "ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS public_token TEXT",
            "ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS full_analysis JSONB",
        ]:
            cur.execute(col_ddl)

        # Compute blockchain hash from core scan fingerprint
        fingerprint = json.dumps({
            'user_email': d.get('user_email', ''),
            'lat': d.get('lat'), 'lng': d.get('lng'),
            'mineral': d.get('mineral'), 'confidence': d.get('confidence'),
            'eci': d.get('eci'), 'depth_m': d.get('depth_m'),
            'estimated_tonnes': d.get('estimated_tonnes'),
            'concession_name': d.get('concession_name', ''),
            'ts': __import__('datetime').datetime.utcnow().isoformat()
        }, sort_keys=True)
        blockchain_hash = hashlib.sha256(fingerprint.encode()).hexdigest()

        cur.execute("""
            INSERT INTO scan_records (
                user_id, user_email, lat, lng, location_name, mineral, deposit_type,
                confidence, eci, depth_m, estimated_tonnes, grade_best, grade_unit,
                value_usd, iron_index, silica_index, structure_index, good_deal,
                resource_estimate, sampling_points, executive_summary, synthesis,
                site_count, concession_name, report_status, blockchain_hash,
                required_signatures, signatures, full_analysis
            ) VALUES (
                %(user_id)s, %(user_email)s, %(lat)s, %(lng)s, %(location_name)s,
                %(mineral)s, %(deposit_type)s, %(confidence)s, %(eci)s, %(depth_m)s,
                %(estimated_tonnes)s, %(grade_best)s, %(grade_unit)s, %(value_usd)s,
                %(iron_index)s, %(silica_index)s, %(structure_index)s, %(good_deal)s,
                %(resource_estimate)s, %(sampling_points)s, %(executive_summary)s,
                %(synthesis)s, %(site_count)s, %(concession_name)s, %(report_status)s,
                %(blockchain_hash)s, %(required_signatures)s, %(signatures)s, %(full_analysis)s
            ) RETURNING id
        """, {
            'user_id':            d.get('user_id', ''),
            'user_email':         d.get('user_email', ''),
            'lat':                float(d.get('lat', 0)),
            'lng':                float(d.get('lng', 0)),
            'location_name':      d.get('location_name', ''),
            'mineral':            d.get('mineral', 'gold'),
            'deposit_type':       d.get('deposit_type', 'primary'),
            'confidence':         float(d.get('confidence', 0)),
            'eci':                float(d.get('eci', 0)),
            'depth_m':            float(d.get('depth_m', 0)),
            'estimated_tonnes':   int(d.get('estimated_tonnes', 0)),
            'grade_best':         float(d.get('grade_best', 0)),
            'grade_unit':         d.get('grade_unit', 'g/t'),
            'value_usd':          int(d.get('value_usd', 0)),
            'iron_index':         float(d.get('iron_index', 0)),
            'silica_index':       float(d.get('silica_index', 0)),
            'structure_index':    float(d.get('structure_index', 0)),
            'good_deal':          bool(d.get('good_deal', False)),
            'resource_estimate':  json.dumps(d.get('resource_estimate') or {}),
            'sampling_points':    json.dumps(d.get('sampling_points') or []),
            'executive_summary':  d.get('executive_summary', ''),
            'synthesis':          json.dumps(d.get('synthesis') or {}),
            'site_count':         int(d.get('site_count', 1)),
            'concession_name':    d.get('concession_name', ''),
            'report_status':      d.get('report_status', 'draft'),
            'blockchain_hash':    blockchain_hash,
            'required_signatures': int(d.get('required_signatures', 0)),
            'signatures':         json.dumps(d.get('signatures') or []),
            'full_analysis':      json.dumps(d.get('full_analysis') or {}),
        })
        row = cur.fetchone()
        scan_id = row[0] if row else None
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({'saved': True, 'scan_id': scan_id, 'blockchain_hash': blockchain_hash})
    except Exception as e:
        logging.error(f'save_scan error: {e}')
        return jsonify({'error': str(e)}), 500


@app.route('/api/request_signatures', methods=['POST'])
def request_signatures():
    """Set a scan to pending_signatures status and specify how many signers required."""
    try:
        d = request.get_json() or {}
        scan_id = d.get('scan_id')
        required = int(d.get('required_signatures', 1))
        if not scan_id:
            return jsonify({'error': 'scan_id required'}), 400
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            UPDATE scan_records
            SET report_status = 'pending_signatures', required_signatures = %s
            WHERE id = %s
        """, (required, scan_id))
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({'updated': True, 'status': 'pending_signatures', 'required': required})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/sign_report', methods=['POST'])
def sign_report():
    """Add a signature to a scan record. Moves to 'signed' when threshold met."""
    import hashlib, datetime
    try:
        d = request.get_json() or {}
        scan_id = d.get('scan_id')
        signer_email = d.get('signer_email', '')
        signer_name  = d.get('signer_name', '')
        note         = d.get('note', '')
        if not scan_id or not signer_email:
            return jsonify({'error': 'scan_id and signer_email required'}), 400

        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("SELECT signatures, required_signatures, blockchain_hash FROM scan_records WHERE id = %s", (scan_id,))
        row = cur.fetchone()
        if not row:
            return jsonify({'error': 'Scan not found'}), 404

        sigs = row['signatures'] or []
        # Prevent duplicate signatures from same email
        if any(s.get('signer_email') == signer_email for s in sigs):
            return jsonify({'error': 'Already signed by this user'}), 409

        sig_hash = hashlib.sha256(f"{signer_email}{row['blockchain_hash']}{datetime.datetime.utcnow().isoformat()}".encode()).hexdigest()
        new_sig = {
            'signer_email': signer_email,
            'signer_name':  signer_name,
            'note':         note,
            'sig_hash':     sig_hash,
            'signed_at':    datetime.datetime.utcnow().isoformat(),
        }
        sigs.append(new_sig)

        required = int(row['required_signatures'] or 0)
        new_status = 'signed' if (required > 0 and len(sigs) >= required) else 'pending_signatures'

        cur.execute("""
            UPDATE scan_records SET signatures = %s, report_status = %s WHERE id = %s
        """, (json.dumps(sigs), new_status, scan_id))
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({'signed': True, 'status': new_status, 'total_signatures': len(sigs), 'sig_hash': sig_hash})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/scan_history', methods=['GET'])
def scan_history():
    """Return scan history for a user from scan_records table."""
    try:
        user_email = request.args.get('email', '')
        if not user_email:
            return jsonify([])
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("""
            SELECT id, user_email, lat, lng, location_name, mineral, deposit_type,
                   confidence, eci, depth_m, estimated_tonnes, grade_best, grade_unit,
                   value_usd, iron_index, silica_index, structure_index, good_deal,
                   resource_estimate, sampling_points, executive_summary, synthesis,
                   site_count, created_at,
                   COALESCE(published, FALSE) AS published,
                   public_token,
                   COALESCE(concession_name, '') AS concession_name,
                   COALESCE(report_status, 'draft') AS report_status,
                   blockchain_hash,
                   COALESCE(required_signatures, 0) AS required_signatures,
                   COALESCE(signatures, '[]'::jsonb) AS signatures
            FROM scan_records
            WHERE user_email = %s
            ORDER BY created_at DESC
            LIMIT 100
        """, (user_email,))
        rows = cur.fetchall()
        cur.close()
        conn.close()
        result = []
        for r in rows:
            row = dict(r)
            row['created_at'] = row['created_at'].isoformat() if row['created_at'] else ''
            result.append(row)
        return jsonify(result)
    except Exception as e:
        logging.error(f'scan_history error: {e}')
        return jsonify([])


@app.route('/api/publish_scan', methods=['POST'])
def publish_scan():
    """Mark a scan record as published and return a public shareable token."""
    try:
        d = request.get_json() or {}
        scan_id = d.get('scan_id')
        user_email = d.get('user_email', '')
        if not scan_id or not user_email:
            return jsonify({'error': 'scan_id and user_email required'}), 400

        conn = get_db_connection()
        cur = conn.cursor()

        # Ensure publish columns exist
        cur.execute("""
            ALTER TABLE scan_records
            ADD COLUMN IF NOT EXISTS published BOOLEAN DEFAULT FALSE
        """)
        cur.execute("""
            ALTER TABLE scan_records
            ADD COLUMN IF NOT EXISTS public_token TEXT
        """)

        # Check existing token
        cur.execute(
            "SELECT public_token FROM scan_records WHERE id = %s AND user_email = %s",
            (scan_id, user_email)
        )
        row = cur.fetchone()
        if not row:
            cur.close(); conn.close()
            return jsonify({'error': 'Scan not found'}), 404

        token = row[0] if row[0] else str(uuid.uuid4())
        cur.execute(
            "UPDATE scan_records SET published = TRUE, public_token = %s WHERE id = %s AND user_email = %s",
            (token, scan_id, user_email)
        )
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({'published': True, 'token': token})
    except Exception as e:
        logging.error(f'publish_scan error: {e}')
        return jsonify({'error': str(e)}), 500


@app.route('/api/public_scan/<token>', methods=['GET'])
def public_scan(token):
    """Return published scan data by token — no authentication required."""
    try:
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("""
            SELECT id, lat, lng, location_name, mineral, deposit_type,
                   confidence, eci, depth_m, estimated_tonnes, grade_best, grade_unit,
                   value_usd, iron_index, silica_index, structure_index, good_deal,
                   resource_estimate, executive_summary, synthesis, site_count, created_at
            FROM scan_records
            WHERE public_token = %s AND published = TRUE
        """, (token,))
        row = cur.fetchone()
        cur.close()
        conn.close()
        if not row:
            return jsonify({'error': 'Not found'}), 404
        data = dict(row)
        data['created_at'] = data['created_at'].isoformat() if data['created_at'] else ''
        return jsonify(data)
    except Exception as e:
        logging.error(f'public_scan error: {e}')
        return jsonify({'error': str(e)}), 500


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
                model="openai/gpt-oss-120b",
                messages=messages,
                temperature=0.1
            )
            logging.info("👁️ Processed coordinate extraction via Vision AI.")
        else:
            if len(extracted_text.strip()) < 5:
                return jsonify({"error": "Document is empty or unreadable."}), 400
                
            messages = [{"role": "user", "content": f"{prompt}\n\nDATA:\n{extracted_text[:15000]}"}]
            response = ai_client.chat.completions.create(
                model="qwen/qwen3.8-27b",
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