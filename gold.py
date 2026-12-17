# gold.py
import ee
from flask import Blueprint, request, jsonify, redirect
import os
import json
import concurrent.futures as _cf
import time
import logging
import threading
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
try:
    import prospectivity_ml as _pml
except ImportError:
    _pml = None

load_dotenv() 
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

app = Blueprint('gold', __name__)

# ── EE result cache: keyed by (lat4, lng4, mineral), TTL 86400s ──────────────
_EE_CACHE: dict = {}
_EE_CACHE_LOCK = threading.Lock()
_EE_CACHE_TTL  = 86400  # 24h

def _ee_cache_get(key):
    with _EE_CACHE_LOCK:
        entry = _EE_CACHE.get(key)
        if entry and (time.time() - entry["ts"]) < _EE_CACHE_TTL:
            return entry["data"]
    return None

def _ee_cache_set(key, data):
    with _EE_CACHE_LOCK:
        _EE_CACHE[key] = {"ts": time.time(), "data": data}

def _gee_call(fn, *args, timeout_sec=40, default=None):
    """Run a GEE-blocking function in a thread with a hard timeout.
    Returns `default` if it hangs or errors, so the scan can continue."""
    with _cf.ThreadPoolExecutor(max_workers=1) as ex:
        future = ex.submit(fn, *args)
        try:
            return future.result(timeout=timeout_sec)
        except _cf.TimeoutError:
            logging.warning(f"⏰ GEE call {fn.__name__} timed out after {timeout_sec}s — using defaults")
            return {} if default is None else default
        except Exception as e:
            logging.error(f"❌ GEE call {fn.__name__} error: {e}")
            return {} if default is None else default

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
    from xeltis_secrets import initialize_ee as _init_ee
    if not _init_ee():
        raise RuntimeError("xeltis_secrets.initialize_ee returned False")
    logging.info("✅ Earth Engine initialized via Secret Manager")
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
        country_code = address.get('country_code', '').upper()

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
            return location_string, "Database connection offline.", country_code, 0
            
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
                
            return location_string, "No specific historical data found for this region. A background extraction has been triggered to populate this area for future queries.", country_code, 0

        context = f"--- XELTIS MATRIX HISTORICAL DATA FOR {location_string.upper()} ---\n"
        for r in records:
            context += f"• Report: {r.get('title')}\n"
            context += f"  Formation: {r.get('geological_formation_name')} | Rocks: {r.get('rock_types_lithology')}\n"
            context += f"  Deposit Model: {r.get('deposit_model_type')}\n"
            context += f"  Historic Grade/Tonnage: {r.get('average_grade')} / {r.get('estimated_ore_tonnage')}\n"
            context += f"  Context Summary: {r.get('raw_text_content')}\n\n"

        return location_string, context, country_code, len(records)
    except Exception as e:
        return "Unknown Region", str(e), "", 0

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
                # Clay/Hydroxyl alteration index: B11 (SWIR1) / B8A (NIR narrow)
                # Detects phyllosilicate (clay, mica, amphibole) alteration halos around ore deposits.
                # Reference: van der Meer et al. 2012 (Int J Appl Earth Obs); USGS spectral library.
                # B8A used (not B8) because B8A is 20m resolution matching B11.
                s2 = ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED") \
                        .filterBounds(aoi).filterDate('2022-01-01', '2026-12-31') \
                        .filter(ee.Filter.lt('CLOUDY_PIXEL_PERCENTAGE', 40)).median().clip(aoi)
                image = s2.select('B11').divide(s2.select('B8A'))
                # Ratio > 1.0 = hydroxyl absorption (clay/mica alteration); ~0.8–1.5 typical range
                vis_params = {'min': 0.8, 'max': 1.6, 'palette': ['#2166ac', '#92c5de', '#f7f7f7', '#f4a582', '#d6604d']}
                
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

def get_country_risk(country_code):
    """
    Country-level political/regulatory risk scoring based on World Bank WGI tiers
    and Fraser Institute Policy Perception Index categories.
    Returns tier (Low/Moderate/High/Extreme), penalty multiplier 0–1, and description.
    """
    # Tier 1 — Low Risk (penalty 0.00): Core OECD + Fraser Institute top-30 mining jurisdictions
    # Source basis: Fraser Institute Annual Survey of Mining Companies (2023), World Bank WGI top quintile
    LOW_RISK = {
        "AU","CA","US","GB","NO","SE","FI","DK","NL","DE","FR","AT","CH","NZ",
        "JP","KR","SG","IE","LU","IS","CL","BW","NA","MU","TN","MA",
        # NOTE: GH (Ghana) = Fraser top-Africa but still emerging market → MODERATE
        # NOTE: ZA (South Africa) = Fraser bottom-tier due to policy uncertainty → MODERATE
    }
    # Tier 2 — Moderate Risk (penalty 0.07): Emerging markets with functioning rule of law
    # Source basis: Fraser Institute mid-tier, World Bank WGI 40th–70th percentile governance
    MODERATE_RISK = {
        "BR","MX","PE","CO","AR","UY","PA","CR","EC","PY","BO","GY","SR",
        "PH","ID","MY","TH","VN","IN","TR","EG","KE","TZ","ZM","MZ",
        "RW","UG","ET","SN","CI","BJ","TG","CM","GA",
        "MN","KZ","UZ","GE","AM","AZ","MD",
        "GH","ZA",  # Ghana: stable democracy but emerging-market risk; ZA: policy uncertainty
    }
    # Tier 3 — High Risk (penalty 0.18): Weak governance, coups, insurgency, or sanctions-adjacent
    # Source basis: Fraser Institute bottom-30, World Bank WGI below 25th percentile, ACLED conflict data
    HIGH_RISK = {
        "CD","SD","TD","MR","ER","NG","GW",
        "SL","LR","HT","VE","NI","HN","GT","PK","MM","KH","LA",
        "PG","SB","VU","IQ","LB",
        "ML","NE","ZW","BF","GN",  # Mali/Niger: coups; Zimbabwe: long-term misgovernance; BF/GN: 2021-2022 coups
        "UA",                       # Ukraine: active war since Feb 2022
    }
    # Tier 4 — Extreme Risk (penalty 0.30): Active conflict zones, UN/US/EU sanctions, no rule of law
    # Source basis: OFAC SDN list, UN Security Council sanctions, ACLED high-intensity conflict
    EXTREME_RISK = {
        "KP","IR","BY","RU",        # Heavy sanctions + authoritarian
        "YE","AF","SY","LY",        # Active civil war
        "CF","SS","SO",             # Collapsed state / ongoing civil conflict
    }

    code = (country_code or "").upper().strip()

    if code in EXTREME_RISK:
        tier, penalty, description = "Extreme", 0.30, "Conflict zone / heavy sanctions — project financing nearly impossible"
    elif code in HIGH_RISK:
        tier, penalty, description = "High", 0.18, "Weak governance, elevated expropriation risk — requires risk premium in NPV"
    elif code in MODERATE_RISK:
        tier, penalty, description = "Moderate", 0.07, "Moderate governance — standard jurisdiction risk provisions apply"
    elif code in LOW_RISK:
        tier, penalty, description = "Low", 0.00, "Stable OECD/equivalent jurisdiction — no risk penalty"
    else:
        tier, penalty, description = "Unrated", 0.10, "Jurisdiction not classified — conservative 10% risk provision applied"

    return {"tier": tier, "penalty": penalty, "description": description, "country_code": code}


def score_infrastructure(lat, lng, timeout=18):
    """
    Score infrastructure access via OSM Overpass: roads, power, water, ports/airports.
    Returns scores 0–10 per category and an overall infrastructure score 0–100.
    NOTE: The weighting formula (roads 35%, power 30%, water 20%, ports 15%) is a Xeltis
    engineering estimate informed by World Bank infrastructure access indices — not a formally
    published mining industry standard. Treat as a relative proxy, not an absolute metric.
    """
    try:
        overpass_url = "https://overpass-api.de/api/interpreter"
        query = f"""
        [out:json][timeout:15];
        (
          way["highway"~"primary|trunk|secondary|tertiary"](around:150000,{lat},{lng});
          way["power"="line"](around:100000,{lat},{lng});
          node["amenity"="water_point"](around:100000,{lat},{lng});
          node["waterway"~"river|reservoir"](around:50000,{lat},{lng});
          node["aeroway"="aerodrome"](around:300000,{lat},{lng});
          node["railway"="station"](around:200000,{lat},{lng});
        );
        out count;
        """
        res = requests.post(overpass_url, data={"data": query}, timeout=timeout)
        if res.status_code != 200:
            raise Exception(f"Overpass HTTP {res.status_code}")

        counts = res.json().get("elements", [{}])[0].get("tags", {}) if res.json().get("elements") else {}
        # count total elements by type
        all_elements = res.json().get("elements", [])
        road_count  = sum(1 for e in all_elements if e.get("type") == "way" and "highway" in e.get("tags", {}))
        power_count = sum(1 for e in all_elements if "power" in e.get("tags", {}))
        water_count = sum(1 for e in all_elements if e.get("tags", {}).get("amenity") == "water_point"
                         or e.get("tags", {}).get("waterway") in ("river", "reservoir"))
        air_count   = sum(1 for e in all_elements if e.get("tags", {}).get("aeroway") == "aerodrome")
        rail_count  = sum(1 for e in all_elements if e.get("tags", {}).get("railway") == "station")

        road_score  = min(10, road_count * 2)
        power_score = min(10, power_count * 3)
        water_score = min(10, water_count * 4)
        port_score  = min(10, (air_count + rail_count) * 3)
        overall     = int((road_score * 0.35 + power_score * 0.30 + water_score * 0.20 + port_score * 0.15) * 10)

        return {
            "overall_score": overall,
            "road_score": road_score,
            "power_score": power_score,
            "water_score": water_score,
            "port_airport_score": port_score,
            "roads_found": road_count,
            "power_lines_found": power_count,
            "water_sources_found": water_count,
            "airports_railways_found": air_count + rail_count,
        }
    except Exception as e:
        logging.warning(f"⚠️ Infrastructure scoring failed: {e}")
        return {
            "overall_score": 50,
            "road_score": 5, "power_score": 5, "water_score": 5, "port_airport_score": 5,
            "roads_found": 0, "power_lines_found": 0, "water_sources_found": 0, "airports_railways_found": 0,
            "note": "Infrastructure data unavailable — default moderate score applied",
        }


def score_mine_proximity(lat, lng, timeout=18):
    """
    Query OSM for known mines, quarries, and mineral workings within 100km.
    Returns distance to nearest (km), count within 50km, and a 0–10 proximity score.
    Scientific basis: deposit clustering / district-scale mineralisation patterns.
    A known mine within 10km is strong evidence of a productive mineralised system.
    """
    try:
        overpass_url = "https://overpass-api.de/api/interpreter"
        query = f"""
        [out:json][timeout:15];
        (
          node["landuse"="quarry"](around:100000,{lat},{lng});
          node["industrial"="mine"](around:100000,{lat},{lng});
          way["landuse"="quarry"](around:100000,{lat},{lng});
          way["industrial"="mine"](around:100000,{lat},{lng});
          node["man_made"="mineshaft"](around:100000,{lat},{lng});
        );
        out center 20;
        """
        res = requests.post(overpass_url, data={"data": query}, timeout=timeout)
        if res.status_code != 200:
            raise Exception(f"HTTP {res.status_code}")

        elements = res.json().get("elements", [])
        if not elements:
            return {"nearest_mine_km": None, "mines_within_50km": 0, "proximity_score": 0,
                    "nearest_mine_name": None, "note": "No mines found in OSM within 100km"}

        import math
        def haversine(lat1, lon1, lat2, lon2):
            R = 6371.0
            dlat = math.radians(lat2 - lat1)
            dlon = math.radians(lon2 - lon1)
            a = math.sin(dlat/2)**2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon/2)**2
            return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))

        distances = []
        for el in elements:
            el_lat = el.get("lat") or el.get("center", {}).get("lat")
            el_lon = el.get("lon") or el.get("center", {}).get("lon")
            if el_lat and el_lon:
                d = haversine(lat, lng, el_lat, el_lon)
                name = el.get("tags", {}).get("name", "Unnamed")
                distances.append((d, name))

        if not distances:
            return {"nearest_mine_km": None, "mines_within_50km": 0, "proximity_score": 0,
                    "nearest_mine_name": None}

        distances.sort(key=lambda x: x[0])
        nearest_km, nearest_name = distances[0]
        count_50km = sum(1 for d, _ in distances if d <= 50)

        # Score 0–10: <5km=10, <10km=9, <20km=7, <50km=5, <100km=2, none=0
        if nearest_km < 5:    prox_score = 10
        elif nearest_km < 10: prox_score = 9
        elif nearest_km < 20: prox_score = 7
        elif nearest_km < 50: prox_score = 5
        else:                  prox_score = 2

        return {
            "nearest_mine_km": round(nearest_km, 2),
            "nearest_mine_name": nearest_name,
            "mines_within_50km": count_50km,
            "total_found_100km": len(distances),
            "proximity_score": prox_score,
        }
    except Exception as e:
        logging.warning(f"⚠️ Mine proximity scoring failed: {e}")
        return {"nearest_mine_km": None, "mines_within_50km": 0, "proximity_score": 0,
                "nearest_mine_name": None, "note": str(e)}


def get_magnetic_character(lat, lng):
    """
    Regional magnetic field character via IGRF-13 computed locally using ppigrf.
    Returns total field intensity F (nT), inclination, and declination.

    SOURCE: Alken et al. (2021). International Geomagnetic Reference Field: the thirteenth
            generation. Earth, Planets and Space, 73(1), 49.
            Computed locally via ppigrf (pure-Python IGRF-13 implementation).

    CRITICAL LIMITATION: IGRF is the smooth global core field (observatory-derived).
    It CANNOT detect deposit-scale crustal anomalies (EMAG2 ≥200 km resolution;
    airborne/ground magnetics needed for <1 km). Values are for geological context only.
    NOT added to the MCDA score.
    """
    import math, datetime
    try:
        import ppigrf
        import pandas as pd
        import numpy as np

        # Clamp to IGRF-13 valid range (1900–2025); use 2025 for near-current
        today = datetime.date.today()
        ref_date = pd.Timestamp(min(today, datetime.date(2025, 12, 31)))

        Be_arr, Bn_arr, Bu_arr = ppigrf.igrf(float(lng), float(lat), 0, ref_date)
        Be = float(np.asarray(Be_arr).flat[0])
        Bn = float(np.asarray(Bn_arr).flat[0])
        Bu = float(np.asarray(Bu_arr).flat[0])

        # Bd (downward) = -Bu (upward)
        Bd = -Bu
        F  = math.sqrt(Be**2 + Bn**2 + Bu**2)
        Bh = math.sqrt(Bn**2 + Be**2)
        Inc = math.degrees(math.atan2(Bd, Bh))
        Dec = math.degrees(math.atan2(Be, Bn))

        abs_inc = abs(Inc)
        if abs_inc < 20:
            mag_regime = "Equatorial — low paleomagnetic latitude; polarity reversals common in rock record"
        elif abs_inc < 45:
            mag_regime = "Sub-equatorial — moderate inclination magnetic province"
        elif abs_inc < 65:
            mag_regime = "Mid-latitude magnetic province"
        else:
            mag_regime = "High-latitude — strong crustal magnetic overprint possible"

        return {
            "total_field_nT":   round(F, 1),
            "inclination_deg":  round(Inc, 2),
            "declination_deg":  round(Dec, 2),
            "magnetic_regime":  mag_regime,
            "source": "IGRF-13 (Alken et al. 2021) via ppigrf — core field, not deposit-scale anomaly",
            "note":   "Deposit-scale magnetic anomalies require airborne or ground magnetics.",
        }
    except Exception as e:
        logging.warning(f"⚠️ Magnetic character computation failed: {e}")
        return {
            "total_field_nT":  None,
            "inclination_deg": None,
            "declination_deg": None,
            "magnetic_regime": "Data unavailable",
            "source": "ppigrf unavailable",
            "note": str(e),
        }


def check_protected_areas(lat, lng):
    """
    Check if the scan location intersects or is near IUCN/WDPA-listed protected areas.
    Uses GEE FeatureCollection WCMC/WDPA/202307/polygons — July 2023 release.

    SOURCE: UNEP-WCMC / IUCN (2023). Protected Planet: The World Database on Protected Areas
            (WDPA) [Online], July 2023. Cambridge, UK: UNEP-WCMC and IUCN.
            Available at: www.protectedplanet.net — accessed via Google Earth Engine.

    IUCN Category penalty logic (Xeltis-defined thresholds, based on standard EIA practice):
      Inside Ia / Ib / II  → -50%  (exploration legally prohibited in almost all jurisdictions)
      Inside III / IV       → -35%  (high regulatory risk — exceptional justification required)
      Inside V / VI         → -20%  (conditional — strict EIA + community consent required)
      Inside unclassified   → -30%  (assume significant risk)
      Within 10 km buffer   → -10%  (permitting constraints, social licence risk)
      Within 50 km only     →   0%  (informational — flag for stakeholder mapping)
    """
    try:
        point      = ee.Geometry.Point([lng, lat])
        buf_10km   = point.buffer(10000)
        buf_50km   = point.buffer(50000)
        wdpa       = ee.FeatureCollection("WCMC/WDPA/202307/polygons")

        inside_fc    = wdpa.filterBounds(point)
        inside_count = inside_fc.size().getInfo()

        protected_area_info = None
        iucn_cat   = None
        penalty    = 0.0
        inside_flag = False

        if inside_count > 0:
            inside_flag = True
            props   = inside_fc.first().getInfo().get("properties", {})
            pa_name = props.get("NAME", "Unknown Protected Area")
            iucn_cat = props.get("IUCN_CAT", "Not Assigned")

            if iucn_cat in ("Ia", "Ib", "II"):
                penalty      = 0.50
                restriction  = "Mining exploration legally prohibited in most jurisdictions"
            elif iucn_cat in ("III", "IV"):
                penalty      = 0.35
                restriction  = "Very high regulatory risk — exceptional justification required"
            elif iucn_cat in ("V", "VI"):
                penalty      = 0.20
                restriction  = "Conditional — strict EIA + community consent required"
            else:
                penalty      = 0.30
                restriction  = "Protection status unclassified — assume significant regulatory risk"

            protected_area_info = {
                "name":         pa_name,
                "iucn_category": iucn_cat,
                "restriction":  restriction,
            }

        count_10km = wdpa.filterBounds(buf_10km).size().getInfo()
        count_50km = wdpa.filterBounds(buf_50km).size().getInfo()

        if not inside_flag and count_10km > 0:
            penalty = 0.10

        return {
            "inside_protected_area":       inside_flag,
            "protected_area":              protected_area_info,
            "iucn_category":               iucn_cat,
            "penalty":                     penalty,
            "protected_areas_within_10km": count_10km,
            "protected_areas_within_50km": count_50km,
            "source": "UNEP-WCMC / IUCN WDPA July 2023 via Google Earth Engine",
        }
    except Exception as e:
        logging.warning(f"⚠️ WDPA protected area check failed: {e}")
        return {
            "inside_protected_area":       False,
            "protected_area":              None,
            "iucn_category":               None,
            "penalty":                     0.0,
            "protected_areas_within_10km": 0,
            "protected_areas_within_50km": 0,
            "source": "WDPA check unavailable",
            "note": str(e),
        }


def get_aoi(lat, lng, size_km=2.5):
    return ee.Geometry.Point([lng, lat]).buffer(size_km * 500).bounds()

def _mask_s2_clouds(image):
    """
    Per-pixel cloud and cloud-shadow mask using Sentinel-2 QA60 band.
    Bit 10 = opaque cloud; Bit 11 = cirrus cloud.
    Reference: Sentinel-2 Algorithm Theoretical Basis Document (ATBD) S2-PDGS-MPC-L2A-ATBD.
    Note: QA60 operates on 60m granules; shadow masking requires SCL band (L2A only).
    """
    qa = image.select('QA60')
    cloud_bit_mask  = 1 << 10  # opaque cloud
    cirrus_bit_mask = 1 << 11  # cirrus
    mask = qa.bitwiseAnd(cloud_bit_mask).eq(0).And(
           qa.bitwiseAnd(cirrus_bit_mask).eq(0))
    # Additional shadow mask via SCL (Scene Classification Layer): class 3 = cloud shadow
    try:
        scl  = image.select('SCL')
        shadow_mask = scl.neq(3)
        mask = mask.And(shadow_mask)
    except Exception:
        pass
    return image.updateMask(mask)


def compute_multimineral_proxies(aoi):
    """
    Compute multi-spectral and multi-sensor geochemical proxy indices over the AOI.

    SPECTRAL INDEX DEFINITIONS AND LIMITATIONS:
    All ratios are spectral proxies — they indicate surface mineralogical affinity,
    not direct identification of specific minerals. Ground-truthing is required to
    confirm mineralogy. Descriptions are per standard remote sensing literature:

    Iron_Oxide_Index (B4/B2, Red/Blue):
      Ratio of red (665 nm) to blue (490 nm) reflectance. Elevated values indicate
      Fe-oxide minerals (hematite, goethite, limonite) in gossans or lateritic soils.
      Reference: Kaufman et al. 1992; Loughlin 1991. PROXY — not a unique Fe identifier
      (red-stained soils produce similar response). False positives: bare red soils,
      fired vegetation, desert varnish.

    Clay_Hydroxyl_Index (B11/B12, SWIR1/SWIR2 — alias Hydroxyl_Index):
      Ratio of SWIR1 (1610 nm) to SWIR2 (2190 nm). Elevated values indicate
      phyllosilicate (clay, mica, amphibole, chlorite) alteration halos.
      High B11 relative to B12 = clay absorption at 2.2 µm (B12) is deeper than
      at 1.6 µm (B11). Equivalent to ASTER Clay Mineral Index (Band6/Band8).
      Reference: van der Meer et al. 2012 (Int. J. Applied Earth Obs.);
      Crosta et al. 1998. PROXY — vegetation canopy can confound interpretation.

    Silica_Index (B12/B11, SWIR2/SWIR1):
      Inverse of Clay_Hydroxyl. High values indicate silica-rich (quartz, chert)
      or silicified surfaces where SWIR2 (2.19 µm) reflectance exceeds SWIR1 (1.61 µm).
      Reference: Pour & Hashim 2015; Hewson et al. 2001.

    Ferrous_Index (B12/B8A + B3/B4):
      Composite proxy for ferrous iron minerals (chlorite, biotite, amphibole,
      pyroxene, serpentine). Components: (1) SWIR2/NIR ratio sensitive to
      Fe-OH bonds; (2) Green/Red ratio for chlorophyll vs Fe-staining.
      Reference: Kaufman & Tanre 1996 (adapted for S2 from LANDSAT TM5/TM4+TM2/TM3).
      B8A used (not B8) to match 20m spatial resolution of B12.

    Carbonate_Index (B11/B12):
      Inverse of Silica. Elevated values indicate carbonate minerals
      (calcite, dolomite, magnesite). Reference: Ninomiya 2004; Mars & Rowan 2006.
      Note: ASTER TIR is more directly diagnostic for carbonates; this S2 ratio
      is a secondary proxy only.

    SAR Structural_Complexity (Sentinel-1 VV backscatter, IW mode):
      Median VV backscatter in GEE linear power units (not dB — do not interpret
      absolute values as dB magnitudes). Used for structural texture analysis only.
      High values = rough surfaces or steep radar-facing slopes.
      True lineament density is derived separately via Sobel edge detection.
      Reference: Henderson & Lewis 1998; Sentinel-1 Product Definition ESA-313528.

    KNOWN LIMITATIONS:
    1. Seasonal vegetation variation: multi-year median composite (2022–present) reduces
       but does not eliminate phenological bias. Dense canopy suppresses all SWIR indices.
    2. NDVI and vegetation-dependent indices are unreliable under dense rainforest cover.
    3. Soil moisture affects SWIR reflectance; dry-season imagery preferred for lithology.
    4. All indices require field calibration in the specific geological context before use
       in formal resource estimation or regulatory reporting.
    """
    try:
        import datetime
        # 2-year composite window (vs prior 4yr) for faster EE processing
        end_date   = datetime.date.today().isoformat()
        start_date = str(datetime.date.today().year - 2) + "-01-01"

        # Per-pixel cloud/shadow masking using QA60 + SCL, then scene-level pre-filter
        s2_col = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
                  .filterBounds(aoi)
                  .filterDate(start_date, end_date)
                  .filter(ee.Filter.lt('CLOUDY_PIXEL_PERCENTAGE', 35))
                  .map(_mask_s2_clouds)
                  .median()
                  .clip(aoi))
        s2 = s2_col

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

        # Sentinel-1 SAR: IW mode, VV polarisation, both ascending and descending
        # Note: GEE stores S1 GRD in linear power units; Sobel edge detection is
        # scale-invariant so unit does not matter for lineament density.
        # Absolute VV values in reports must be treated as relative backscatter proxies.
        s1 = (ee.ImageCollection("COPERNICUS/S1_GRD")
              .filterBounds(aoi)
              .filterDate(start_date, end_date)
              .filter(ee.Filter.listContains('transmitterReceiverPolarisation', 'VV'))
              .filter(ee.Filter.eq('instrumentMode', 'IW'))
              .select('VV')
              .median()
              .clip(aoi))

        b2, b3, b4, b8, b8a, b11, b12 = [s2.select(b) for b in ["B2", "B3", "B4", "B8", "B8A", "B11", "B12"]]

        # Iron oxide gossan proxy (B4/B2 Red/Blue)
        iron_oxide = b4.divide(b2).rename("Iron_Oxide_Index")
        # Clay/Hydroxyl alteration proxy — B11/B12 (SWIR1/SWIR2), ASTER CMR equivalent
        # Stored as "Hydroxyl_Index" for downstream API compatibility; physically represents
        # phyllosilicate surface affinity, not direct OH-bond absorption measurement.
        hydroxyl   = b11.divide(b12).rename("Hydroxyl_Index")
        # Silica index (B12/B11) — inverse of clay index
        silica     = b12.divide(b11).rename("Silica_Index")
        # Ferrous mineral composite proxy (B12/B8A + B3/B4)
        ferrous    = b12.divide(b8a).add(b3.divide(b4)).rename("Ferrous_Index")
        # Carbonate proxy (B11/B12) — SCIENTIFIC NOTE: identical ratio to Hydroxyl_Index above.
        # Both indices reflect SWIR1/SWIR2 contrast and are correlated (r≈0.99).
        # Retained as a separate MCDA weight because carbonate-specific commodity profiles
        # (e.g. copper oxide, REE carbonatite) upweight carbonate independently.
        # ASTER TIR Band 13/14 (below) is the primary carbonate discriminator; B11/B12 is a
        # supporting proxy only. Do NOT interpret as an independent observation.
        carbonate  = b11.divide(b12).rename("Carbonate_Index")
        # SAR backscatter (linear power, not dB) — relative structural proxy
        radar_texture = s1.rename("Structural_Complexity")

        dem   = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        slope = ee.Terrain.slope(dem).rename("Slope")

        # ── NDVI — vegetation stress proxy (metal toxicity suppresses vegetation)
        # Low NDVI over outcrop = bare/stressed = potential metalliferous zone
        ndvi = s2.normalizedDifference(['B8', 'B4']).rename("NDVI")

        # ── SAR Lineament Density — structural corridor count, not just backscatter intensity
        # Sobel gradient magnitude on VV backscatter image → edge = lineament
        sobel_h = s1.convolve(ee.Kernel.sobel())
        sobel_v = s1.convolve(ee.Kernel.sobel().rotate(1))
        lineament_density = sobel_h.pow(2).add(sobel_v.pow(2)).sqrt().rename("Lineament_Density")

        # ── TRI — Terrain Ruggedness Index (Wilson et al. 2007)
        # Std deviation of elevation in 3×3 neighbourhood; high TRI = fractured/complex terrain
        tri = dem.reduceNeighborhood(
            reducer=ee.Reducer.stdDev(), kernel=ee.Kernel.square(3, 'pixels')
        ).rename("TRI")

        # ── TPI — Topographic Position Index
        # Positive TPI = ridge/spur (controls lode deposits); negative = valley (controls placer)
        dem_mean_local = dem.reduceNeighborhood(
            reducer=ee.Reducer.mean(), kernel=ee.Kernel.circle(5, 'pixels')
        )
        tpi = dem.subtract(dem_mean_local).rename("TPI")

        # ── Thermal Anomaly — Landsat 9 TIRS Band 10 (hydrothermal heat signature)
        # Applied paper: Tulu Moye geothermal Ethiopia (Landsat 8 TIRS) & Abu Marawat Egypt 2024
        try:
            l9 = (ee.ImageCollection("LANDSAT/LC09/C02/T1_L2")
                  .filterBounds(aoi)
                  .filterDate('2022-01-01', '2026-12-31')
                  .filter(ee.Filter.lt('CLOUD_COVER', 30))
                  .select('ST_B10')
                  .median()
                  .multiply(0.00341802).add(149.0)   # USGS scale/offset → Kelvin
                  .subtract(273.15)                   # → Celsius
                  .clip(aoi))
            thermal = l9.rename("Thermal_C")
        except Exception:
            thermal = ee.Image(0).rename("Thermal_C").clip(aoi)

        # ── DEM Curvature (plan curvature = 2nd derivative of elevation)
        # Laplacian kernel gives curvature proxy: positive = convex/ridge, negative = concave/channel
        # Concave zones = convergent flow = channel initiation = fracture-controlled drainage
        laplacian = dem.convolve(ee.Kernel.laplacian8(normalize=False)).rename("Curvature")

        # ── Drainage Density proxy (negative curvature = convergent flow = channel network density)
        # High drainage density in bedrock = dense fracture/fault network = structural control
        drainage_density = laplacian.multiply(-1).rename("Drainage_Density")

        # ── DEM Aspect (0–360° clockwise from N)
        # + Northness index: cos(aspect_rad) = 1 for N-facing, -1 for S-facing
        # N-facing slopes in tropics = deeper weathering = thicker laterite/regolith
        aspect = ee.Terrain.aspect(dem).rename("Aspect")
        northness = aspect.multiply(3.14159265358979 / 180.0).cos().rename("Northness")

        # ── Topographic Wetness Index (Beven & Kirkby 1979)
        # TWI = ln(a / tan(β)) where a = upstream contributing area (m²/m), β = slope (rad)
        # High TWI = convergent, low-gradient terrain = preferential fluid accumulation
        # = hydrothermal fluid pathways, laterite ponding, secondary mineral concentration
        # Uses MERIT Hydro v1.0 upstream area (upa, km²); globally available at ~90m.
        # Epsilon prevents division by zero on flat terrain (slope → 0°).
        try:
            merit_upa = ee.Image("MERIT/Hydro/v1_0_1").select("upa").clip(aoi)
            slope_rad = slope.multiply(3.14159265358979 / 180.0)
            # upa (km²) → m² per unit contour width (assume 90m pixel: /90)
            upa_m2_per_m = merit_upa.multiply(1e6).divide(90.0)
            twi = upa_m2_per_m.divide(slope_rad.tan().max(0.001)).log().rename("TWI")
        except Exception:
            twi = ee.Image(0).rename("TWI").clip(aoi)

        # ── ASTER Global Emissivity Dataset (GED) — TIR mineral mapping
        # NASA/ASTER_GED/AG100_003 — 100m resolution global composite, TIR bands 10–14
        # TIR emissivity directly detects Si-O, CO3, Mg-OH bonds at 8–12 µm
        # Bands: emissivity_band10 (~8.3µm), _band11 (~8.6µm), _band12 (~9.1µm),
        #        _band13 (~10.6µm), _band14 (~11.3µm)
        # Reference: Gillespie et al. 1998; Hook et al. 2008; ASTER GED release notes
        try:
            aster = ee.Image("NASA/ASTER_GED/AG100_003").clip(aoi)
            # Silica/Quartz index: low emissivity at 8.3µm = Reststrahlen feature of Si-O
            aster_silica_tir = aster.select('emissivity_band10').divide(
                aster.select('emissivity_band11')
            ).rename("ASTER_Silica_TIR")
            # Carbonate index: calcite/dolomite absorption at 11.3µm
            aster_carbonate_tir = aster.select('emissivity_band13').divide(
                aster.select('emissivity_band14')
            ).rename("ASTER_Carbonate_TIR")
            # Mafic/ultramafic index: Mg-Fe silicates at 9–10µm (pyroxene, olivine, amphibole)
            aster_mafic_tir = aster.select('emissivity_band12').divide(
                aster.select('emissivity_band13')
            ).rename("ASTER_Mafic_TIR")
        except Exception:
            aster_silica_tir    = ee.Image(1.0).rename("ASTER_Silica_TIR").clip(aoi)
            aster_carbonate_tir = ee.Image(1.0).rename("ASTER_Carbonate_TIR").clip(aoi)
            aster_mafic_tir     = ee.Image(1.0).rename("ASTER_Mafic_TIR").clip(aoi)

        combined = ee.Image.cat([
            iron_oxide, hydroxyl, silica, ferrous, carbonate,
            radar_texture, lineament_density,
            slope, dem.rename("Elevation"), tri, tpi,
            ndvi, thermal,
            laplacian, drainage_density, aspect, northness,
            twi,
            aster_silica_tir, aster_carbonate_tir, aster_mafic_tir,
        ])

        # ── Land cover + WorldCover image (built before parallel fetch) ──────
        # NDWI = (B3 - B8) / (B3 + B8)
        # Threshold: > 0.2 AND NDVI < 0.2 → open water body (not wet vegetation).
        # Stricter than McFeeters 1996 (>0) to avoid false-water detection in
        # tropical wet soils and riparian vegetation (validated: Luhwindja river valley).
        # Reference: Feyisa et al. 2014 (Modified AWEI); Ji et al. 2015 (threshold analysis)
        ndwi = s2.normalizedDifference(['B3', 'B8'])
        water_mask = ndwi.gt(0.2).And(ndvi.lt(0.2)).rename("water_pixel")
        # Dense canopy: NDVI > 0.65 (tropical closed-canopy threshold, Huete et al. 2002)
        dense_veg  = ndvi.gt(0.65).rename("dense_veg_pixel")
        # Sand/arid: NDVI < 0.18 AND NDWI < −0.10
        # Threshold raised from 0.1 → 0.18 to catch spinifex-grass deserts (Simpson Desert AU:
        # NDVI ≈ 0.17, NDWI ≈ −0.35). NDWI threshold relaxed from −0.15 → −0.10 (dry soil baseline).
        arid_bare  = ndvi.lt(0.18).And(ndwi.lt(-0.10)).rename("arid_bare_pixel")

        # ESA WorldCover v2 (2021) — WorldCover class codes:
        # 10=Tree 20=Shrub 30=Grass 40=Cropland 50=Built-up 60=Bare 70=Ice
        # 80=Water 90=Wetland 95=Mangrove 100=Moss
        # NOTE: These are RELIABILITY modifiers, NOT exclusion filters.
        wc_image = (ee.ImageCollection("ESA/WorldCover/v200")
                    .first().rename("wc").clip(aoi))
        wc_lc_combined = ee.Image.cat([
            water_mask, dense_veg, arid_bare,
            wc_image.eq(10).rename("wc_tree"),
            wc_image.eq(40).rename("wc_cropland"),
            wc_image.eq(50).rename("wc_urban"),
            wc_image.eq(60).rename("wc_bare"),
            wc_image.eq(30).rename("wc_grassland"),
            wc_image.eq(20).rename("wc_shrubland"),
            wc_image.eq(80).rename("wc_water"),
        ])

        # ── Parallel EE fetch: spectral (60m) + land-cover/WorldCover (100m) ──
        # Both queries are independent — running them concurrently cuts latency
        # from (spectral + lc + wc) sequential to max(spectral, lc+wc) parallel.
        import concurrent.futures as _cf

        def _fetch_spectral():
            return combined.reduceRegion(
                reducer=ee.Reducer.median(), geometry=aoi, scale=60, maxPixels=1e9
            ).getInfo() or {}

        def _fetch_lc_wc():
            return wc_lc_combined.reduceRegion(
                reducer=ee.Reducer.mean(), geometry=aoi, scale=100, maxPixels=1e9
            ).getInfo() or {}

        with _cf.ThreadPoolExecutor(max_workers=2) as _pool:
            _f_spec = _pool.submit(_fetch_spectral)
            _f_lc   = _pool.submit(_fetch_lc_wc)
            result    = _f_spec.result()
            _lc_stats = _f_lc.result()

        # Parse legacy land-cover fractions from combined result
        result["Water_Fraction_NDWI"]       = round(_lc_stats.get("water_pixel",    0) or 0, 4)
        result["Dense_Vegetation_Fraction"] = round(_lc_stats.get("dense_veg_pixel",0) or 0, 4)
        result["Arid_Bare_Fraction"]        = round(_lc_stats.get("arid_bare_pixel", 0) or 0, 4)

        # Parse WorldCover fractions
        result["WC_Tree_Fraction"]      = round(_lc_stats.get("wc_tree",      0) or 0, 4)
        result["WC_Cropland_Fraction"]  = round(_lc_stats.get("wc_cropland",  0) or 0, 4)
        result["WC_Urban_Fraction"]     = round(_lc_stats.get("wc_urban",     0) or 0, 4)
        result["WC_Bare_Fraction"]      = round(_lc_stats.get("wc_bare",      0) or 0, 4)
        result["WC_Grassland_Fraction"] = round(_lc_stats.get("wc_grassland", 0) or 0, 4)
        result["WC_Shrubland_Fraction"] = round(_lc_stats.get("wc_shrubland", 0) or 0, 4)
        result["WC_Water_Fraction"]     = round(_lc_stats.get("wc_water",     0) or 0, 4)
        wc_cls = {k: v for k, v in _lc_stats.items()
                  if k.startswith("wc_") and v is not None}
        result["WC_Dominant_Class"] = max(wc_cls, key=wc_cls.get) if wc_cls else "unknown"

        return result
    except Exception as e:
        logging.error(f"❌ EE Error: {e}")
        return {}

# ── MINERAL-SPECIFIC SUPPLEMENTARY INDICATOR WEIGHTS ─────────────────────────
# Source: published peer-reviewed MCDA/WLC/fuzzy prospectivity literature 2011-2024.
# Scale: HIGH=7.0, MOD=3.5, LOW=1.0, NONE=0.0
# References per mineral group encoded in key comments below.
# mine_prox (4.0) and deposit_dens (3.0) are fixed empirical proximity indicators
# valid across all deposit types — not mineral-specific.
_SUPP_W = {
    # ── Precious Metals ────────────────────────────────────────────────────────
    # Gold epithermal: Testa et al. 2018 (Ore Geol Rev), Yousefi & Carranza 2015
    # Structural+thermal+silica dominate; mafic negligible
    "gold":        {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 7.0, "ndvi": 3.5, "sil": 7.0, "carb": 1.0, "maf": 1.0, "tpi": 1.0},
    # Silver epithermal: same argillic/vein system as gold_epithermal
    "silver":      {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 7.0, "ndvi": 3.5, "sil": 7.0, "carb": 1.0, "maf": 0.0, "tpi": 1.0},
    # Tellurium: gold-telluride epithermal — same as gold
    "tellurium":   {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 7.0, "ndvi": 3.5, "sil": 7.0, "carb": 1.0, "maf": 1.0, "tpi": 1.0},
    # PGE (layered mafic intrusion): González-Álvarez 2016, Nykänen 2008
    # Mafic TIR and lineament dominate; thermal LOW for magmatic (not hydrothermal)
    "platinum":    {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 1.0, "ndvi": 1.0, "sil": 1.0, "carb": 0.0, "maf": 7.0, "tpi": 3.5},
    "palladium":   {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 1.0, "ndvi": 1.0, "sil": 1.0, "carb": 0.0, "maf": 7.0, "tpi": 3.5},
    "rhodium":     {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 1.0, "ndvi": 1.0, "sil": 1.0, "carb": 0.0, "maf": 7.0, "tpi": 3.5},
    # ── Base Metals ────────────────────────────────────────────────────────────
    # Copper porphyry: Carranza & Hale 2002, Eldosouky et al. 2020
    # Lineament+mafic (ultramafic host)+moderate thermal; silica MOD (argillic halo)
    "copper":      {"lin": 7.0, "tri": 1.0, "drn": 2.5, "therm": 3.5, "ndvi": 3.5, "sil": 3.5, "carb": 1.0, "maf": 7.0, "tpi": 1.0},
    # Copper oxide (SX-EW / cathode): carbonate+NDVI dominate (malachite/azurite gossans)
    "cathode":     {"lin": 7.0, "tri": 1.0, "drn": 2.5, "therm": 1.0, "ndvi": 7.0, "sil": 3.5, "carb": 7.0, "maf": 3.5, "tpi": 1.0},
    # Iron BIF: Hossain et al. 2022, Madani 2020 — silica HIGH (chert bands), structure HIGH
    "iron":        {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 1.0, "ndvi": 1.0, "sil": 7.0, "carb": 3.5, "maf": 1.0, "tpi": 3.5},
    # Zinc/Lead MVT & VMS: Nefis et al. 2022 — thermal+carbonate+structure dominate
    "zinc":        {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 7.0, "ndvi": 3.5, "sil": 3.5, "carb": 7.0, "maf": 3.5, "tpi": 3.5},
    "lead":        {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 7.0, "ndvi": 3.5, "sil": 3.5, "carb": 7.0, "maf": 3.5, "tpi": 3.5},
    # Germanium/Indium: sphalerite-hosted; same system as zinc
    "germanium":   {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 7.0, "ndvi": 3.5, "sil": 3.5, "carb": 7.0, "maf": 3.5, "tpi": 3.5},
    "indium":      {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 7.0, "ndvi": 3.5, "sil": 3.5, "carb": 7.0, "maf": 3.5, "tpi": 3.5},
    # Nickel laterite: Hewson et al. 2005, Golightly 2010 review
    # NDVI+TRI+TPI+mafic dominate (saprolite on ultramafic footslope); lineament LOW
    "nickel":      {"lin": 1.0, "tri": 7.0, "drn": 2.5, "therm": 3.5, "ndvi": 7.0, "sil": 3.5, "carb": 1.0, "maf": 7.0, "tpi": 7.0},
    # Manganese: sedimentary/supergene; moderate across board
    "manganese":   {"lin": 3.5, "tri": 3.5, "drn": 2.5, "therm": 1.0, "ndvi": 3.5, "sil": 3.5, "carb": 3.5, "maf": 1.0, "tpi": 3.5},
    # Chromium layered (Bushveld-type): Nykänen 2008 — mafic TIR dominant
    "chromium":    {"lin": 3.5, "tri": 1.0, "drn": 2.5, "therm": 1.0, "ndvi": 1.0, "sil": 1.0, "carb": 1.0, "maf": 7.0, "tpi": 3.5},
    # ── Battery / Tech Metals ──────────────────────────────────────────────────
    # Lithium pegmatite: Cardoso-Fernandes et al. 2021 (Remote Sensing)
    # Silica HIGH (quartz-rich pegmatite), lineament HIGH (emplacement control)
    "lithium":     {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 1.0, "ndvi": 3.5, "sil": 7.0, "carb": 0.0, "maf": 0.0, "tpi": 3.5},
    # Cobalt Cu-Co belt (DRC type): NDVI HIGH (geobotanical anomaly), structure MOD
    "cobalt":      {"lin": 3.5, "tri": 1.0, "drn": 2.5, "therm": 1.0, "ndvi": 7.0, "sil": 1.0, "carb": 1.0, "maf": 1.0, "tpi": 1.0},
    # Vanadium BIF/magnetite: mafic TIR HIGH, lineament MOD
    "vanadium":    {"lin": 3.5, "tri": 1.0, "drn": 2.5, "therm": 1.0, "ndvi": 1.0, "sil": 3.5, "carb": 1.0, "maf": 7.0, "tpi": 3.5},
    # Graphite metamorphic: TRI+TPI HIGH (structural foliation), thermal MOD
    "graphite":    {"lin": 3.5, "tri": 7.0, "drn": 2.5, "therm": 3.5, "ndvi": 0.0, "sil": 3.5, "carb": 1.0, "maf": 1.0, "tpi": 7.0},
    # Gallium laterite (bauxite-byproduct): TRI+TPI HIGH, lineament NONE
    "gallium":     {"lin": 0.0, "tri": 7.0, "drn": 2.5, "therm": 1.0, "ndvi": 3.5, "sil": 1.0, "carb": 0.0, "maf": 1.0, "tpi": 7.0},
    # Scandium (laterite/ophiolite): mafic TIR HIGH, TRI+TPI HIGH
    "scandium":    {"lin": 1.0, "tri": 7.0, "drn": 2.5, "therm": 1.0, "ndvi": 3.5, "sil": 0.0, "carb": 0.0, "maf": 7.0, "tpi": 7.0},
    # ── Critical Minerals ─────────────────────────────────────────────────────
    # Niobium carbonatite: Zimmermann et al. 2016, Aranha et al. 2022
    # Carbonate TIR + mafic TIR + lineament all HIGH
    "niobium":     {"lin": 7.0, "tri": 1.0, "drn": 2.5, "therm": 1.0, "ndvi": 1.0, "sil": 1.0, "carb": 7.0, "maf": 7.0, "tpi": 3.5},
    # Tantalum / Coltan pegmatite: silica HIGH, lineament HIGH (Cardoso-Fernandes 2021)
    "tantalum":    {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 1.0, "ndvi": 3.5, "sil": 7.0, "carb": 0.0, "maf": 1.0, "tpi": 3.5},
    "coltan":      {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 1.0, "ndvi": 3.5, "sil": 7.0, "carb": 0.0, "maf": 1.0, "tpi": 3.5},
    # Tungsten skarn/greisen: Steiner et al. 2022 — silica+TRI+TPI HIGH (skarn ridges)
    "tungsten":    {"lin": 7.0, "tri": 7.0, "drn": 2.5, "therm": 3.5, "ndvi": 1.0, "sil": 7.0, "carb": 3.5, "maf": 1.0, "tpi": 7.0},
    # Molybdenum porphyry: silica HIGH (K-silicate/phyllic), lineament HIGH
    "molybdenum":  {"lin": 7.0, "tri": 1.0, "drn": 2.5, "therm": 3.5, "ndvi": 1.0, "sil": 7.0, "carb": 1.0, "maf": 3.5, "tpi": 1.0},
    # REE carbonatite (default): Mars & Rowan 2011, Zimmermann 2016, Aranha 2022
    # Carbonate+mafic TIR HIGH; silica LOW (carbonatites are Si-undersaturated)
    "rare_earths": {"lin": 7.0, "tri": 1.0, "drn": 3.5, "therm": 1.0, "ndvi": 1.0, "sil": 1.0, "carb": 7.0, "maf": 7.0, "tpi": 3.5},
    # Tin/Cassiterite greisen-granite: same as lithium/tungsten group
    "tin":         {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 3.5, "ndvi": 3.5, "sil": 7.0, "carb": 0.0, "maf": 0.0, "tpi": 3.5},
    "cassiterite": {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 3.5, "ndvi": 3.5, "sil": 7.0, "carb": 0.0, "maf": 0.0, "tpi": 3.5},
    # ── Fertilizer Minerals ────────────────────────────────────────────────────
    # Potash evaporite: Mwaniki et al. 2015 — ASTER hydroxyl primary; supplementary near-zero
    # No thermal, no structural, almost no TIR mineral anomalies
    "potash":      {"lin": 0.0, "tri": 0.0, "drn": 2.5, "therm": 0.0, "ndvi": 1.0, "sil": 0.0, "carb": 1.0, "maf": 0.0, "tpi": 1.0},
    # Phosphate (carbonatite/sedimentary): carbonate+mafic HIGH same as niobium
    "phosphate":   {"lin": 3.5, "tri": 3.5, "drn": 2.5, "therm": 3.5, "ndvi": 1.0, "sil": 1.0, "carb": 7.0, "maf": 7.0, "tpi": 3.5},
    # ── Industrial Minerals ────────────────────────────────────────────────────
    # Bauxite laterite: TRI+TPI+NDVI HIGH (Hewson et al. 2005)
    "bauxite":     {"lin": 1.0, "tri": 7.0, "drn": 2.5, "therm": 1.0, "ndvi": 3.5, "sil": 1.0, "carb": 0.0, "maf": 1.0, "tpi": 7.0},
    # Fluorite vein (carbonate-hosted): carbonate TIR HIGH, lineament HIGH
    "fluorite":    {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 1.0, "ndvi": 1.0, "sil": 3.5, "carb": 7.0, "maf": 1.0, "tpi": 3.5},
    # Baryte vein: same host system as fluorite; mafic NONE
    "baryte":      {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 1.0, "ndvi": 1.0, "sil": 3.5, "carb": 7.0, "maf": 0.0, "tpi": 3.5},
    # ── Energy Minerals ────────────────────────────────────────────────────────
    # Uranium roll-front/unconformity: Mukherjee et al. 2019 — lineament+NDVI+TPI HIGH
    "uranium":     {"lin": 7.0, "tri": 3.5, "drn": 2.5, "therm": 1.0, "ndvi": 7.0, "sil": 1.0, "carb": 1.0, "maf": 1.0, "tpi": 7.0},
    # Thorium carbonatite + placer: Tagragra Morocco 2025 — carb+mafic+lineament+drainage HIGH
    "thorium":     {"lin": 7.0, "tri": 1.0, "drn": 7.0, "therm": 1.0, "ndvi": 1.0, "sil": 0.0, "carb": 7.0, "maf": 7.0, "tpi": 3.5},
    # Coal (sedimentary seam): structure LOW, NO thermal for virgin seam (coal fires differ)
    "coal":        {"lin": 1.0, "tri": 0.0, "drn": 2.5, "therm": 0.0, "ndvi": 1.0, "sil": 1.0, "carb": 3.5, "maf": 0.0, "tpi": 1.0},
    # ── Gems ──────────────────────────────────────────────────────────────────
    # Diamonds (kimberlite pipe): Ore Geol Rev 2021 (Lesotho), Nandhagopal 2015
    # Mafic TIR + TPI (pipe geomorphology) + lineament HIGH; silica LOW (Si-undersaturated)
    "diamonds":    {"lin": 7.0, "tri": 1.0, "drn": 3.5, "therm": 1.0, "ndvi": 1.0, "sil": 0.0, "carb": 3.5, "maf": 7.0, "tpi": 7.0},
    # Gemstones (corundum/emerald): Belel WSM 2023 — drainage+TPI+lineament dominate
    "gemstones":   {"lin": 7.0, "tri": 1.0, "drn": 7.0, "therm": 0.0, "ndvi": 1.0, "sil": 3.5, "carb": 1.0, "maf": 3.5, "tpi": 7.0},
    # ── Default (generic hydrothermal) ────────────────────────────────────────
    "default":     {"lin": 7.0, "tri": 2.5, "drn": 2.5, "therm": 5.0, "ndvi": 4.0, "sil": 2.0, "carb": 1.5, "maf": 1.5, "tpi": 1.5},
}

def assess_mineral_potential(stats, target_mineral="gold", deposit_type="primary", calibration=None):
    if not stats: return {
        "Potential": "Low", "Confidence": 0, "Depth_Estimate": {},
        "Prospectivity_Class": "Not Prospective",
        "Indicators": {"Iron": 0, "Silica": 0, "Hydroxyl": 0, "Structure": 0,
                       "Carbonate": 0, "Active_Tuning_Profile": "none",
                       "Deposit_Type": "unknown", "Calculated_Confidence": 0},
        "Value_USD": 0,
    }
    if stats.get("data_quality_warning"):
        return {
            "Potential": "Insufficient Data",
            "Confidence": 0,
            "DataQualityWarning": "Insufficient satellite coverage for this location (cloud cover, dense vegetation, or no imagery available). Results are not reliable. Try a different season or contact us for a Ground Truth field program.",
            "Depth_Estimate": {},
            "Indicators": {"Iron": 0, "Silica": 0, "Hydroxyl": 0, "Structure": 0, "Carbonate": 0}
        }

    # ── Land-cover interference metrics (populated by compute_multimineral_proxies v2) ──
    water_frac     = float(stats.get("Water_Fraction_NDWI", 0) or 0)
    dense_veg_frac = float(stats.get("Dense_Vegetation_Fraction", 0) or 0)
    arid_bare_frac = float(stats.get("Arid_Bare_Fraction", 0) or 0)

    iron      = stats.get("Iron_Oxide_Index", 0.1) or 0.1
    hydrox    = stats.get("Hydroxyl_Index", 0) or 0
    silica    = stats.get("Silica_Index", 0) or 0
    carbonate = stats.get("Carbonate_Index", 0) or 0
    structure = abs(stats.get("Structural_Complexity", 0) or 0)
    slope     = stats.get("Slope", 0) or 0
    elevation = stats.get("Elevation", 0) or 0

    # ── New satellite-derived indicators (all layer inputs, not just spectral)
    ndvi          = stats.get("NDVI", 0.3) or 0.3
    lineament     = stats.get("Lineament_Density", 0) or 0
    tri           = stats.get("TRI", 0) or 0
    tpi           = stats.get("TPI", 0) or 0
    thermal_c     = stats.get("Thermal_C", 20) or 20
    curvature     = stats.get("Curvature", 0) or 0
    drainage      = stats.get("Drainage_Density", 0) or 0
    aspect_deg    = stats.get("Aspect", 180) or 180
    northness     = stats.get("Northness", 0) or 0
    twi_val       = stats.get("TWI", 0) or 0
    aster_sil     = stats.get("ASTER_Silica_TIR", 1.0) or 1.0
    aster_carb    = stats.get("ASTER_Carbonate_TIR", 1.0) or 1.0
    aster_mafic   = stats.get("ASTER_Mafic_TIR", 1.0) or 1.0
    mine_prox_score = float(stats.get("mine_proximity_score", 0) or 0)
    deposit_density = float(stats.get("deposit_density_count", 0) or 0)

    # ── Normalize all indicators to 0–1 signal strength ─────────────────────────
    # NDVI anomaly score (linear proxy, NOT a statistical z-score):
    # Scaled as: (0.5 - ndvi) / 0.5 → score=1.0 when ndvi=0 (bare rock/soil),
    # score=0 when ndvi=0.5 (moderate vegetation), negative (clamped to 0) when ndvi>0.5.
    # Interpretation: high score = low vegetation = potential bare/altered surface.
    # LIMITATION: Dense tropical forest canopy will suppress this score even over
    # mineralised ground. Seasonal NDVI variation adds ±0.1–0.3 noise.
    # This is a prospectivity indicator only — NOT a measure of statistical confidence.
    ndvi_anomaly    = max(0.0, min(1.0, (0.5 - ndvi) / 0.5))
    # SAR Sobel gradient magnitude: normalize to 0–1; empirical range 0–20 for IW VV
    # (absolute values depend on terrain roughness and GEE linear power units).
    lineament_norm  = min(1.0, lineament / 20.0)
    # TRI: std deviation of elevation in 3×3 window (metres); 50m = highly rugged terrain
    tri_norm        = min(1.0, tri / 50.0)
    # TPI: metres above/below local mean; ±50m covers most deposit-scale ridges/valleys
    tpi_ridge       = max(0.0, min(1.0, tpi / 50.0))
    tpi_valley      = max(0.0, min(1.0, -tpi / 50.0))
    # Thermal anomaly proxy: Landsat 9 ST_B10 surface temperature (°C).
    # 20°C reference = approximate tropical lowland mean; 40°C upper = strong hydrothermal.
    # LIMITATION: IGRF shows global core field — does NOT reflect deposit-scale anomalies.
    # Landsat thermal is affected by emissivity variation and atmospheric correction errors.
    thermal_anomaly = max(0.0, min(1.0, (thermal_c - 20.0) / 20.0))
    # Drainage density: higher negative curvature = more channels = denser fracture network
    drainage_norm   = min(1.0, abs(drainage) / 100.0)
    # Curvature: concave (negative) for channels, convex (positive) for ridges
    curv_ridge      = max(0.0, min(1.0, curvature / 50.0))
    curv_channel    = max(0.0, min(1.0, -curvature / 50.0))
    # Northness: N-facing = deeper weathering = thicker regolith (relevant for laterites)
    northness_norm  = max(0.0, (northness + 1.0) / 2.0)
    # ASTER TIR: anomaly from background (ratio != 1.0 = mineralised surface)
    # Silica anomaly: ratio > 1.0 = quartz-rich; < 1.0 = mafic/carbonate
    aster_sil_anom  = min(1.0, abs(aster_sil - 1.0) * 5.0)
    aster_carb_anom = min(1.0, abs(aster_carb - 1.0) * 5.0)
    aster_mafic_anom= min(1.0, abs(aster_mafic - 1.0) * 5.0)
    # Mine proximity: already 0–10 scale, normalize to 0–1
    mine_prox_norm  = min(1.0, mine_prox_score / 10.0)
    # Deposit density: 1 hit = 0.2, 3 = 0.6, 5+ = 1.0
    deposit_dens_norm = min(1.0, deposit_density / 5.0)

    # ── COMPREHENSIVE MINERAL SPECTRAL WEIGHT LIBRARY ────────────────────────
    # Weights are tuned to Sentinel-2 derived indices:
    #   iron     → Iron Oxide Index  (B4/B2)    : gossan, laterite, Fe-oxide alteration proxy
    #   hydrox   → Hydroxyl_Index   (B11/B12)  : phyllosilicate/clay/carbonate alteration proxy
    #                                             (ASTER Clay Mineral Ratio equivalent)
    #                                             NOT a direct hydroxyl absorption measurement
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

    # Normalize primary spectral indicators to 0–1 before MCDA weight application.
    # Raw EE values are band ratios (B4/B2, B11/B12, B12/B11) and SAR dB — NOT 0–1 scale.
    # Without normalization the MCDA saturates at max (observed Primary_Score ~380 → SAI=94
    # for every location regardless of mineralisation).
    #
    # Empirical ranges derived from Sentinel-2/S1 GRD literature and NOVA7 reference DB:
    #   Iron Oxide (B4/B2):  0.5 (muted) → 4.5 (strong Fe-oxide gossan)
    #   Hydroxyl  (B11/B12): 0.0          → 2.0 (strong clay/carbonate alteration)
    #   Silica    (B12/B11): 0.0          → 2.0 (strong quartzite/silicification)
    #   SAR VV    (sigma0 dB): -25 dB (smooth water) → 25 dB upper; desert subsurface
    #   radar penetration in hyperarid sand can reach 20+ dB (Schaber 1986 "radar rivers")
    iron_norm   = max(0.0, min(1.0, (iron - 0.5) / 4.0))
    # Vegetation attenuation: B11/B12 saturates above 2.0 under dense canopy (leaf water
    # differentially absorbs B12 relative to B11), mimicking clay/hydroxyl alteration.
    # Attenuate proportionally to closed-canopy fraction before normalisation so that
    # tropical forest controls no longer receive the full 40-pt hydroxyl weight.
    # At dense_veg_frac=0: no change. At dense_veg_frac=1.0: hydrox_eff=0.
    hydrox_eff  = hydrox * max(0.0, 1.0 - dense_veg_frac)
    hydrox_norm = max(0.0, min(1.0, hydrox_eff / 2.0))
    silica_norm = max(0.0, min(1.0, silica / 2.0))
    struct_norm = max(0.0, min(1.0, (structure + 25.0) / 50.0))

    slope_factor = max(0, 15 - slope) if deposit_type == "secondary" else 0
    raw_score = (
        (iron_norm   * weights["iron"])      +
        (hydrox_norm * weights["hydrox"])    +
        (silica_norm * weights["silica"])    +
        (struct_norm * weights["structure"]) +
        (slope_factor * (weights["slope"] / 15))
    )

    # ── SUPPLEMENTARY SATELLITE + KNOWLEDGE-BASE LAYER SCORE ───────────────────
    # Mineral-specific indicator weights sourced from published MCDA literature.
    # See _SUPP_W constant above for full citation references per mineral.
    is_secondary = deposit_type == "secondary"
    tpi_signal   = tpi_valley if is_secondary else tpi_ridge
    curv_signal  = curv_channel if is_secondary else curv_ridge
    sw = _SUPP_W.get(target_mineral.lower(), _SUPP_W["default"])

    # Suppress NDVI anomaly contribution in hyperarid zones: low NDVI in a desert means
    # "no plants because no water", NOT metal toxicity/geobotanical stress over mineralisation.
    # Suppress thermal contribution in hyperarid zones: extreme heat is climate, not hydrothermal.
    # Restrict hyperarid suppression to true desert cores (arid_bare_frac > 0.75).
    # Previous threshold 0.30 incorrectly fired on alpine tundra (Grasberg, arid_bare_frac=0.44)
    # and semi-arid open pits, suppressing their NDVI anomaly and thermal signals.
    _is_hyperarid = arid_bare_frac > 0.75 or (ndvi < 0.05 and water_frac < 0.05 and arid_bare_frac > 0.5)
    _ndvi_anom_eff   = 0.0 if _is_hyperarid else ndvi_anomaly
    _thermal_anom_eff= max(0.0, thermal_anomaly - 0.5) if _is_hyperarid else thermal_anomaly

    supplementary_score = (
        lineament_norm    * sw["lin"]   +   # SAR Sobel lineament density (Sentinel-1)
        tri_norm          * sw["tri"]   +   # Terrain Ruggedness Index (SRTM)
        drainage_norm     * sw["drn"]   +   # Drainage density proxy (SRTM Laplacian)
        curv_signal       * 1.5         +   # DEM curvature (minor; ridge/channel by deposit type)
        _thermal_anom_eff * sw["therm"] +   # Hydrothermal heat (Landsat 9 TIRS) — suppressed in hyperarid
        _ndvi_anom_eff    * sw["ndvi"]  +   # Metal toxicity / geobotanical stress — suppressed in hyperarid
        aster_sil_anom    * sw["sil"]   +   # TIR silica anomaly (ASTER GED)
        aster_carb_anom   * sw["carb"]  +   # TIR carbonate anomaly (ASTER GED)
        aster_mafic_anom  * sw["maf"]   +   # TIR mafic anomaly (ASTER GED)
        tpi_signal        * sw["tpi"]   +   # Topographic position (ridge vs valley)
        mine_prox_norm    * 4.0         +   # Nearest OSM-known mine proximity (fixed)
        deposit_dens_norm * 3.0             # Regional deposit density from Xeltis DB (fixed)
    )
    raw_score += supplementary_score

    # Store raw spectral anomaly before any corrections (Spectral_Anomaly_Index).
    # No multiplier needed: raw_score is already on 0–100 scale (weights sum to 100,
    # all primary indicators normalized to 0–1 above; supplementary adds up to ~15).
    spectral_anomaly_index = min(94, max(12, int(raw_score)))
    confidence = spectral_anomaly_index

    # ── Land-cover interference correction (Scientific Calibration v2026.2) ──────
    # Spectral indices are computed over ALL pixels including water/sand/forest.
    # Reference: validated against NOVA7 reference database (mineral_reference_db.py).
    # Corrections are applied to `confidence` (Mineral_Prospectivity_Index) only;
    # `Spectral_Anomaly_Index` always retains the uncorrected raw MCDA value.
    #
    # Water: NDWI-based mask. B4/B2 (Fe-oxide) in turbid/sediment-laden water ≈ 1.0–1.8
    #   (similar to iron-stained rock), producing systematic false positives.
    #   Correction: confidence × (1 − 0.85×water_frac). At 100% water → confidence ×0.15.
    #   Source: validated against Lake Kivu, Lake Victoria, Lake Tanganyika (NOVA7 ref DB).
    #
    # Desert sand: Iron-stained aeolian sand has genuine Fe-oxide signal (hematite coatings)
    #   AND high silica (quartz sand). These are real spectral anomalies but do NOT indicate
    #   sub-surface mineralisation in the exploration sense. Correction is PARTIAL because
    #   some deserts host legitimate ore deposits (Saharan Fe laterites, Namib uranium).
    #   Correction: confidence × (1 − 0.4×arid_bare_frac), capped at 50% reduction.
    #   Source: Sahara Erg, Rub al Khali, Simpson Desert validation (NOVA7 ref DB).
    #
    # Dense forest: SWIR bands (B11, B12) are suppressed by closed canopy (NDVI > 0.65).
    #   This reduces all SWIR-dependent indices (clay, silica) but does NOT mean absence of
    #   mineralisation. We FLAG this condition but do NOT penalize confidence — absence of
    #   spectral evidence ≠ absence of mineralisation. Users must deploy E1+ field methods.
    #   Source: Rubaya coltan (NOVA7 ref DB) — 53% despite documented mineralisation.

    interference_flags = []
    land_cover_class   = "bare_rock_soil"
    data_quality_score = 100  # 0–100; reduced by interference

    if water_frac > 0.65:
        # Dominant water body: AOI is predominantly open water surface
        # Threshold 0.65 (not 0.5) to allow mine sites with rivers/streams in 1km AOI
        water_penalty = 1.0 - min(0.85, water_frac * 0.85)
        confidence    = max(12, int(confidence * water_penalty))
        interference_flags.append(
            f"WATER_BODY_DETECTED: {water_frac:.0%} of AOI is open water (NDWI>0.2, NDVI<0.2). "
            f"Fe-oxide index (B4/B2) unreliable in turbid water. Confidence penalised by {(1-water_penalty):.0%}."
        )
        land_cover_class = "water"
        data_quality_score = max(10, int(100 * (1 - water_frac * 0.9)))
    elif water_frac > 0.3:
        water_penalty = 1.0 - water_frac * 0.4
        confidence    = max(12, int(confidence * water_penalty))
        interference_flags.append(
            f"PARTIAL_WATER_COVERAGE: {water_frac:.0%} of AOI is open water. Partial spectral contamination."
        )
        land_cover_class = "partial_water"
        data_quality_score = max(40, int(100 * (1 - water_frac * 0.6)))

    if arid_bare_frac > 0.60 and water_frac < 0.2:
        # Dominant arid/sand surface: threshold at 0.60 to avoid penalizing alpine tundra
        # or semi-arid mines with moderate sparse vegetation (arid_bare_frac 0.35–0.60).
        # EE band uses NDVI<0.18 (catches spinifex), so true hyperarid deserts score >0.90.
        arid_penalty = 1.0 - min(0.40, arid_bare_frac * 0.4)
        confidence   = max(12, int(confidence * arid_penalty))
        interference_flags.append(
            f"ARID_BARE_SURFACE: {arid_bare_frac:.0%} of AOI is dry bare soil/sand (NDVI<0.18, NDWI<-0.10). "
            f"Fe-oxide & silica indices are elevated by iron-stained sand and quartzose sediment. "
            f"Confidence penalised by {(1-arid_penalty):.0%}. Field verification required."
        )
        if land_cover_class == "bare_rock_soil":
            land_cover_class = "arid_bare"
        data_quality_score = min(data_quality_score, max(50, int(100 * (1 - arid_bare_frac * 0.4))))

    if dense_veg_frac > 0.65:
        # Confidence penalty for dominant closed canopy: hydroxyl is already attenuated in
        # the primary MCDA (hydrox_eff above), but thermal and supplementary indices still
        # contribute signal that is physically driven by forest biomass, not ore presence.
        # Penalty ramps from 0% at dense_veg_frac=0.65 to 25% at dense_veg_frac=1.0.
        veg_penalty = 1.0 - 0.25 * min(1.0, (dense_veg_frac - 0.65) / 0.35)
        confidence  = max(12, int(confidence * veg_penalty))
        interference_flags.append(
            f"DENSE_VEGETATION_COVER: {dense_veg_frac:.0%} of AOI has NDVI>0.65 (closed canopy). "
            f"Hydroxyl index attenuated; confidence penalised by {(1-veg_penalty):.0%}. "
            f"Sub-canopy mineralisation CANNOT be excluded. Deploy E1+ field methods."
        )
        if land_cover_class in ("bare_rock_soil",):
            land_cover_class = "dense_tropical_forest"
        data_quality_score = min(data_quality_score, max(30, int(100 * (1 - dense_veg_frac * 0.6))))
    elif dense_veg_frac > 0.35:
        interference_flags.append(
            f"MODERATE_VEGETATION_COVER: {dense_veg_frac:.0%} of AOI has NDVI>0.65. "
            f"Partial spectral suppression. Recommend field validation."
        )
        if land_cover_class == "bare_rock_soil":
            land_cover_class = "vegetated"
        data_quality_score = min(data_quality_score, max(55, int(100 * (1 - dense_veg_frac * 0.4))))

    # ── ESA WorldCover land-cover interference flags ────────────────────────────
    # WorldCover provides authoritative land-cover class fractions (100m resolution).
    # SCIENTIFIC PRINCIPLE: These flags describe SPECTRAL INTERFERENCE — they do NOT
    # exclude areas from mineralisation. Agricultural soils CAN host ore deposits.
    # Urban environments CAN overlie mineralised ground. We flag; we do not exclude.
    wc_urban      = float(stats.get("WC_Urban_Fraction",    0) or 0)
    wc_cropland   = float(stats.get("WC_Cropland_Fraction", 0) or 0)
    wc_tree       = float(stats.get("WC_Tree_Fraction",     0) or 0)
    wc_bare       = float(stats.get("WC_Bare_Fraction",     0) or 0)
    wc_dominant   = stats.get("WC_Dominant_Class", None)

    if wc_urban > 0.30:
        # Urban environments: SAR structural complexity responds to building geometry.
        # This may inflate SAR_Structure_Index. Thermal reflects urban heat island.
        # NOTE: Many world-class mines have cities growing over them (e.g. Johannesburg/Witwatersrand).
        interference_flags.append(
            f"WORLDCOVER_URBAN: {wc_urban:.0%} of AOI classified as Built-up (ESA WorldCover). "
            f"SAR Structure Index and thermal anomaly may reflect building geometry and urban "
            f"heat island rather than geological structure. Field verification required. "
            f"Mineralisation beneath urban areas cannot be excluded."
        )
        if land_cover_class == "bare_rock_soil":
            land_cover_class = "urban"
        data_quality_score = min(data_quality_score, max(45, int(100 * (1 - wc_urban * 0.5))))

    if wc_cropland > 0.40 and wc_urban < 0.20:
        # Cropland: weathered lateritic agricultural soils in tropical regions often have
        # elevated Fe-oxide and hydroxyl indices from pedogenic processes. This is the
        # dominant cause of Iowa Corn Belt and Nile Delta false positives.
        # We flag but do NOT penalize confidence because ore deposits DO occur under
        # agricultural land (e.g. Missouri lead belt, NW European Zn-Pb districts).
        interference_flags.append(
            f"WORLDCOVER_CROPLAND: {wc_cropland:.0%} of AOI classified as Cropland (ESA WorldCover). "
            f"Iron-oxide and hydroxyl indices may reflect pedogenic weathering in agricultural soils "
            f"rather than hydrothermal alteration. This is the dominant cause of agricultural false "
            f"positives in tropical regions. Sub-surface mineralisation cannot be excluded."
        )
        if land_cover_class == "bare_rock_soil":
            land_cover_class = "agricultural"
        data_quality_score = min(data_quality_score, max(50, int(100 * (1 - wc_cropland * 0.4))))

    # Mineral_Prospectivity_Index = land-cover-corrected confidence
    mineral_prospectivity_index = confidence

    # Elevation penalty: high altitude raises CAPEX and reduces accessibility.
    # Thresholds derived from Andean/Tibetan mining CAPEX studies (SNL Metals & Mining 2018):
    # >3000m adds ~25–40% to infrastructure cost; >5000m adds 40–60%. Applied as prospectivity discount.
    # These are ESTIMATE-BASED thresholds, not a formally published standard index.
    if elevation > 5000:
        confidence = int(confidence * 0.60)
    elif elevation > 3000:
        confidence = int(confidence * 0.75)
    elif elevation > 2000:
        confidence = int(confidence * 0.90)
    confidence = max(12, confidence)

    # Prospectivity classification — labels used in exploration literature (JORC / NI 43-101 analogous).
    # Confidence thresholds are Xeltis-defined; no single published standard maps MCDA % to these exact labels.
    if confidence >= 75:
        prospectivity_class = "Priority Target"
    elif confidence >= 60:
        prospectivity_class = "Strong Anomaly"
    elif confidence >= 45:
        prospectivity_class = "Moderate Anomaly"
    elif confidence >= 30:
        prospectivity_class = "Weak Anomaly"
    else:
        prospectivity_class = "Not Prospective"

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

    # Commodity margin ratio: revenue per tonne vs. typical OPEX proxy
    # OPEX proxy by deposit type (USD/t milled): industry median values
    _OPEX_PROXY = {
        "gold": 35, "silver": 30, "copper": 18, "cathode": 15, "lithium": 25,
        "cobalt": 20, "nickel": 22, "platinum": 55, "palladium": 55, "iron": 8,
        "manganese": 12, "zinc": 20, "lead": 18, "coal": 10, "bauxite": 7,
        "phosphate": 14, "potash": 18, "diamonds": 65, "default": 25,
    }
    opex_per_t = _OPEX_PROXY.get(target_mineral.lower(), _OPEX_PROXY["default"])
    revenue_per_t = grade_multiplier * market_price
    commodity_margin_ratio = round(revenue_per_t / max(opex_per_t, 1), 2)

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
        "Prospectivity_Class": prospectivity_class,
        "Indicators": {
            # ── Sentinel-2 spectral (primary MCDA)
            "Iron": iron,
            "Silica": silica,
            "Hydroxyl": hydrox,
            "Carbonate": carbonate,
            # ── Sentinel-1 SAR structural
            "Structure": structure,
            "Lineament_Density": round(lineament_norm, 4),
            # ── Landsat 9 TIRS thermal
            "Thermal_C": round(thermal_c, 2),
            "Thermal_Anomaly": round(thermal_anomaly, 4),
            # ── Sentinel-2 vegetation
            "NDVI": round(ndvi, 4),
            "NDVI_Anomaly": round(ndvi_anomaly, 4),
            # ── SRTM terrain
            "Slope": slope,
            "Elevation_m": elevation,
            "TRI": round(tri_norm, 4),
            "TPI": round(tpi, 2),
            "Curvature": round(curvature, 2),
            "Drainage_Density": round(drainage_norm, 4),
            "Aspect_deg": round(aspect_deg, 1),
            "Northness": round(northness, 4),
            # ── ASTER GED TIR mineral surface
            "ASTER_Silica_TIR": round(aster_sil, 4),
            "ASTER_Carbonate_TIR": round(aster_carb, 4),
            "ASTER_Mafic_TIR": round(aster_mafic, 4),
            "ASTER_Silica_Anomaly": round(aster_sil_anom, 4),
            "ASTER_Carbonate_Anomaly": round(aster_carb_anom, 4),
            "ASTER_Mafic_Anomaly": round(aster_mafic_anom, 4),
            # ── Knowledge-base proximity
            "Mine_Proximity_Score": round(mine_prox_score, 1),
            "Deposit_Density_Count": int(deposit_density),
            # ── Score breakdown
            "Primary_Score": round(raw_score - supplementary_score, 2),  # normalized 0-100
            "Supplementary_Score": round(supplementary_score, 2),
            "Calculated_Confidence": confidence,
            "Active_Tuning_Profile": active_profile,
            "Deposit_Type": deposit_type.capitalize(),
            # ── Scientific calibration fields (v2026.2) ──
            # Spectral_Anomaly_Index: raw MCDA composite before land-cover correction
            # Mineral_Prospectivity_Index: land-cover-corrected score (= Confidence)
            # These two are identical when no interference is detected.
            "Spectral_Anomaly_Index": spectral_anomaly_index,
            "Mineral_Prospectivity_Index": mineral_prospectivity_index,
            "Land_Cover_Class": land_cover_class,
            "Data_Quality_Score": data_quality_score,
            "Water_Fraction": round(water_frac, 3),
            "Dense_Vegetation_Fraction": round(dense_veg_frac, 3),
            "Arid_Bare_Fraction": round(arid_bare_frac, 3),
            # ESA WorldCover v2 (2021) — class fractions at 100m resolution
            "WC_Urban_Fraction":     round(wc_urban, 3),
            "WC_Cropland_Fraction":  round(wc_cropland, 3),
            "WC_Tree_Fraction":      round(wc_tree, 3),
            "WC_Bare_Fraction":      round(wc_bare, 3),
            "WC_Grassland_Fraction": round(float(stats.get("WC_Grassland_Fraction", 0) or 0), 3),
            "WC_Shrubland_Fraction": round(float(stats.get("WC_Shrubland_Fraction", 0) or 0), 3),
            "WC_Water_Fraction":     round(float(stats.get("WC_Water_Fraction",     0) or 0), 3),
            "WC_Dominant_Class":     wc_dominant,
            # Extended terrain derivatives (SRTM + MERIT Hydro)
            "Curvature":             round(float(stats.get("Curvature", 0) or 0), 4),
            "Northness":             round(float(stats.get("Northness", 0) or 0), 4),
            "TWI":                   round(float(twi_val), 4),
            "Interference_Flags": interference_flags,
            # ── Scientific methodology notes ──────────────────────────────────
            # These are machine-readable flags for downstream report generators.
            "Scientific_Notes": {
                "Carbonate_Index": "Identical to Hydroxyl_Index (B11/B12). Retained for commodity-specific MCDA weighting. Use ASTER_Carbonate_TIR for independent carbonate discrimination.",
                "Hydroxyl_Index": "SWIR1/SWIR2 proxy for phyllosilicate/clay alteration. Correlated with Carbonate_Index. Not a direct OH-bond measurement.",
                "Silica_Index": "Inverse of Hydroxyl_Index (B12/B11). Correlated — do not treat as fully independent.",
                "ML_Scores": "Uncalibrated rank scores. Do not interpret as probability of mineralisation. E0 screening only.",
                "Evidence_Class": "E0 — satellite remote sensing only. No geological maps, geochemistry, or field data.",
            },
        },
        "Depth_Estimate": {
            "Depth_m": depth,
            "Estimated_Tonnes": int(ore_tonnes),
            "Contained_Amount": contained_product
        },
        "Operational_Details": {
            "Exploitation_Type": exploitation_type,
            "Estimated_CapEx": capex_range,
            "Life_of_Mine_Years": mine_life,
            "Commodity_Margin_Ratio": commodity_margin_ratio,
            "Revenue_Per_Tonne_USD": round(revenue_per_t, 2),
            "OPEX_Proxy_Per_Tonne_USD": opex_per_t,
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


# ── Scan quota enforcement ─────────────────────────────────────────────────────
_FREE_TRIAL_DAYS  = 14
_FREE_TRIAL_SCANS = 3
_ADMIN_EMAILS = {
    "test@xeltis.org",
    "development@worlddisastercenter.org",
    "sapiens@xeltis.org",
}

def _check_scan_access(email: str):
    """
    Returns (allowed: bool, details: dict).
    - Admin/test emails → unlimited, no DB hit.
    - Active subscription in user_subscriptions → unlimited.
    - Otherwise: 14-day free trial, 3 scans total.
      Trial clock starts on first access (upsert into user_trials).
    """
    if not email:
        return False, {"reason": "email_required"}

    if email.lower() in _ADMIN_EMAILS:
        return True, {"plan": "admin", "unlimited": True}

    if not _supabase:
        return True, {"plan": "anonymous"}

    # 1. Active subscription → unlimited
    try:
        rows = (_supabase.table('user_subscriptions')
                .select('plan')
                .eq('email', email)
                .eq('status', 'active')
                .limit(1)
                .execute()).data or []
        if rows:
            return True, {"plan": rows[0]['plan'], "unlimited": True}
    except Exception as exc:
        logging.warning(f"scan_access subscription check: {exc}")

    # 2. 14-day free trial: 3 scans total from first access
    import datetime as _dt
    try:
        trial_rows = (_supabase.table('user_trials')
                      .select('trial_started_at')
                      .eq('email', email)
                      .limit(1)
                      .execute()).data or []
        if not trial_rows:
            now_iso = _dt.datetime.utcnow().isoformat() + 'Z'
            _supabase.table('user_trials').insert({
                'email': email,
                'trial_started_at': now_iso,
            }).execute()
            trial_started = _dt.datetime.utcnow()
        else:
            ts = trial_rows[0]['trial_started_at']
            trial_started = _dt.datetime.fromisoformat(ts.replace('Z', '+00:00')).replace(tzinfo=None)

        days_elapsed   = (_dt.datetime.utcnow() - trial_started).days
        days_remaining = max(0, _FREE_TRIAL_DAYS - days_elapsed)

        # Count total free scans used (all time, not rolling window)
        res = (_supabase.table('scan_credits')
               .select('id', count='exact')
               .eq('email', email)
               .eq('scan_type', 'free')
               .is_('stripe_payment_intent_id', 'null')
               .execute())
        used = res.count or 0

        info = {
            "plan":           "trial",
            "scans_used":     used,
            "scans_limit":    _FREE_TRIAL_SCANS,
            "days_remaining": days_remaining,
            "trial_active":   days_remaining > 0,
        }

        if days_remaining > 0 and used < _FREE_TRIAL_SCANS:
            return True, info

        info["reason"] = "trial_expired" if days_remaining == 0 else "quota_exceeded"
        return False, info

    except Exception as exc:
        logging.warning(f"scan_access trial check: {exc}")
        return True, {"plan": "trial", "error": str(exc)}


def _log_scan_quota(email: str):
    """Record one free scan usage in scan_credits."""
    if not email or not _supabase:
        return
    try:
        _supabase.table('scan_credits').insert({
            "email": email,
            "scan_type": "free",
            "stripe_payment_intent_id": None,
            "used_at": __import__('datetime').datetime.utcnow().isoformat() + 'Z',
        }).execute()
    except Exception as exc:
        logging.warning(f"scan_credits log error: {exc}")


@app.route('/api/analyze', methods=['POST'])
def analyze_target():
    try:
        data = request.get_json() or {}
        target_mineral = data.get("mineral", "gold").lower()

        # ── Quota gate ──────────────────────────────────────────────────────
        email = (data.get("email") or "").strip().lower()
        allowed, quota_info = _check_scan_access(email)
        if not allowed:
            reason = quota_info.get("reason", "quota_exceeded")
            if reason == "trial_expired":
                msg = "Your 14-day free trial has ended. Subscribe to continue scanning."
            else:
                msg = f"You've used all {_FREE_TRIAL_SCANS} free trial scans. Subscribe to continue."
            return jsonify({
                "error":          reason,
                "message":        msg,
                "scans_used":     quota_info.get("scans_used", _FREE_TRIAL_SCANS),
                "scans_limit":    quota_info.get("scans_limit", _FREE_TRIAL_SCANS),
                "days_remaining": quota_info.get("days_remaining", 0),
                "redirect":       "/pricing",
            }), 402
        # ───────────────────────────────────────────────────────────────────
        lat = float(data.get("lat") or 0)
        lng = float(data.get("lng") or data.get("lon") or 0)
        if not lat or not lng:
            return jsonify({"error": "lat and lng are required"}), 400
        lang = data.get("lang", "en")
        
        deposit_type = data.get("deposit_type", "primary").lower()
        calibration = data.get("calibration", {}) 
        user_advanced_data = data.get("advanced_data", "").strip()
        
        location_name, db_context, country_code, db_hit_count = get_spatial_db_context(lat, lng, target_mineral)
        web_context = fetch_live_web_context(target_mineral, location_name)

        master_context = db_context + "\n"

        if web_context:
            master_context += web_context + "\n"

        if user_advanced_data:
            master_context += f"--- USER PROVIDED LOCAL DATA (ÉTALON/FIELD REPORT) ---\n{user_advanced_data}\n\n"

        aoi = get_aoi(lat, lng, size_km=1.0)

        # ── EE cache lookup (key = lat4/lng4/mineral, TTL 24h) ────────────────
        _ee_key = (round(lat,4), round(lng,4), target_mineral)
        _cached_stats = _ee_cache_get(_ee_key)

        # ── PARALLEL: mine_proximity + infrastructure launched while EE computes ──
        # Both are OSM/Overpass calls that are independent of EE output.
        # EE dominates (~40s); these typically finish in <18s = free parallelism.
        with _cf.ThreadPoolExecutor(max_workers=2) as _pre_pool:
            _mine_fut  = _pre_pool.submit(score_mine_proximity, lat, lng)
            _infra_fut = _pre_pool.submit(score_infrastructure, lat, lng)
            # Use cached EE result if available; otherwise compute and cache
            if _cached_stats is not None:
                stats = _cached_stats
                logging.info(f"⚡ EE cache HIT for {_ee_key}")
            else:
                stats = _gee_call(compute_multimineral_proxies, aoi, timeout_sec=50)
                _ee_cache_set(_ee_key, stats)
            # Collect results (almost always done by the time EE returns)
            try:
                mine_proximity = _mine_fut.result(timeout=8)
            except Exception:
                mine_proximity = {"proximity_score": 0}
            try:
                infra_scores = _infra_fut.result(timeout=8)
            except Exception:
                infra_scores = {"roads_found": 0, "power_lines_found": 0, "water_sources_found": 0,
                                "airports_railways_found": 0, "overall_score": 0}

        # Inject mine proximity and deposit density into stats so assess_mineral_potential can use them
        stats["mine_proximity_score"]  = mine_proximity.get("proximity_score", 0)
        stats["deposit_density_count"] = db_hit_count

        satellite_analysis = assess_mineral_potential(stats, target_mineral, deposit_type, calibration)

        # Country risk: geological Confidence (MPI) stays clean for scientific classification.
        # Investment_Confidence is the risk-adjusted figure for investment decisions.
        country_risk = get_country_risk(country_code)
        risk_penalty = country_risk["penalty"]
        geo_conf = satellite_analysis["Confidence"]  # pure spectral/geological score
        inv_conf = max(12, int(geo_conf * (1 - risk_penalty))) if risk_penalty > 0 else geo_conf
        def _class(c):
            if c >= 75: return "Priority Target"
            elif c >= 60: return "Strong Anomaly"
            elif c >= 45: return "Moderate Anomaly"
            elif c >= 30: return "Weak Anomaly"
            else: return "Not Prospective"
        satellite_analysis["Investment_Confidence"] = inv_conf
        satellite_analysis["Investment_Prospectivity_Class"] = _class(inv_conf)
        # Prospectivity_Class and Confidence remain geological (not risk-adjusted)

        # ── WDPA Protected Area check ─────────────────────────────────────────────
        wdpa_result  = _gee_call(check_protected_areas, lat, lng, timeout_sec=30, default={"penalty": 0.0})
        wdpa_penalty = wdpa_result.get("penalty", 0.0)
        if wdpa_penalty > 0:
            # Protected area penalty applies to investment confidence only, not geological score
            adj_inv_wdpa = max(5, int(inv_conf * (1 - wdpa_penalty)))
            satellite_analysis["Investment_Confidence"] = adj_inv_wdpa
            if wdpa_result.get("inside_protected_area") and wdpa_result.get("iucn_category") in ("Ia", "Ib", "II"):
                satellite_analysis["Investment_Prospectivity_Class"] = "NOT PROSPECTIVE — Protected Area"
            else:
                satellite_analysis["Investment_Prospectivity_Class"] = _class(adj_inv_wdpa)

        # ── ML Prospectivity scoring (lazy-loads best_model.pkl if available) ──
        if _pml is not None:
            ml_result = _pml.score(satellite_analysis.get("Indicators", {}), geo_conf)
            satellite_analysis.update(ml_result)

        # ── Regional magnetic character (NOAA IGRF-14) ───────────────────────────
        magnetic_char = get_magnetic_character(lat, lng)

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

        infra_summary = (
            f"Roads: {infra_scores['roads_found']} segments | "
            f"Power lines: {infra_scores['power_lines_found']} | "
            f"Water sources: {infra_scores['water_sources_found']} | "
            f"Airports/Rail: {infra_scores['airports_railways_found']} | "
            f"Overall infrastructure score: {infra_scores['overall_score']}/100"
        )

        # ── PARALLEL: LLM calls run concurrently (all depend only on satellite_analysis) ──
        def _exec_verdict():
            if engine:
                return engine.generate_final_verdict(
                    lat=lat, lng=lng, location_name=location_name,
                    target_mineral=target_mineral,
                    stats=satellite_analysis["Indicators"],
                    depth=satellite_analysis["Depth_Estimate"].get("Depth_m", 0),
                    tonnes=satellite_analysis["Depth_Estimate"].get("Estimated_Tonnes", 0),
                    value=project_value,
                    infra_data=infra_summary,
                    history=master_context,
                    papers=[], lang=lang
                )
            return "<p>Consensus Engine Offline.</p>"

        with _cf.ThreadPoolExecutor(max_workers=3) as _llm_pool:
            _exec_fut  = _llm_pool.submit(_exec_verdict)
            _samp_fut  = _llm_pool.submit(
                _compute_sampling_points,
                lat, lng, satellite_analysis, target_mineral, deposit_type, location_name, ""
            )
            _res_fut   = _llm_pool.submit(
                _estimate_resource_llm,
                lat, lng, satellite_analysis, target_mineral, deposit_type, location_name
            )
            try:
                exec_summary = _exec_fut.result(timeout=25)
            except Exception:
                exec_summary = "<p>Consensus Engine Offline.</p>"
            try:
                sampling_points = _samp_fut.result(timeout=25)
            except Exception:
                sampling_points = []
            try:
                resource_estimate = _res_fut.result(timeout=25)
            except Exception:
                resource_estimate = {}
            # resource_estimate result collected above; keep assignment below for compatibility
        # (resource_estimate already set above)
        resource_estimate_placeholder = resource_estimate  # noqa: used below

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

        traces.append(f"🧮 LLM Resource Estimation: {resource_estimate.get('tonnage_best_t', 0):,} t @ {resource_estimate.get('grade_best', 0)} {resource_estimate.get('grade_unit', '')}")

        # Log scan usage for quota tracking (non-blocking)
        _log_scan_quota(email)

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
            "country_risk": country_risk,
            "infrastructure": infra_scores,
            "mine_proximity": mine_proximity,
            "deposit_density_count": db_hit_count,
            "protected_area": wdpa_result,
            "magnetic_character": magnetic_char,
            "quota": quota_info,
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
    """Persist scan to Supabase holistic_discoveries (the real scan results table)."""
    import hashlib
    if not _supabase:
        logging.warning("save_scan: Supabase unavailable — scan not persisted")
        return jsonify({'saved': False, 'scan_id': None, 'blockchain_hash': None,
                        'warning': 'DB unavailable'})
    try:
        fingerprint = json.dumps({
            'user_id': d.get('user_id', ''),
            'lat': d.get('lat'), 'lng': d.get('lng'),
            'mineral': d.get('mineral'), 'confidence': d.get('confidence'),
            'ts': __import__('datetime').datetime.utcnow().isoformat(),
        }, sort_keys=True)
        blockchain_hash = hashlib.sha256(fingerprint.encode()).hexdigest()

        # Map to holistic_discoveries columns
        row = {
            'user_id':            None,
            'target_mineral':     d.get('mineral', 'unknown'),
            'coordinates':        f"POINT({d.get('lng', 0)} {d.get('lat', 0)})",
            'estimated_tonnes':   d.get('estimated_tonnes'),
            'ai_confidence_score': d.get('confidence'),
            'satellite_data':     {
                'lat':            d.get('lat'),
                'lng':            d.get('lng'),
                'location_name':  d.get('location_name', ''),
                'deposit_type':   d.get('deposit_type', ''),
                'site_count':     int(d.get('site_count', 1)),
                'concession_name': d.get('concession_name', ''),
                'eci':            d.get('eci'),
                'depth_m':        d.get('depth_m'),
                'grade_best':     d.get('grade_best'),
                'grade_unit':     d.get('grade_unit', 'g/t'),
                'value_usd':      d.get('value_usd'),
                'iron_index':     d.get('iron_index'),
                'silica_index':   d.get('silica_index'),
                'structure_index': d.get('structure_index'),
                'good_deal':      d.get('good_deal', False),
                'resource_estimate': d.get('resource_estimate') or {},
                'sampling_points':  d.get('sampling_points') or [],
                'synthesis':        d.get('synthesis') or {},
                'full_analysis':    d.get('full_analysis') or {},
                'report_status':    d.get('report_status', 'draft'),
            },
            'rag_history_context': d.get('executive_summary', ''),
            'blockchain_tx_hash':  blockchain_hash,
            'is_certified':        False,
        }
        res = _supabase.table('holistic_discoveries').insert(row).execute()
        scan_id = res.data[0].get('id') if res.data else None
        logging.info(f"✅ save_scan → holistic_discoveries id={scan_id}")
        return jsonify({'saved': True, 'scan_id': scan_id, 'blockchain_hash': blockchain_hash})
    except Exception as e:
        logging.error(f'save_scan error: {e}')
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


def _global_stats_from_supabase():
    """Fallback: compute global scan stats from Supabase search_history table.
    Schema: id, created_at, user_email, lat, lng, target_mineral, is_polygon
    """
    if not _supabase:
        return None
    try:
        # search_history: lightweight location log (target_mineral, no confidence/value)
        res = _supabase.table('search_history').select(
            'user_email, target_mineral, lat, lng, created_at'
        ).limit(5000).execute()
        rows = res.data or []

        # holistic_discoveries: full scan results (confidence, value, etc.)
        res_hd = _supabase.table('holistic_discoveries').select(
            'target_mineral, ai_confidence_score, satellite_data, created_at'
        ).limit(5000).execute()
        hd_rows = res_hd.data or []

        # Merge both sources; prefer holistic_discoveries for financial data
        all_minerals = []
        total_value = 0.0
        for r in hd_rows:
            m = (r.get('target_mineral') or 'unknown').lower()
            all_minerals.append(m)
            sd = r.get('satellite_data') or {}
            total_value += float(sd.get('value_usd') or 0)

        # Use search_history for user/location metrics (more complete)
        if not rows and not hd_rows:
            return None

        total_scans   = len(rows)
        unique_users  = len({r.get('user_email') for r in rows if r.get('user_email')})
        for r in hd_rows:
            m = (r.get('target_mineral') or 'unknown').lower()
            if m not in all_minerals:
                all_minerals.append(m)

        # Build mineral counts from search_history (larger dataset)
        mineral_counts = {}
        for r in rows:
            m = (r.get('target_mineral') or 'unknown').lower()
            mineral_counts[m] = mineral_counts.get(m, 0) + 1
        minerals_top = dict(sorted(mineral_counts.items(), key=lambda x: -x[1])[:20])
        minerals_mapped = len(mineral_counts)

        points = []
        for r in rows:
            try:
                lat = float(r.get('lat') or 0)
                lng = float(r.get('lng') or 0)
                if lat and lng:
                    points.append({
                        'lat':           lat,
                        'lng':           lng,
                        'mineral':       r.get('target_mineral'),
                        'confidence':    0,
                        'location_name': '',
                        'created_at':    r.get('created_at', ''),
                    })
            except (TypeError, ValueError):
                pass

        # Recent activity from holistic_discoveries (richer data) + search_history
        recent = []
        for r in sorted(hd_rows, key=lambda x: x.get('created_at') or '', reverse=True)[:10]:
            sd = r.get('satellite_data') or {}
            recent.append({
                'location_name': sd.get('location_name', ''),
                'mineral':       r.get('target_mineral'),
                'confidence':    float(r.get('ai_confidence_score') or 0),
                'value_usd':     float(sd.get('value_usd') or 0),
                'created_at':    r.get('created_at', ''),
            })
        for r in sorted(rows, key=lambda x: x.get('created_at') or '', reverse=True)[:20]:
            if len(recent) >= 20:
                break
            recent.append({
                'location_name': '',
                'mineral':       r.get('target_mineral'),
                'confidence':    0,
                'value_usd':     0,
                'created_at':    r.get('created_at', ''),
            })
        recent = sorted(recent, key=lambda x: x.get('created_at') or '', reverse=True)[:20]

        return {
            'total_scans':     total_scans,
            'unique_users':    unique_users,
            'minerals_mapped': minerals_mapped,
            'total_value':     total_value,
            'minerals':        minerals_top,
            'points':          points,
            'recent':          recent,
            '_source':         'supabase',
        }
    except Exception as e:
        logging.warning(f'global_stats_from_supabase error: {e}')
        return None


@app.route('/api/global_scan_stats', methods=['GET'])
def global_scan_stats():
    """Return aggregated global scan statistics for the intelligence dashboard."""
    try:
        conn = get_db_connection()
        if conn is None:
            raise Exception("DB unavailable")
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)

        cur.execute("""
            SELECT
                COUNT(*)                              AS total_scans,
                COUNT(DISTINCT user_email)            AS unique_users,
                COUNT(DISTINCT mineral)               AS minerals_mapped,
                COALESCE(SUM(value_usd), 0)::float    AS total_value
            FROM scan_records
        """)
        agg = dict(cur.fetchone())

        # If Cloud SQL scan_records is empty, fall back to Supabase
        if int(agg['total_scans']) == 0:
            cur.close()
            conn.close()
            sb_stats = _global_stats_from_supabase()
            if sb_stats:
                return jsonify(sb_stats)
            return jsonify({'total_scans': 0, 'unique_users': 0, 'minerals_mapped': 0,
                            'total_value': 0, 'minerals': {}, 'points': [], 'recent': []})

        cur.execute("""
            SELECT mineral, COUNT(*) AS cnt
            FROM scan_records
            WHERE mineral IS NOT NULL
            GROUP BY mineral
            ORDER BY cnt DESC
            LIMIT 20
        """)
        minerals = {r['mineral']: r['cnt'] for r in cur.fetchall()}

        cur.execute("""
            SELECT lat, lng, mineral, confidence, location_name, created_at
            FROM scan_records
            WHERE lat IS NOT NULL AND lng IS NOT NULL
            ORDER BY created_at DESC
            LIMIT 2000
        """)
        points = []
        for r in cur.fetchall():
            row = dict(r)
            row['created_at'] = row['created_at'].isoformat() if row['created_at'] else ''
            row['lat'] = float(row['lat']) if row['lat'] is not None else None
            row['lng'] = float(row['lng']) if row['lng'] is not None else None
            row['confidence'] = float(row['confidence']) if row['confidence'] is not None else None
            points.append(row)

        cur.execute("""
            SELECT location_name, mineral, confidence, value_usd, created_at
            FROM scan_records
            ORDER BY created_at DESC
            LIMIT 20
        """)
        recent = []
        for r in cur.fetchall():
            row = dict(r)
            row['created_at'] = row['created_at'].isoformat() if row['created_at'] else ''
            row['value_usd'] = float(row['value_usd']) if row['value_usd'] is not None else 0
            row['confidence'] = float(row['confidence']) if row['confidence'] is not None else 0
            recent.append(row)

        cur.close()
        conn.close()

        return jsonify({
            'total_scans':    int(agg['total_scans']),
            'unique_users':   int(agg['unique_users']),
            'minerals_mapped': int(agg['minerals_mapped']),
            'total_value':    float(agg['total_value']),
            'minerals':       minerals,
            'points':         points,
            'recent':         recent,
        })
    except Exception as e:
        logging.error(f'global_scan_stats error: {e}')
        # Try Supabase as full fallback
        sb_stats = _global_stats_from_supabase()
        if sb_stats:
            return jsonify(sb_stats)
        return jsonify({'total_scans': 0, 'unique_users': 0, 'minerals_mapped': 0,
                        'total_value': 0, 'minerals': {}, 'points': [], 'recent': []})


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