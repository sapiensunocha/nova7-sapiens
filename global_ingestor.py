import os
import json
import time
import logging
import requests
import re
import argparse
import psycopg2
import psycopg2.extras
import io
import PyPDF2
from groq import Groq
from google import genai
from google.genai import types
from dotenv import load_dotenv
from ddgs import DDGS 

# 1. LOAD ENVIRONMENT VARIABLES
load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

# --- GOOGLE CLOUD SQL CREDENTIALS ---
DB_HOST = os.getenv('DB_HOST')
DB_PORT = os.getenv('DB_PORT', '5432')
DB_NAME = os.getenv('DB_NAME')
DB_USER = os.getenv('DB_USER')
DB_PASS = os.getenv('DB_PASS')

GROQ_API_KEY = os.getenv('GROQ_API_KEY')
GEMINI_API_KEY = os.getenv('GEMINI_API_KEY')
GOOGLE_API_KEY = os.getenv('Google_Custom_Search_API_Key')
GOOGLE_CX = os.getenv('GOOGLE_CX')

if not DB_HOST or not DB_PASS:
    raise ValueError("❌ Google Cloud DB credentials missing from .env!")

# Setup AI Clients
groq_client = None
if GROQ_API_KEY:
    groq_client = Groq(api_key=GROQ_API_KEY)

gemini_client = None
if GEMINI_API_KEY:
    gemini_client = genai.Client(api_key=GEMINI_API_KEY)

# ---------------------------------------------------------
# DATABASE CONNECTION MANAGER
# ---------------------------------------------------------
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

# ---------------------------------------------------------
# NEW: DEEP DOCUMENT SCRAPER
# ---------------------------------------------------------
def scrape_url_text(url):
    """Actually opens the link and reads the website or PDF content."""
    try:
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) XeltisBot/1.0'}
        response = requests.get(url, headers=headers, timeout=15)
        
        # Handle PDFs
        if 'application/pdf' in response.headers.get('Content-Type', '').lower() or url.lower().endswith('.pdf'):
            pdf = PyPDF2.PdfReader(io.BytesIO(response.content))
            text = ""
            # Extract first 10 pages for maximum geological context
            for page in pdf.pages[:10]:
                text += page.extract_text() + "\n"
            return text[:18000] # Limit for technical density
            
        # Handle HTML/Websites
        clean_text = re.sub(r'<style.*?</style>', '', response.text, flags=re.DOTALL)
        clean_text = re.sub(r'<script.*?</script>', '', clean_text, flags=re.DOTALL)
        clean_text = re.sub(r'<[^>]+>', ' ', clean_text)
        clean_text = re.sub(r'\s+', ' ', clean_text).strip()
        return clean_text[:15000]
    except Exception as e:
        logging.warning(f"      ⚠️ Failed to deep scrape {url[:50]}: {e}")
        return ""

# ---------------------------------------------------------
# CRAWLER SETTINGS
# ---------------------------------------------------------
START_YEAR = 1998 
END_YEAR = 2026
MINERALS = "gold copper cobalt diamonds uranium lithium tin tantalum tungsten oil"

GOOGLE_SEARCH_USAGE = 0 
GOOGLE_SEARCH_LIMIT = 90

TARGET_COUNTRIES = ["Democratic Republic of Congo"]

COUNTRY_LANGS = {
    "Democratic Republic of Congo": "French", "Mali": "French",
    "Angola": "Portuguese", "Brazil": "Portuguese",
    "Russia": "Russian", "Kazakhstan": "Russian",
    "Chile": "Spanish", "Peru": "Spanish", "Mexico": "Spanish",
    "China": "Chinese"
}

def get_local_geo_terms(location_string):
    # Check if the location contains known francophone/hispanophone countries
    loc_lower = location_string.lower()
    if "congo" in loc_lower or "mali" in loc_lower: return "géologie minier"
    if "chile" in loc_lower or "peru" in loc_lower or "mexico" in loc_lower: return "geología minería"
    if "angola" in loc_lower or "brazil" in loc_lower: return "geologia mineração"
    if "russia" in loc_lower or "kazakhstan" in loc_lower: return "геология месторождение"
    return "geology mining"

# ---------------------------------------------------------
# SCHEMA SANITIZATION ALLOW-LIST
# ---------------------------------------------------------
VALID_COLUMNS = [
    "title", "source_url", "publication_date", "authors", "raw_text_content", 
    "reputation_level", "institution_name", "country", "region_province", "district_local_area", 
    "latitude", "longitude", "elevation", "map_sheet_grid_reference",
    "geological_formation_name", "rock_types_lithology", "host_rock_type", 
    "age_of_formation", "stratigraphy_description", "depth_to_bedrock_est",
    "tectonic_plate", "tectonic_setting_type", "distance_to_plate_boundary_km", "major_tectonic_province", 
    "craton_presence", "mobile_belt_presence", "orogeny_event_name", "orogenic_age_my", 
    "orogenic_belt_distance_km", "orogenic_mineralization_potential", "metamorphic_grade", 
    "compression_collision_evidence", "rift_zone_presence", "rift_type", 
    "distance_to_rift_fault_km", "sedimentary_basin_presence", "basin_type", "basin_age_my",
    "volcanic_province", "volcanic_rock_type", "distance_to_volcano_km", "volcanic_age_my", 
    "hydrothermal_system_evidence", "magmatic_intrusion_presence", "intrusion_type",
    "structural_features", "major_fault_presence", "faults_present", "fault_type", 
    "fault_directions", "distance_to_major_fault_km", "fracture_density", "shear_zone_presence", 
    "fold_structure_type", "river_bed_around", "paleo_channel_indicators", "outcrop_presence", 
    "visible_mineralization", "type_of_surface_mineral", "mineral_alteration_zones", 
    "hydrothermal_alteration_type", "hot_springs_presence", "geothermal_gradient_c_km", 
    "fluid_inclusion_evidence", "deposit_model_type", "ore_fluid_source", "metal_association_pattern", 
    "alteration_halo_size_km", "color_indicators", "weathering_characteristics", 
    "sample_id", "sample_type", "mineral_type_detected", "primary_commodity", "secondary_commodities", 
    "concentration_ppm", "concentration_percent", "trace_elements_detected", 
    "ph_level", "organic_content_percent", "assay_method", "lab_name", "quality_control_result",
    "geophysical_survey_type", "magnetic_anomaly", "gravity_anomaly", 
    "electromagnetic_conductivity", "resistivity_reading", "seismic_indicator",
    "sampling_method", "sample_depth", "sample_weight", "date_collected", "collected_by", 
    "drill_hole_id", "drill_method", "hole_depth", "mineral_intercept_depth", 
    "intercept_length", "grade_of_ore_intercept", "estimated_ore_volume", 
    "estimated_ore_tonnage", "average_grade", "economic_cutoff_grade", "confidence_level",
    "historical_mining_presence", "past_mine_name", "distance_to_past_mine_km", 
    "past_production_mineral", "past_production_volume", "year_mining_started", "year_mining_ended",
    "artisanal_mining_activity", "asm_mineral_type", "estimated_asm_workers", 
    "active_asm_sites_nearby", "asm_intensity", "alluvial_mineral_presence", 
    "heavy_mineral_concentrates", "stream_gold_presence", "local_mineral_trade_activity", 
    "reported_mineral_discoveries_nearby", 
    "previous_geological_survey_conducted", "previous_exploration_company", 
    "previous_drilling_conducted", "number_of_drill_holes", "previous_resource_estimate",
    "mineral_system_type_match", "geological_favorability_score", "exploration_priority_rank",
    "distance_to_road_km", "distance_to_water_km", "terrain_type", "protected_area_status", 
    "land_ownership", "environmental_sensitivity", "social_demographic_details", "exploration_license_id", 
    "license_holder", "license_expiry_date", "mining_rights_status", "estimated_extraction_cost", 
    "market_price_of_mineral", "infrastructure_availability", "estimated_profitability",
    "minerals_present", "exploration_status", "recommended_next_step", "notes_observations",
    "geological_tags"
]

# ---------------------------------------------------------
# TIER 4: CUSTOM PYTHON HEURISTIC FALLBACK
# ---------------------------------------------------------
def custom_heuristic_extractor(document):
    text = str(document.get('raw_text') or '').lower()
    found_minerals = [m for m in ["gold", "copper", "cobalt", "diamonds", "tin", "zinc", "lithium", "uranium"] if m in text]
    found_rocks = [r for r in ["granite", "basalt", "schist", "quartz", "pegmatite", "kimberlite", "gneiss"] if r in text]
    
    return {
        "title": document.get('title', ''),
        "source_url": document.get('source_url', ''),
        "publication_date": document.get('publication_year', None),
        "authors": document.get('authors', []),
        "raw_text_content": document.get('raw_text', ''),
        "primary_commodity": found_minerals[0] if found_minerals else None,
        "secondary_commodities": ", ".join(found_minerals[1:]) if len(found_minerals) > 1 else None,
        "rock_types_lithology": found_rocks,
        "faults_present": "fault" in text or "shear" in text or "fracture" in text,
        "craton_presence": "craton" in text,
        "orogeny_event_name": "pan-african" if "pan-african" in text else "kibaran" if "kibaran" in text else None,
        "historical_mining_presence": "historical" in text or "past production" in text or "ancient" in text,
        "artisanal_mining_activity": "artisanal" in text or "asm" in text or "creuseur" in text,
        "minerals_present": len(found_minerals) > 0,
        "notes_observations": "Extracted via Custom Python Heuristic (AI APIs Unavailable)."
    }

# ---------------------------------------------------------
# THE WATERFALL AI EXTRACTION ENGINE
# ---------------------------------------------------------
def extract_schema_via_waterfall(document):
    safe_title = str(document.get('title') or 'Untitled Document')
    logging.info(f"🧠 Extracting data for: {safe_title[:40]}...")
    
    prompt = f"""
    You are an expert geological data extraction AI. Read the following text. 
    CRITICAL: Translate into English/French if necessary and extract into a STRICT JSON object.
    Use null or "" if missing. Map exactly to these keys:
    
    TEXT: {document.get('raw_text', '')}
    
    OUTPUT STRICT JSON:
    "reputation_level", "institution_name", "country", "region_province", "district_local_area", 
    "latitude" (float), "longitude" (float), "elevation" (float), "map_sheet_grid_reference",
    "geological_formation_name", "rock_types_lithology" (array), "host_rock_type", 
    "age_of_formation", "stratigraphy_description", "depth_to_bedrock_est" (float),
    "tectonic_plate", "tectonic_setting_type", "distance_to_plate_boundary_km" (float), "major_tectonic_province", 
    "craton_presence" (boolean), "mobile_belt_presence" (boolean), "orogeny_event_name", "orogenic_age_my" (float), 
    "orogenic_belt_distance_km" (float), "orogenic_mineralization_potential", "metamorphic_grade", 
    "compression_collision_evidence" (boolean), "rift_zone_presence" (boolean), "rift_type", 
    "distance_to_rift_fault_km" (float), "sedimentary_basin_presence" (boolean), "basin_type", "basin_age_my" (float),
    "volcanic_province", "volcanic_rock_type", "distance_to_volcano_km" (float), "volcanic_age_my" (float), 
    "hydrothermal_system_evidence" (boolean), "magmatic_intrusion_presence" (boolean), "intrusion_type",
    "structural_features", "major_fault_presence" (boolean), "faults_present" (boolean), "fault_type", 
    "fault_directions", "distance_to_major_fault_km" (float), "fracture_density", "shear_zone_presence" (boolean), 
    "fold_structure_type", "river_bed_around", "paleo_channel_indicators", "outcrop_presence" (boolean), 
    "visible_mineralization" (boolean), "type_of_surface_mineral", "mineral_alteration_zones" (array), 
    "hydrothermal_alteration_type", "hot_springs_presence" (boolean), "geothermal_gradient_c_km" (float), 
    "fluid_inclusion_evidence" (boolean), "deposit_model_type", "ore_fluid_source", "metal_association_pattern", 
    "alteration_halo_size_km" (float), "color_indicators", "weathering_characteristics", 
    "sample_id", "sample_type", "mineral_type_detected", "primary_commodity", "secondary_commodities", 
    "concentration_ppm" (float), "concentration_percent" (float), "trace_elements_detected" (array), 
    "ph_level" (float), "organic_content_percent" (float), "assay_method", "lab_name", "quality_control_result",
    "geophysical_survey_type", "magnetic_anomaly" (float), "gravity_anomaly" (float), 
    "electromagnetic_conductivity" (float), "resistivity_reading" (float), "seismic_indicator",
    "sampling_method", "sample_depth" (float), "sample_weight" (float), "date_collected", "collected_by", 
    "drill_hole_id", "drill_method", "hole_depth" (float), "mineral_intercept_depth" (float), 
    "intercept_length" (float), "grade_of_ore_intercept" (float), "estimated_ore_volume" (float), 
    "estimated_ore_tonnage" (float), "average_grade" (float), "economic_cutoff_grade" (float), "confidence_level",
    "historical_mining_presence" (boolean), "past_mine_name", "distance_to_past_mine_km" (float), 
    "past_production_mineral", "past_production_volume" (float), "year_mining_started" (int), "year_mining_ended" (int),
    "artisanal_mining_activity" (boolean), "asm_mineral_type", "estimated_asm_workers" (int), 
    "active_asm_sites_nearby" (int), "asm_intensity", "alluvial_mineral_presence" (boolean), 
    "heavy_mineral_concentrates" (boolean), "stream_gold_presence" (boolean), "local_mineral_trade_activity" (boolean), 
    "reported_mineral_discoveries_nearby", 
    "previous_geological_survey_conducted" (boolean), "previous_exploration_company", 
    "previous_drilling_conducted" (boolean), "number_of_drill_holes" (int), "previous_resource_estimate" (boolean),
    "mineral_system_type_match" (boolean), "geological_favorability_score" (float), "exploration_priority_rank",
    "distance_to_road_km" (float), "distance_to_water_km" (float), "terrain_type", "protected_area_status", 
    "land_ownership", "environmental_sensitivity", "social_demographic_details", "exploration_license_id", 
    "license_holder", "license_expiry_date", "mining_rights_status", "estimated_extraction_cost" (float), 
    "market_price_of_mineral" (float), "infrastructure_availability", "estimated_profitability",
    "minerals_present" (boolean), "exploration_status", "recommended_next_step", "notes_observations",
    "geological_tags" (array)
    """

    data = None

    if groq_client and not data:
        try:
            res = groq_client.chat.completions.create(
                messages=[{"role": "user", "content": prompt}],
                model="llama-3.3-70b-versatile", response_format={"type": "json_object"}, temperature=0.1
            )
            data = json.loads(res.choices[0].message.content)
            logging.info("   -> Success: Groq")
        except Exception:
            logging.warning(f"   -> ⚠️ Groq Failed (Rate Limit). Swapping to Gemini...")

    if gemini_client and not data:
        try:
            res = gemini_client.models.generate_content(
                model='gemini-2.5-flash',
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    temperature=0.1
                )
            )
            data = json.loads(res.text)
            logging.info("   -> Success: Gemini")
        except Exception as e:
            logging.warning(f"   -> ⚠️ Gemini Failed ({type(e).__name__}: {e}). Swapping to Local Ollama...")

    if not data:
        try:
            res = requests.post('http://localhost:11434/api/generate', 
                                json={"model": "llama3", "prompt": prompt, "format": "json", "stream": False}, 
                                timeout=180)
            if res.status_code == 200:
                data = json.loads(res.json()['response'])
                logging.info("   -> Success: Local Ollama")
        except Exception:
            logging.warning(f"   -> ⚠️ Ollama Offline. Falling back to Custom Heuristic Script...")

    if not data:
        data = custom_heuristic_extractor(document)
        logging.info("   -> Success: Custom Python Script")

    data["title"] = document.get("title", "")
    data["source_url"] = document.get("source_url", "")
    data["publication_date"] = document.get("publication_year", None)
    data["authors"] = document.get("authors", [])
    data["raw_text_content"] = document.get("raw_text", "")

    return data

# ---------------------------------------------------------
# FETCH AND INGEST LOGIC 
# ---------------------------------------------------------
def fetch_openalex_reports(location, year, limit=5):
    query = f"geology {location}"
    url = "https://api.openalex.org/works"
    params = {"search": query, "filter": f"publication_year:{year}", "per-page": limit}
    headers = {"User-Agent": "mailto:mining_ai_platform@xeltis.com"}
    
    for attempt in range(2):
        try:
            response = requests.get(url, params=params, headers=headers, timeout=10)
            if response.status_code == 429:
                time.sleep(10 * (attempt + 1))
                continue
                
            response.raise_for_status()
            data = response.json()
            documents = []
            
            for work in data.get('results', []):
                abstract = work.get('abstract_inverted_index')
                if not abstract: continue
                words = max([max(positions) for positions in abstract.values()]) + 1
                text_array = [""] * words
                for word, positions in abstract.items():
                    for pos in positions: text_array[pos] = word
                documents.append({
                    "title": work.get('title'), 
                    "source_url": work.get('doi'),
                    "publication_year": work.get('publication_year'),
                    "authors": [a.get('author', {}).get('display_name') for a in work.get('authorships', [])],
                    "raw_text": " ".join(text_array)
                })
            return documents
        except Exception:
            break
    return []

def fetch_fallback_web(location, search_type, year=None):
    global GOOGLE_SEARCH_USAGE
    
    local_terms = get_local_geo_terms(location)
    minerals = "gold copper cobalt diamonds lithium uranium tin"
    
    if search_type == "ancient":
        query = f'"{location}" ancient historical mining {minerals} -wikipedia'
        year_to_log = "Ancient Era"
    else:
        # 🚨 THE FIX: Force strict technical queries and exclude consumer sites
        query = f'"{location}" {minerals} ("NI 43-101" OR "JORC" OR "Technical Report" OR "Drill Results") -wikipedia -news -facebook'
        year_to_log = year
        
    documents = []
    
    try:
        time.sleep(2)
        with DDGS() as ddgs:
            results = list(ddgs.text(query, max_results=3))
            for result in results:
                url = result.get('href', '')
                logging.info(f"   📥 Downloading actual document from: {url}")
                full_text = scrape_url_text(url)
                
                # Only accept substantial documents, effectively dropping weak snippet matches
                if len(full_text) > 500:
                    documents.append({
                        "title": result.get('title', f'Report {location} {year_to_log}'),
                        "source_url": url,
                        "publication_year": year if isinstance(year, int) else None, 
                        "authors": ["DDG Deep Extraction"], 
                        "raw_text": full_text
                    })
        if documents:
            return documents
    except Exception as e:
        logging.warning(f"⚠️ DuckDuckGo failed. Shifting to Google Custom API...")

    if GOOGLE_API_KEY and GOOGLE_CX and GOOGLE_SEARCH_USAGE < GOOGLE_SEARCH_LIMIT:
        logging.info(f"🌐 Using Google Custom Search ({GOOGLE_SEARCH_USAGE}/{GOOGLE_SEARCH_LIMIT} used today)")
        url = "https://www.googleapis.com/customsearch/v1"
        params = {
            "key": GOOGLE_API_KEY,
            "cx": GOOGLE_CX,
            "q": query,
            "num": 3
        }
        try:
            res = requests.get(url, params=params, timeout=10)
            GOOGLE_SEARCH_USAGE += 1
            if res.status_code == 200:
                data = res.json()
                for item in data.get("items", []):
                    link = item.get('link', '')
                    logging.info(f"   📥 Downloading actual document from: {link}")
                    full_text = scrape_url_text(link)
                    
                    if len(full_text) > 500:
                        documents.append({
                            "title": item.get('title', f'Report {location} {year_to_log}'),
                            "source_url": link,
                            "publication_year": year if isinstance(year, int) else None, 
                            "authors": ["Google API Extraction"], 
                            "raw_text": full_text
                        })
        except Exception as e:
            logging.error(f"❌ Google Custom API Error: {e}")

    return documents

# ---------------------------------------------------------
# POSTGRES: INSERTION AND REPORTING LOGIC
# ---------------------------------------------------------
def ingest_to_database(structured_data):
    if not structured_data: return
    
    # SANITIZE: Strip hallucinated keys to prevent DB crashes
    sanitized_data = {k: v for k, v in structured_data.items() if k in VALID_COLUMNS}
    if not sanitized_data: return

    conn = get_db_connection()
    if not conn: return
    
    try:
        keys = []
        values = []
        
        # Serialize arrays to JSON strings so Postgres doesn't panic
        for k, v in sanitized_data.items():
            keys.append(k)
            if isinstance(v, (list, dict)):
                values.append(json.dumps(v))
            else:
                values.append(v)
                
        columns_str = ", ".join(keys)
        placeholders_str = ", ".join(["%s"] * len(keys))
        
        insert_query = f"""
            INSERT INTO geo_document_matrix ({columns_str}) 
            VALUES ({placeholders_str})
        """
        
        with conn.cursor() as cur:
            cur.execute(insert_query, values)
            
        logging.info("✅ Inserted row into Google Cloud SQL.")
    except Exception as e:
        logging.error(f"❌ DB Insert Failed: {e}")
    finally:
        conn.close()

def print_database_completeness_report(country, year):
    logging.info(f"\n========== CHECKPOINT: {country} ({year}) ==========")
    conn = get_db_connection()
    if not conn: return
    
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
            # 1. Get Total Rows
            cur.execute("SELECT count(*) FROM geo_document_matrix;")
            total_rows = cur.fetchone()[0]
            logging.info(f"TOTAL ROWS IN DATABASE SO FAR: {total_rows}")
            
            if total_rows == 0:
                return
                
            # 2. Check Completeness for the most important columns
            columns_to_check = [
                "title", "source_url", "country", "rock_types_lithology", 
                "major_fault_presence", "minerals_present"
            ]
            
            # Construct a dynamic query to check non-nulls for these columns
            selects = [f"count({col}) as {col}_count" for col in columns_to_check]
            query = f"SELECT {', '.join(selects)} FROM geo_document_matrix;"
            
            cur.execute(query)
            counts = cur.fetchone()
            
            for col in columns_to_check:
                count = counts[f"{col}_count"]
                if count > 0: 
                    percentage = (count / total_rows) * 100
                    logging.info(f"   - {col.ljust(35)}: {count} rows ({percentage:.1f}%)")
                    
    except Exception as e:
        logging.warning(f"⚠️ Could not generate completeness report (Table might be empty/missing): {e}")
    finally:
        conn.close()
    logging.info("========================================================\n")


# ---------------------------------------------------------
# EXECUTION ROUTER
# ---------------------------------------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Xeltis Global Ingestor")
    parser.add_argument("--target", type=str, help="Surgical strike target (e.g., 'Katanga, DRC')")
    args = parser.parse_args()

    if args.target:
        # ==========================================================
        # MODE 1: SURGICAL STRIKE (Triggered by gold.py dynamically)
        # ==========================================================
        location = args.target
        logging.info(f"\n🎯 SURGICAL STRIKE INITIATED FOR: {location}")
        
        # 1. Fast sweep of ancient history
        logging.info(f"📜 Scanning Ancient Archeomining History for: {location}")
        ancient_docs = fetch_fallback_web(location, search_type="ancient")
        for doc in ancient_docs:
            json_data = extract_schema_via_waterfall(doc)
            ingest_to_database(json_data)
            time.sleep(1)

        # 2. Fast sweep of the last decade (2015-2026) to rapidly populate the DB
        for year in range(2015, 2027):
            logging.info(f"📍 Targeting: {location} | 📅 Year: {year}")
            docs = fetch_openalex_reports(location, year, limit=5)
            if not docs: 
                docs = fetch_fallback_web(location, search_type="modern", year=year)
            
            for doc in docs:
                json_data = extract_schema_via_waterfall(doc)
                ingest_to_database(json_data)
                time.sleep(1)
                
        logging.info(f"✅ SURGICAL STRIKE COMPLETE FOR {location}. Database updated.")
        
    else:
        # ==========================================================
        # MODE 2: GLOBAL 6-DAY CYCLE (Standard operation)
        # ==========================================================
        logging.info(f"🚀 INITIATING DUAL-WATERFALL CRAWL FOR {TARGET_COUNTRIES[0].upper()} ({START_YEAR}-{END_YEAR})")
        
        for country in TARGET_COUNTRIES:
            if START_YEAR == 1980:
                logging.info(f"\n📜 Scanning 2000-Year Ancient Archeomining History for: {country}")
                ancient_docs = fetch_fallback_web(country, search_type="ancient")
                for index, doc in enumerate(ancient_docs):
                    json_data = extract_schema_via_waterfall(doc)
                    ingest_to_database(json_data)
                    time.sleep(1.5)
                
            for year in range(START_YEAR, END_YEAR + 1):
                logging.info(f"\n📍 Targeting: {country} | 📅 Year: {year}")
                
                docs = fetch_openalex_reports(country, year, limit=10)
                if not docs: 
                    docs = fetch_fallback_web(country, search_type="modern", year=year)
                if not docs: 
                    logging.info(f"⏭️ No data found at all for {country} in {year}. Skipping.")
                    continue
                    
                for index, doc in enumerate(docs):
                    json_data = extract_schema_via_waterfall(doc)
                    ingest_to_database(json_data)
                    time.sleep(1.5) 
                    
                print_database_completeness_report(country, year)
                
        logging.info("✅ GLOBAL CRAWL COMPLETE.")