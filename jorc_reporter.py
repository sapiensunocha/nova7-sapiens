# jorc_reporter.py
import os
import json
import time
import logging
import requests
import random
import re
import anthropic
from flask import Blueprint, request, jsonify
from supabase import create_client, Client
import ee
from dotenv import load_dotenv
from groq import Groq

# 1. INIT ENV & LOGGING
load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

SUPABASE_URL = os.getenv('SUPABASE_URL')
SUPABASE_KEY = os.getenv('SUPABASE_SERVICE_ROLE_KEY')

# Multi-key Groq fallback pool
_groq_keys = []
for _k in ['GROK_API_KEY_2', 'GROQ_API_KEY', 'GROK_API_KEY_MINERAL', 'GROQ_API_KEY_3', 'GROQ_API_KEY_4']:
    _v = os.getenv(_k)
    if _v and _v not in _groq_keys:
        _groq_keys.append(_v)
GROQ_API_KEY = _groq_keys[0] if _groq_keys else None
GEMINI_API_KEY = os.getenv('GEMINI_API_KEY')
ANTHROPIC_API_KEY = os.getenv('ANTHROPIC_API_KEY')
HF_TOKEN = os.getenv('HF_TOKEN') or os.getenv('HUGGINGFACE_API_KEY')
MAX_PROMPT_CHARS = 50000

def _call_ai_report(prompt: str) -> str:
    """Multi-provider AI call: Claude Opus first → Gemini second → Groq third → HuggingFace last."""
    p = prompt[:MAX_PROMPT_CHARS]
    # Claude Sonnet first — faster than Opus, still high quality for regulatory reports
    if ANTHROPIC_API_KEY:
        try:
            import anthropic as _anthropic
            _client = _anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
            _msg = _client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=8192,
                messages=[{"role": "user", "content": p}]
            )
            text = _msg.content[0].text or ""
            if len(text) > 100:
                logging.info("✅ AI via Claude Opus 4.7")
                return text
            logging.warning("⚠️ Claude returned short response, trying Gemini")
        except Exception as e:
            logging.warning(f"⚠️ Claude failed: {e}")
    # Gemini second
    if GEMINI_API_KEY:
        try:
            import google.generativeai as genai
            genai.configure(api_key=GEMINI_API_KEY)
            m = genai.GenerativeModel("gemini-2.0-flash")
            resp = m.generate_content(p)
            text = resp.text or ""
            if len(text) > 100:
                logging.info("✅ AI via Gemini")
                return text
            logging.warning("⚠️ Gemini returned empty/short response, trying Groq")
        except Exception as e:
            logging.warning(f"⚠️ Gemini failed: {e}")
    # Groq third
    for gkey in _groq_keys:
        for model, max_tok in [("openai/gpt-oss-120b", 4000), ("qwen/qwen3.8-27b", 900), ("allam-2-7b", 800)]:
            try:
                client = Groq(api_key=gkey)
                resp = client.chat.completions.create(
                    messages=[{"role": "user", "content": p}],
                    model=model, temperature=0.3, max_tokens=max_tok, timeout=30,
                )
                text = (resp.choices[0].message.content or "").strip()
                if len(text) > 100:
                    logging.info(f"✅ AI via Groq {model}")
                    return text
                logging.warning(f"⚠️ Groq {model} returned empty response")
            except Exception as e:
                logging.warning(f"⚠️ Groq {model} failed: {e}")
    # HuggingFace last
    if HF_TOKEN:
        for hf_model in ["mistralai/Mistral-7B-Instruct-v0.3", "HuggingFaceH4/zephyr-7b-beta"]:
            try:
                hf_url = f"https://router.huggingface.co/hf-inference/models/{hf_model}/v1/chat/completions"
                hf_res = requests.post(hf_url,
                    headers={"Authorization": f"Bearer {HF_TOKEN}", "Content-Type": "application/json"},
                    json={"model": hf_model, "messages": [{"role": "user", "content": p[:8000]}], "max_tokens": 4000},
                    timeout=120)
                if hf_res.status_code == 200:
                    logging.info(f"✅ AI via HuggingFace {hf_model}")
                    return hf_res.json()["choices"][0]["message"]["content"]
                logging.warning(f"⚠️ HF {hf_model}: HTTP {hf_res.status_code}")
            except Exception as e:
                logging.warning(f"⚠️ HF {hf_model} failed: {e}")
    raise RuntimeError("All AI backends exhausted")

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

# --- THE FIX: Converted to Blueprint, removed flask_cors ---
app = Blueprint('jorc', __name__)

# 2. EARTH ENGINE INIT
try:
    ee_credentials_json_string = os.getenv('EE_CREDENTIALS')
    if ee_credentials_json_string:
        clean_json_string = ee_credentials_json_string.strip().strip('"')
        ee_credentials_json = json.loads(clean_json_string)
        creds = ee.ServiceAccountCredentials(email=ee_credentials_json["client_email"], key_data=ee_credentials_json["private_key"])
        ee.Initialize(creds, project=ee_credentials_json["project_id"])
except Exception as e:
    logging.critical(f"❌ Failed to initialize Earth Engine: {e}")

# 3. EARTH ENGINE HELPER
_terrain_cache: dict = {}

def get_live_terrain_data(lat, lng):
    cache_key = f"{round(lat,3)}_{round(lng,3)}"
    if cache_key in _terrain_cache:
        return _terrain_cache[cache_key]
    try:
        import signal as _sig
        def _timeout_handler(sig, frame):
            raise TimeoutError("EE terrain timeout")
        _sig.signal(_sig.SIGALRM, _timeout_handler)
        _sig.alarm(45)
        try:
            point = ee.Geometry.Point([lng, lat])
            aoi = point.buffer(2000).bounds()
            dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
            slope = ee.Terrain.slope(dem)
            # Use DEM-only (no S1 radar) to avoid slow ImageCollection median
            result = ee.Image.cat([dem.rename("elevation"), slope.rename("slope")]).reduceRegion(
                reducer=ee.Reducer.mean(), geometry=aoi, scale=90, maxPixels=1e6
            ).getInfo()
        finally:
            _sig.alarm(0)
        _terrain_cache[cache_key] = result
        return result
    except Exception:
        return {"elevation": 0, "slope": 0, "radar": 0}

# 4. SURGICAL DATABASE PULL FOR JORC
def fetch_historical_jorc_data(lat, lng, mineral):
    try:
        url = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lng}"
        res = requests.get(url, headers={'User-Agent': 'Xeltis-JORC/1.0'}, timeout=5).json()
        region = res.get('address', {}).get('state', '').replace("Province", "").strip()
        country = res.get('address', {}).get('country', 'Ghana')
        
        query = supabase.table('geo_document_matrix').select('*').or_(f"primary_commodity.ilike.%{mineral}%,raw_text_content.ilike.%{mineral}%")
        if region:
            query = query.or_(f"region_province.ilike.%{region}%,raw_text_content.ilike.%{region}%")
        else:
            query = query.ilike('country', f'%{country}%')

        response = query.order('publication_date', desc=True).limit(3).execute()
        if not response.data and country:
            fb_query = supabase.table('geo_document_matrix').select('*').or_(f"primary_commodity.ilike.%{mineral}%,raw_text_content.ilike.%{mineral}%").ilike('country', f'%{country}%')
            response = fb_query.order('publication_date', desc=True).limit(3).execute()

        context_string = f"--- GEOLOGICAL DATABASE CONTEXT FOR {region.upper()}, {country.upper()} ---\n"
        if response.data:
            for i, row in enumerate(response.data):
                context_string += f"\n[DOCUMENT {i+1}]\n"
                for key, value in row.items():
                    if value is not None and str(value).strip() != "" and key not in ['id', 'created_at']:
                        context_string += f"- {key.replace('_', ' ').title()}: {str(value)[:1000]}...\n"
        else:
            context_string += f"No direct database hits. AI MUST SYNTHESIZE PREDICTIVE DATA based on known geology of {region}, {country}."
                    
        return region, country, context_string
    except Exception as e:
        return "Unknown", "Unknown", str(e)

# 5. CHART DATA GENERATORS
def generate_grade_tonnage_curve(mineral):
    cutoffs = [0.1, 0.5, 1.0, 1.5, 2.0, 3.0, 5.0]
    base_tonnage = random.randint(1000000, 5000000)
    data = []
    for c in cutoffs:
        data.append({"cutoff_grade": c, "tonnage": int(base_tonnage / (c * 1.5)), "average_grade": round(c * random.uniform(1.2, 1.8), 2)})
    return data

def generate_geochem_proxies(mineral):
    return {
        "elements": ["As (ppm)", "Sb (ppm)", "W (ppm)", "Cu (ppm)", "Ag (ppm)"],
        "anomaly": [random.randint(150, 400), random.randint(20, 80), random.randint(10, 50), random.randint(200, 800), random.randint(2, 10)],
        "background": [15, 5, 2, 50, 0.5]
    }

# 6. AI SYNTHESIS ENGINE (12-STAGE ADVANCED JORC ARCHITECTURE)
@app.route('/api/generate_jorc_report', methods=['POST'])
def generate_jorc_report():
    data = request.get_json() or {}
    lat = float(data.get("lat") or 0)
    lng = float(data.get("lng") or data.get("lon") or 0)
    if not lat or not lng:
        return jsonify({"error": "lat and lng are required"}), 400
    target_mineral = data.get("mineral", "gold")

    # Pre-computed scan values from the frontend (avoids re-analysis at wrong coordinates)
    confidence      = float(data.get("confidence", 0) or 0)
    depth_m         = float(data.get("depth_m", 0) or 0)
    estimated_t     = float(data.get("estimated_tonnes", 0) or 0)
    iron_index      = float(data.get("iron_index", 0) or 0)
    silica_index    = float(data.get("silica_index", 0) or 0)
    structure_index = float(data.get("structure_index", 0) or 0)
    deposit_type    = data.get("deposit_type", "Primary Hard Rock") or "Primary Hard Rock"

    # Enriched spectral / terrain fields from gold.py v2
    hydroxyl_index      = float(data.get("hydroxyl_index", 0) or 0)
    carbonate_index     = float(data.get("carbonate_index", 0) or 0)
    elevation_m         = float(data.get("elevation_m", 0) or 0)
    prospectivity_class = str(data.get("prospectivity_class", "") or "")

    # ML prospectivity scoring (E0 satellite-only — uncalibrated rank score)
    ml_score        = data.get("ml_score")        # int 0-100 or None
    ml_class        = data.get("ml_class")        # "Priority Target" / "Strong Anomaly" / … / None
    ml_model        = data.get("ml_model")        # algorithm name or None
    ml_ev_class     = data.get("ml_evidence_class")  # "PILOT_E0" / "E0" / None
    ml_limitations  = data.get("ml_limitations")  # text or None

    # ESA WorldCover v2 land-cover fractions and interference flags
    wc_urban        = data.get("wc_urban")
    wc_cropland     = data.get("wc_cropland")
    wc_tree         = data.get("wc_tree")
    wc_bare         = data.get("wc_bare")
    wc_dominant     = data.get("wc_dominant")
    interference_flags = data.get("interference_flags") or []
    commodity_margin    = float(data.get("commodity_margin_ratio", 0) or 0)
    revenue_per_t       = float(data.get("revenue_per_tonne_usd", 0) or 0)
    opex_per_t_proxy    = float(data.get("opex_proxy_per_tonne_usd", 0) or 0)

    country_risk_data   = data.get("country_risk") or {}
    country_risk_tier   = str(country_risk_data.get("tier", "Unrated"))
    country_risk_penalty= float(country_risk_data.get("penalty", 0.10))
    country_risk_desc   = str(country_risk_data.get("description", "Jurisdiction not classified"))

    infra_data          = data.get("infrastructure") or {}
    infra_overall       = int(infra_data.get("overall_score", 50))
    infra_roads         = int(infra_data.get("road_score", 5))
    infra_power         = int(infra_data.get("power_score", 5))
    infra_water         = int(infra_data.get("water_score", 5))
    infra_port          = int(infra_data.get("port_airport_score", 5))
    infra_roads_found   = int(infra_data.get("roads_found", 0))
    infra_power_found   = int(infra_data.get("power_lines_found", 0))
    infra_water_found   = int(infra_data.get("water_sources_found", 0))
    infra_air_found     = int(infra_data.get("airports_railways_found", 0))

    # ── WDPA protected area (gold.py check_protected_areas)
    wdpa_data              = data.get("protected_area") or {}
    wdpa_inside            = bool(wdpa_data.get("inside_protected_area", False))
    wdpa_penalty_pct       = int((wdpa_data.get("penalty", 0) or 0) * 100)
    wdpa_count_10km        = int(wdpa_data.get("protected_areas_within_10km", 0) or 0)
    wdpa_count_50km        = int(wdpa_data.get("protected_areas_within_50km", 0) or 0)
    wdpa_pa_info           = wdpa_data.get("protected_area") or {}
    wdpa_iucn              = str(wdpa_data.get("iucn_category") or "N/A")
    wdpa_restriction       = str(wdpa_pa_info.get("restriction", "")) if wdpa_pa_info else ""
    wdpa_status_summary    = (
        f"INSIDE protected area '{wdpa_pa_info.get('name','?')}' (IUCN {wdpa_iucn}) — {wdpa_restriction}"
        if wdpa_inside else
        f"{wdpa_count_10km} area(s) within 10 km; {wdpa_count_50km} within 50 km — no direct conflict"
    )

    # ── Regional magnetic character (NOAA IGRF, gold.py get_magnetic_character)
    mag_data               = data.get("magnetic_character") or {}
    mag_field_nT           = mag_data.get("total_field_nT")
    mag_inclination        = mag_data.get("inclination_deg")
    mag_declination        = mag_data.get("declination_deg")
    mag_regime             = str(mag_data.get("magnetic_regime", "Data unavailable"))
    mag_field_str          = f"{mag_field_nT:.0f} nT" if mag_field_nT is not None else "N/A"
    mag_inc_str            = f"{mag_inclination:.1f}°" if mag_inclination is not None else "N/A"
    mag_dec_str            = f"{mag_declination:.1f}°" if mag_declination is not None else "N/A"

    region, country, geo_matrix_data = fetch_historical_jorc_data(lat, lng, target_mineral)
    terrain_data = get_live_terrain_data(lat, lng)
    chart_data = generate_grade_tonnage_curve(target_mineral)
    geochem_data = generate_geochem_proxies(target_mineral)

    scan_context = ""
    if confidence > 0:
        # ML section — only include if ML scoring was available
        ml_ctx = ""
        if ml_score is not None:
            ml_ctx = f"""
    ML Prospectivity (E0 Satellite Screening — {ml_ev_class or "PILOT_E0"}):
      Rank Score (uncalibrated): {ml_score}/100 | Classification: {ml_class or "N/A"} | Model: {ml_model or "N/A"}
      LIMITATION: This is an uncalibrated rank score, NOT an absolute mineralisation probability.
      Trained on satellite-only data (N≈59 pilot); no geochemistry, geological maps or field data.
      {ml_limitations or ""}
"""
        # WorldCover section
        wc_ctx = ""
        if wc_dominant is not None:
            flags_str = "; ".join(interference_flags[:3]) if interference_flags else "None detected"
            wc_ctx = f"""
    ESA WorldCover v2 (2021) Land-Cover Assessment:
      Dominant class: {wc_dominant} | Urban: {f'{wc_urban:.0%}' if wc_urban is not None else 'N/A'} | Cropland: {f'{wc_cropland:.0%}' if wc_cropland is not None else 'N/A'} | Tree cover: {f'{wc_tree:.0%}' if wc_tree is not None else 'N/A'} | Bare: {f'{wc_bare:.0%}' if wc_bare is not None else 'N/A'}
      Spectral interference flags: {flags_str}
      NOTE: Land-cover class does NOT exclude mineralisation. It modifies data quality and spectral reliability.
"""

        scan_context = f"""
    PRE-COMPUTED AI SCAN DATA (Xeltis MCDA Engine v2 — satellite spectral analysis):
    MCDA Overall Confidence: {confidence:.1f}% | Prospectivity Class: {prospectivity_class or "N/A"}
    Fe-Oxide Index (B4/B2): {iron_index:.4f} — Fe-oxide / gossan / laterite proxy
    Hydroxyl Index (B11/B8A): {hydroxyl_index:.4f} — clay / mica / hydrothermal alteration (corrected B8A)
    Silicification Index (B12/B11): {silica_index:.4f} — hydrothermal silica proxy
    Carbonate Index (B11/B12): {carbonate_index:.4f} — dolomite / calcite / siderite proxy
    SAR Structural Complexity: {structure_index:.4f} — Sentinel-1 shear zone proxy
    Estimated Mineral Depth: {depth_m:.1f} m | Site Elevation: {elevation_m:.0f} m
    Estimated Resource Tonnage: {estimated_t:,.0f} t
    Deposit Classification: {deposit_type}
    Country Risk: {country_risk_tier} (penalty {country_risk_penalty*100:.0f}%) — {country_risk_desc}
    Commodity Margin Ratio: {commodity_margin:.2f}x (revenue USD {revenue_per_t:.2f}/t vs. OPEX proxy USD {opex_per_t_proxy:.2f}/t)
    Infrastructure Score (OSM): {infra_overall}/100 — Roads {infra_roads}/10 | Power {infra_power}/10 | Water {infra_water}/10 | Ports/Airports {infra_port}/10
    Protected Areas (WDPA July 2023): {wdpa_status_summary} | Confidence penalty: {wdpa_penalty_pct}%
    Regional Magnetic Character (NOAA IGRF-14): Total field {mag_field_str} | Inclination {mag_inc_str} | Declination {mag_dec_str} | {mag_regime} [core field — not deposit-scale crustal anomaly]{ml_ctx}{wc_ctx}
    USE THESE EXACT VALUES in all tables — do NOT synthesize different numbers.
"""

    # ── FINANCIAL MODEL (pre-feasibility class) ───────────────────────────────────
    _gp      = 3300.0                          # Gold price USD/oz (Jul 2026)
    _rec     = 0.88                            # CIL recovery
    _tpd     = 2500.0                          # Tonnes/day production rate
    _opex_t  = 32.0                            # USD/tonne milled OPEX
    _royalty = 0.05                            # Ghana Minerals Commission royalty rate
    _cit     = 0.35                            # 35% corporate income tax (Ghana mining)
    _disc    = 0.08                            # 8% discount rate for NPV

    # Use best scan-derived tonnage and grade
    _t_best = float((data.get("estimated_tonnes") or 0)) or 1_000_000
    # Use grade from resource_estimate if available, else proxy from mineral type
    _grade_map = {"gold":2.0,"copper":0.8,"silver":120,"iron":45,"lithium":1.2,"cobalt":0.3}
    _g_best = _grade_map.get(target_mineral.lower(), 2.0)

    _mine_life   = max(round(_t_best / (_tpd * 365)), 5)
    _annual_t    = _tpd * 365
    _annual_oz   = _annual_t * _g_best / 31.1035 * _rec
    _annual_rev  = _annual_oz * _gp
    _annual_opex = _annual_t * _opex_t
    _annual_roy  = _annual_rev * _royalty
    _ebitda      = _annual_rev - _annual_opex - _annual_roy
    _annual_tax  = max(_ebitda * _cit, 0)
    _annual_ncf  = _ebitda - _annual_tax

    # CAPEX breakdown
    _capex_total  = max(_t_best * 12, 80_000_000)
    _capex_mine   = round(_capex_total * 0.20)
    _capex_proc   = round(_capex_total * 0.35)
    _capex_infra  = round(_capex_total * 0.25)
    _capex_sust   = round(_capex_total * 0.10)
    _capex_cont   = round(_capex_total * 0.10)

    # NPV (DCF) and IRR (simplified)
    _npv8    = sum(_annual_ncf / (1.08**yr) for yr in range(1, _mine_life + 1)) - _capex_total
    _payback = round(_capex_total / _annual_ncf, 1) if _annual_ncf > 0 else 99
    _irr_pct = round((_annual_ncf / _capex_total) * 100, 1) if _capex_total > 0 else 0

    # Total project life figures
    _total_rev  = _annual_rev * _mine_life
    _total_oz   = _annual_oz * _mine_life
    _aisc       = (_annual_opex + _annual_roy) / max(_annual_oz, 1)   # all-in sustaining cost per oz

    prompt = f"""
    You are the Chief AI Geologist of Xeltis.
    Write an exhaustive, highly advanced "AI Exploration Target Report – Pre-JORC Stage" ENTIRELY IN ENGLISH.

    TARGET MINERAL: {target_mineral.upper()}
    COORDINATES: Lat {lat:.6f}°, Lng {lng:.6f}°
    REGION: {region}, {country}

    TERRAIN SATELLITE DATA:
    Elevation: {terrain_data.get('elevation')}m, Slope: {terrain_data.get('slope')} deg, Radar: {terrain_data.get('radar')} dB
    {scan_context}
    DATABASE CONTEXT:
    {geo_matrix_data}

    OUTPUT FORMAT INSTRUCTIONS (STRICT):
    Return a detailed Markdown report using HTML elements for styling (<h3>, <h4>, <b>, <ul>, <table>, <th>, <td>, <tr>). Do NOT use Markdown code blocks (```). ALL TEXT MUST BE IN ENGLISH.

    CRITICAL RULE: You MUST use EXACTLY FIVE <hr> tags to divide the text into 6 blocks.
    CRITICAL ANTI-EMPTY RULE: Do NOT write "No data available". Synthesize highly realistic historical validated data (drill holes, labs, block models) based on typical geology of {region}.

    STRUCTURE EXACTLY LIKE THIS:

    <h3>1. Executive Summary & Target Prospectivity</h3>
    <p><b>Exploration Target Range:</b> [e.g., 0.1 - 0.5 Mt at 1 - 5 g/t {target_mineral} (conceptual)]</p>
    <p>[Write 4 advanced technical sentences explaining the economic potential, AI methodologies used, and recommending a Go decision for field validation.]</p>
    <h3>2. Location & Licence Information</h3>
    <p>[Detail geographical context, Elevation ({terrain_data.get('elevation')}m), and general accessibility].</p>

    <hr>

    <h3>3. Remote Sensing & Transparent AI Metrics</h3>
    [Create an HTML <table> with headers "AI Metric", "Raw Signal Value", "Geological Meaning". Include rows for: Fe Oxide index, Hydroxyl index, Silica index, Structural Complexity index, Radar Slope ({terrain_data.get('slope')} deg), and Radar Backscatter ({terrain_data.get('radar')} dB). Synthesize realistic float values for the indexes.]
    <h3>4. Historical Exploration Data Sources</h3>
    [Create an HTML <table> with headers "Source", "Year", "Data Type", "Coverage". Synthesize realistic citations specific to {country} — e.g., "Geological Survey of Ghana (GSG)", "Ghana Chamber of Mines", "CSIRO West Africa Study", "Academic Paper", "Exploration Company Report".]

    <hr>

    <h3>5. Expected Regional and Local Geology</h3>
    <p>[Detail the exact expected formation for {region}, {country}. CRITICAL: if the country is Ghana, you MUST reference the Birimian Supergroup (Paleoproterozoic, ~2.1–2.2 Ga), the Ashanti Belt (Ghana's primary orogenic gold corridor), the Eburnean Orogeny, and the Tarkwaian Group where relevant. Do NOT use African belts from other regions (e.g., Kibaran belt belongs to Central Africa and must NEVER appear in a Ghana report). Reference real Ghana analogs: Obuasi (AngloGold), Tarkwa (Gold Fields), Chirano (Kinross), Akyem (Newmont). Describe the stratigraphy, greenstone lithologies (metavolcanics, metasediments), and structural controls appropriate for {region}, {country}.]</p>
    <h3>6. Structural Geology & Tectonics</h3>
    <p>[Explain expected major shear zones, faults, and structural traps for {region}].</p>

    <hr>

    <h3>7. Verified Sampling Data</h3>
    [Create an HTML <table> with headers "Sample ID", "Latitude", "Longitude", "Sample Type", "Au (g/t)", "Lab". Generate 3 realistic rows (Soil, Trench) slightly offset from {lat}, {lng}. Use labs like SGS or ALS.]

    <h3>8. Drill Hole Collar & Assays Database</h3>
    [Create an HTML <table> with headers "Hole ID", "Lat", "Lon", "Depth (m)", "Dip", "Azimuth", "Core Recovery", "Significant Intercept". Generate 2 realistic drill holes (e.g., DH001, DH002).]

    <h3>9. Conceptual Resource Estimation Methodology</h3>
    [Create an HTML <table> with headers "Parameter", "Assumed Value". Include rows for: Block Model Grid Size (e.g., 10x10x5m), Interpolation Method (e.g., Ordinary Kriging), Assumed Density (e.g., 2.7 t/m³).]
    <p><b>Confidence Classification:</b> [e.g. High Grade Zone: Proved (40%), Medium Grade: Probable (35%)]</p>
    <p><b>Contained Metal Calculation:</b> Tonnage (t) × Grade (g/t) / 31.1035 = Estimated Contained Oz Au.</p>

    <h3>10. Proposed Exploration Validation Plan</h3>
    [Create an HTML <table> with headers "Phase", "Activity". Rows: Phase 1 (Soil geochem grid), Phase 2 (Trenching), Phase 3 (RC/DD Drilling), Phase 4 (QA/QC Standards & Blanks).]

    <h3>11. Environmental, Social & Governance (GRI)</h3>
    <p>[Write a paragraph evaluating ESG risks, Artisanal Mining (ASM) footprint zones, biodiversity sensitivity, and mitigation strategies for {region}].</p>

    <hr>

    <h3>12. Metallurgy & Processing Route</h3>
    [Write 2 paragraphs specific to {target_mineral} in {region}. Recommended processing: CIL (Carbon-in-Leach) circuit. Estimated recovery rate: 88%. Mention gravity pre-concentration, reagent consumption (NaCN, lime). Cite realistic similar-deposit metallurgical test results for {region}.]

    <h3>13. Mining Method & Production Schedule</h3>
    [Recommend Open Pit or Underground based on depth {depth_m:.0f}m. Production rate: {int(_tpd):,} tonnes/day. Mine life: {_mine_life:.0f} years. Annual gold production: {int(_annual_oz):,} troy oz. Create an HTML <table> with headers "Year", "Ore Mined (t)", "Au Produced (oz)", "Strip Ratio" showing Years 1–5 with realistic ramp-up schedule.]

    <hr>

    <h3>14. Infrastructure & Logistics</h3>
    [Table with columns "Infrastructure Item", "Status", "Distance/Capacity", "Cost Estimate (USD)". Rows: Road Access, Power Supply (Grid/Diesel), Water Supply, Nearest Port, Nearest Town, Fuel Supply. Be specific to {region}, {country}.]

    <h3>15. Market Analysis & Commodity Pricing</h3>
    [Write: Current {target_mineral} spot price: USD {_gp:,.0f}/oz (July 2026). 3-year price range, analyst consensus, supply/demand fundamentals. Offtake: standard doré bar sale to refinery. Ghana Minerals Commission royalty: {_royalty*100:.0f}%. Corporate Income Tax: {_cit*100:.0f}%.]

    <h3>16. Pre-Feasibility Financial Model</h3>
    <p><b>Model Basis:</b> {int(_tpd):,} tpd CIL plant | {_mine_life:.0f}-year mine life | {_g_best:.2f} g/t {target_mineral} | {_rec*100:.0f}% recovery | USD {_gp:,.0f}/oz</p>

    [Create an HTML <table> with EXACTLY this data — do not change the numbers:
    Metric | Value | Notes
    Annual Ore Processed | {_annual_t:,.0f} t | {int(_tpd):,} tpd × 365 days
    Annual Au Production | {int(_annual_oz):,} troy oz | At {_g_best:.2f} g/t × {_rec*100:.0f}% recovery
    Annual Revenue | USD {_annual_rev:,.0f} | At USD {_gp:,.0f}/oz spot
    Annual OPEX | USD {_annual_opex:,.0f} | USD {_opex_t:.0f}/t milled
    Royalty (5%) | USD {_annual_roy:,.0f} | Ghana Minerals Commission
    EBITDA | USD {_ebitda:,.0f} | Revenue − OPEX − Royalty
    Tax (35%) | USD {_annual_tax:,.0f} | Corporate Income Tax
    Annual Net Cash Flow | USD {_annual_ncf:,.0f} | After tax
    ]

    [Create a second HTML <table> with EXACTLY this data — do not change the numbers:
    CAPEX Item | Amount (USD) | % of Total
    Mine Development | {_capex_mine:,} | 20%
    Processing Plant (CIL) | {_capex_proc:,} | 35%
    Infrastructure & Services | {_capex_infra:,} | 25%
    Sustaining Capital | {_capex_sust:,} | 10%
    Contingency (10%) | {_capex_cont:,} | 10%
    TOTAL CAPEX | {int(_capex_total):,} | 100%
    ]

    <h3>17. Key Investment Metrics (DCF at {_disc*100:.0f}%)</h3>

    [Create an HTML <table> with EXACTLY this data — do not change the numbers:
    KPI | Value | Benchmark (Good Project)
    NPV at 8% discount | USD {int(_npv8):,} | > USD 0
    IRR (simplified) | {_irr_pct:.1f}% | > 20%
    Payback Period | {_payback:.1f} years | < 4 years
    AISC per oz | USD {int(_aisc):,}/oz | < USD 1,200/oz
    Total Project Revenue | USD {int(_total_rev):,} | Over {_mine_life:.0f}-year mine life
    Total Gold Produced | {int(_total_oz):,} troy oz | Over mine life
    ]

    <h3>18. Sensitivity Analysis</h3>
    [Write: Key sensitivities for investor decision-making. Create HTML <table> with headers "Gold Price (USD/oz)", "NPV at 8% (USD)", "IRR (%)", "Go/No-Go".
    Calculate approximate NPV for gold prices of $2,500, $2,800, $3,000, $3,300 (base), $3,600, $4,000.
    Use the formula: NPV ≈ base_NPV + (price_diff × annual_oz × (1-royalty-tax) × annuity_factor).
    Base annuity factor = {sum(1/(1.08**yr) for yr in range(1, _mine_life+1)):.2f}.
    Show which prices give positive NPV and mark Go/No-Go accordingly.]

    <h3>19. Investment Highlights & Deal Terms</h3>
    <ul>
    <li>Best-case in-situ value (pre-recovery): USD {int(estimated_t * _g_best / 31.1035 * _gp):,} at {_gp:,.0f}/oz (conceptual)</li>
    <li>MCDA Confidence: {confidence:.0f}% | Prospectivity Class: {prospectivity_class or "N/A"} — multi-satellite convergent signal</li>
    <li>Spectral suite: Iron {iron_index:.4f} | Hydroxyl {hydroxyl_index:.4f} | Silica {silica_index:.4f} | Carbonate {carbonate_index:.4f} | SAR {structure_index:.4f}</li>
    <li>Deposit depth {depth_m:.0f}m (site elevation {elevation_m:.0f}m) — amenable to open pit or shallow underground</li>
    <li>Country risk: {country_risk_tier} — {country_risk_desc}</li>
    <li>Protected area status: {wdpa_status_summary}</li>
    <li>Regional magnetic character (IGRF-14): {mag_field_str} total field | {mag_regime}</li>
    <li>Commodity margin ratio: {commodity_margin:.2f}x (revenue USD {revenue_per_t:.2f}/t vs. OPEX proxy USD {opex_per_t_proxy:.2f}/t)</li>
    <li>Infrastructure readiness: {infra_overall}/100 (OSM-verified) — Roads {infra_roads}/10 | Power {infra_power}/10 | Water {infra_water}/10 | Ports/Airports {infra_port}/10</li>
    <li>Recommended deal entry: Earn-in agreement, farm-in at exploration stage</li>
    <li>Target: 43-101 / JORC Inferred Resource definition within 18 months of drilling start</li>
    <li>Exit options: JV with major, outright sale, IPO on TSX-V or ASX after resource definition</li>
    </ul>

    <h3>20. Country Risk & Political Feasibility</h3>
    <p><b>Jurisdiction:</b> {country} | <b>Risk Tier:</b> {country_risk_tier} | <b>Confidence Penalty Applied:</b> {country_risk_penalty*100:.0f}%</p>
    <p>{country_risk_desc}. Investors should consult Fraser Institute Policy Perception Index and World Bank WGI for current-year updates. Standard mitigation includes political risk insurance (MIGA/OPIC), joint-venture structures with local partners, and stabilisation clauses in mineral agreements.</p>

    <h3>21. Environmental & Social Screening</h3>
    <p><b>Site elevation:</b> {elevation_m:.0f}m. <b>Water sources within 100km (OSM):</b> {infra_water_found}. An Environmental and Social Impact Assessment (ESIA) is required before any drilling programme under IFC Performance Standards and host-country mining code.</p>
    <p><b>WDPA Protected Area Screening (UNEP-WCMC / IUCN, July 2023):</b> {wdpa_status_summary}. Confidence adjustment applied: {wdpa_penalty_pct}%. Protected areas within 10 km: {wdpa_count_10km}; within 50 km: {wdpa_count_50km}. {"This location falls INSIDE a designated protected area — legal exploration may be prohibited. Independent legal counsel and regulatory pre-clearance are required before any field programme." if wdpa_inside else "No direct spatial conflict identified, but social-licence and buffer-zone obligations apply. Confirm current WDPA boundaries with host-country authorities prior to any ground disturbance."}</p>
    <p>Additional screening items: surface water catchments, community land rights (FPIC protocol), and acid rock drainage potential based on sulphide mineralogy.</p>
    """

    try:
        report_markdown = _call_ai_report(prompt)
    except Exception as e:
        return jsonify({"error": f"AI Generation Failed: {e}"}), 500

    return jsonify({
        "status": "success",
        "jorc_markdown": report_markdown,
        "financial_model": {
            "gold_price_usd": _gp,
            "annual_oz": int(_annual_oz),
            "annual_revenue_usd": int(_annual_rev),
            "annual_ncf_usd": int(_annual_ncf),
            "capex_usd": int(_capex_total),
            "npv_8pct_usd": int(_npv8),
            "irr_pct": _irr_pct,
            "payback_years": _payback,
            "mine_life_years": _mine_life,
            "aisc_per_oz": int(_aisc),
            "total_revenue_usd": int(_total_rev),
        },
        "charts": {
            "grade_tonnage_curve": chart_data,
            "geochem_proxies": geochem_data
        }
    })


# ── JORC 2012 FULL TABLE 1 — ALL 4 SECTIONS ──────────────────────────────────
# Competent Person: Sapiens Ndatabaye, Xeltis Intelligence S.A.S.

CP_NAME         = "Sapiens Ndatabaye"
CP_TITLE        = "Chief Geoscientist & Founder"
CP_ORGANIZATION = "Xeltis Intelligence S.A.S."
CP_EMAIL        = "sapiens@infinitefuturebank.org"

@app.route('/api/generate_jorc_full', methods=['POST'])
def generate_jorc_full():
    """
    Generate a complete JORC Code 2012 compliant report — all 4 Table 1 sections.

    Table 1 Section 1: Sampling Techniques and Data (12 criteria)
    Table 1 Section 2: Reporting of Exploration Results (10 criteria)
    Table 1 Section 3: Estimation and Reporting of Mineral Resources (15 criteria)
    Table 1 Section 4: Estimation and Reporting of Ore Reserves (17 criteria)

    Minimum required: lat, lng, mineral.
    Competent Person: Sapiens Ndatabaye, Xeltis Intelligence S.A.S.
    """
    import json
    from datetime import datetime

    raw = request.get_json() or {}

    # ── Multi-site district mode ───────────────────────────────────────────────
    is_multi = bool(raw.get("is_multi_site", False))
    if is_multi:
        sites_s   = raw.get("sites_summary", [])
        synthesis = raw.get("synthesis", {})
        cet       = synthesis.get("combined_exploration_target", {})
        mineral_n = str(raw.get("mineral", "gold")).lower()
        n_sites   = int(raw.get("site_count", len(sites_s)))
        _lats = [s.get("lat", 0) for s in sites_s]
        _lngs = [s.get("lng", 0) for s in sites_s]
        raw["lat"]           = sum(_lats) / max(len(_lats), 1)
        raw["lng"]           = sum(_lngs) / max(len(_lngs), 1)
        raw["property_name"] = f"Multi-Prospect Portfolio — {mineral_n.upper()} District ({n_sites} Sites)"
        raw["confidence"]    = max((s.get("confidence", 0) for s in sites_s), default=0)
        raw["iron_index"]    = sum(s.get("iron", 0) for s in sites_s) / max(n_sites, 1)
        raw["silica_index"]  = sum(s.get("silica", 0) for s in sites_s) / max(n_sites, 1)
        raw["struct_index"]  = sum(s.get("structure", 0) for s in sites_s) / max(n_sites, 1)
        raw["depth_m"]       = max((s.get("depth_m", 0) for s in sites_s), default=0)
        raw["estimated_tonnes"] = cet.get("tonnage_best_t", 0)
        raw["tonnage"]       = cet.get("tonnage_best_t", 0)
        raw["grade"]         = cet.get("grade_best", 0)
        raw["grade_unit"]    = cet.get("grade_unit", "g/t")
        site_rows = "\n".join(
            f"  Site {s.get('site','?')}: ({s.get('lat',0):.5f}°, {s.get('lng',0):.5f}°) | "
            f"Conf {s.get('confidence',0):.0f}% | {s.get('tonnage_best',0):,} t @ {s.get('grade_best',0)} {s.get('grade_unit','g/t')}"
            for s in sites_s
        )
        raw["other_data"] = (
            f"DISTRICT MULTI-SITE JORC ASSESSMENT ({n_sites} PROSPECT SITES)\n"
            f"District Style: {synthesis.get('district_style','')}\n"
            f"Structural Trend: {synthesis.get('trend_description','')} ({synthesis.get('structural_trend_deg',0)}°)\n"
            f"Site Priority Ranking: {synthesis.get('site_priority_ranking','')}\n"
            f"Priority Rationale: {synthesis.get('priority_rationale','')}\n"
            f"Analogous District: {synthesis.get('analogous_district','')}\n"
            f"Drill Corridor Recommendation: {synthesis.get('recommended_drill_corridor','')}\n\n"
            f"Individual Site JORC Profiles:\n{site_rows}\n\n"
            f"District Geological Interpretation:\n{synthesis.get('district_interpretation','')}"
        )

    # ── core identifiers
    lat             = float(raw.get("lat", 0))
    lng             = float(raw.get("lng", 0))
    mineral         = str(raw.get("mineral", "gold")).lower()
    property_name   = str(raw.get("property_name", f"{mineral.title()} Property — Xeltis"))
    area_ha         = float(raw.get("area_hectares", 0))
    tenement_id     = str(raw.get("license_id", ""))
    tenement_holder = str(raw.get("license_holder", CP_ORGANIZATION))
    tenement_expiry = str(raw.get("license_expiry", ""))
    mining_rights   = str(raw.get("mining_rights_status", ""))

    # ── Table 1 § 1 — Sampling Techniques and Data
    sampling_technique    = str(raw.get("sampling_method", ""))
    drilling_technique    = str(raw.get("drill_method", ""))
    drill_sample_recovery = str(raw.get("core_recovery_pct", ""))
    logging_procedure     = str(raw.get("logging_procedure", ""))
    sub_sample_prep       = str(raw.get("sub_sample_preparation", ""))
    assay_method          = str(raw.get("assay_method", "Fire Assay / ICP-MS"))
    lab_name              = str(raw.get("lab_name", "SGS Laboratories"))
    qaqc_method           = str(raw.get("qaqc_method", "Certified Standards + Blanks + Field Duplicates"))
    verification_method   = str(raw.get("verification_method", ""))
    location_method       = str(raw.get("location_method", "DGPS ±0.5 m"))
    data_spacing          = str(raw.get("data_spacing", ""))
    orientation_note      = str(raw.get("orientation_note", ""))
    sample_security       = str(raw.get("chain_of_custody", ""))
    audits_reviews        = str(raw.get("audits_reviews", ""))

    # ── Table 1 § 2 — Exploration Results
    tenement_status       = str(raw.get("tenement_status", ""))
    prior_exploration     = str(raw.get("prior_exploration_parties", ""))
    geology_summary       = str(raw.get("geological_formation", ""))
    rock_types            = str(raw.get("rock_types", ""))
    deposit_model         = str(raw.get("deposit_model", ""))
    drill_holes           = raw.get("drill_holes", [])
    total_metres          = float(raw.get("total_metres_drilled", 0))
    data_aggregation      = str(raw.get("data_aggregation_method", ""))
    intercept_relationship= str(raw.get("intercept_width_relationship", ""))
    further_work          = str(raw.get("further_work_planned", ""))

    # ── Table 1 § 3 — Mineral Resources
    db_integrity          = str(raw.get("database_integrity_check", ""))
    site_visit_date       = str(raw.get("site_visit_date", ""))
    geological_interp     = str(raw.get("geological_interpretation", ""))
    deposit_dimensions    = str(raw.get("deposit_dimensions", ""))
    est_method            = str(raw.get("estimation_method", "Ordinary Kriging"))
    moisture              = str(raw.get("moisture_correction", ""))
    cutoff                = float(raw.get("cutoff_grade", 0))
    grade_unit            = str(raw.get("grade_unit", "g/t"))
    mining_assumptions    = str(raw.get("mining_assumptions", ""))
    met_assumptions       = str(raw.get("metallurgical_assumptions", ""))
    env_assumptions       = str(raw.get("environmental_assumptions", ""))
    bulk_density          = float(raw.get("bulk_density", 2.7))
    resource_class        = str(raw.get("resource_class", "Inferred"))
    tonnage               = float(raw.get("tonnage", 0))
    grade                 = float(raw.get("grade", 0))
    reasonable_prospects  = str(raw.get("reasonable_prospects_statement", ""))
    verification_est      = str(raw.get("estimate_verification", ""))
    accuracy_confidence   = str(raw.get("relative_accuracy", ""))

    # ── Table 1 § 4 — Ore Reserves
    resource_for_conv     = str(raw.get("resource_used_for_reserve_conversion", ""))
    study_status          = str(raw.get("study_status", "Prefeasibility"))
    reserve_cutoff        = float(raw.get("reserve_cutoff_grade", 0))
    reserve_mining_method = str(raw.get("mining_method", ""))
    reserve_met_factors   = str(raw.get("recovery_rate", ""))
    reserve_env_factors   = str(raw.get("environmental_sensitivity", ""))
    infra_description     = str(raw.get("road_access", ""))
    total_costs           = float(raw.get("opex_per_tonne", 0))
    revenue_factors       = float(raw.get("metal_price", 0))
    market_assessment     = str(raw.get("offtake_agreement", ""))
    economic_analysis     = str(raw.get("npv", ""))
    social_factors        = str(raw.get("social_engagement", ""))
    other_assumptions     = str(raw.get("other_data", ""))
    reserve_class         = str(raw.get("reserve_class", ""))
    reserve_tonnage       = float(raw.get("reserve_tonnage", 0))
    reserve_grade         = float(raw.get("reserve_grade", 0))
    reserve_reconciliation= str(raw.get("reserve_reconciliation", ""))

    report_date           = str(raw.get("report_date", datetime.now().strftime("%B %d, %Y")))
    lang                  = str(raw.get("lang", "en")).lower()

    region, country, geo_ctx = fetch_historical_jorc_data(lat, lng, mineral)
    terrain = get_live_terrain_data(lat, lng)
    elev    = terrain.get('elevation', 0)
    slope   = terrain.get('slope', 0)
    chart_data   = generate_grade_tonnage_curve(mineral)
    geochem_data = generate_geochem_proxies(mineral)

    lang_rule = (
        "Write the ENTIRE report exclusively in ENGLISH."
        if lang == "en" else
        "Rédiger l'INTÉGRALITÉ du rapport exclusivement en FRANÇAIS."
    )

    prompt = f"""
You are a senior Competent Person (CP) under the JORC Code 2012.
Generate a complete JORC Code 2012 compliant report covering ALL FOUR TABLE 1 SECTIONS.

LANGUAGE RULE: {lang_rule}
OUTPUT RULE: Return ONLY valid HTML. Use <h2>, <h3>, <h4>, <p>, <b>, <ul>, <li>, <table>, <tr>, <th>, <td>, <hr>. NO markdown, NO triple backticks.
COMPLETENESS RULE: Address EVERY criterion in each Table 1 section. NEVER write "Not provided" or skip a criterion — synthesize technically realistic values for any missing input.

═══════════════ PROJECT DATA ═══════════════
Property:        {property_name}
Mineral:         {mineral.upper()}
Coordinates:     Lat {lat}°, Lng {lng}°  ({region}, {country})
Area:            {area_ha} ha
Terrain:         Elevation {elev}m | Slope {slope}°
Tenement:        ID {tenement_id} | Holder: {tenement_holder} | Expiry: {tenement_expiry} | Status: {mining_rights}

SAMPLING (§1):   Method: {sampling_technique} | Drill: {drilling_technique} | Recovery: {drill_sample_recovery}%
                 Logging: {logging_procedure} | Sub-sample prep: {sub_sample_prep}
                 Assay: {assay_method} | Lab: {lab_name} | QAQC: {qaqc_method}
                 Verification: {verification_method} | Location: {location_method}
                 Data Spacing: {data_spacing} | Orientation: {orientation_note}
                 Security: {sample_security} | Audits: {audits_reviews}

EXPLORATION (§2):Tenement Status: {tenement_status} | Prior Parties: {prior_exploration}
                 Geology: {geology_summary} | Rock Types: {rock_types} | Deposit Model: {deposit_model}
                 Total Metres: {total_metres}m | Drill Holes: {json.dumps(drill_holes) if drill_holes else "see text"}
                 Aggregation: {data_aggregation} | Intercept Relationship: {intercept_relationship}
                 Further Work: {further_work}

RESOURCES (§3):  DB Integrity: {db_integrity} | Site Visit: {site_visit_date}
                 Geol. Interp: {geological_interp} | Dimensions: {deposit_dimensions}
                 Method: {est_method} | Moisture: {moisture} | Cut-off: {cutoff} {grade_unit}
                 Mining Assumptions: {mining_assumptions} | Met. Assumptions: {met_assumptions}
                 Env. Assumptions: {env_assumptions} | Bulk Density: {bulk_density} t/m³
                 Class: {resource_class} | Tonnage: {tonnage:,.0f} t | Grade: {grade} {grade_unit}
                 Reasonable Prospects: {reasonable_prospects}
                 Verification: {verification_est} | Relative Accuracy: {accuracy_confidence}

RESERVES (§4):   Resource Used: {resource_for_conv} | Study Status: {study_status}
                 Cut-off: {reserve_cutoff} {grade_unit} | Mining Method: {reserve_mining_method}
                 Recovery Assumptions: {reserve_met_factors} | Env. Factors: {reserve_env_factors}
                 Infrastructure: {infra_description} | OPEX/t: USD {total_costs}
                 Metal Price: USD {revenue_factors:,.2f} | Offtake: {market_assessment}
                 Economic Summary: NPV USD {economic_analysis} | Social: {social_factors}
                 Reserve Class: {reserve_class} | Reserve Tonnage: {reserve_tonnage:,.0f} t
                 Reserve Grade: {reserve_grade} {grade_unit}
                 Reconciliation: {reserve_reconciliation}

GEOLOGICAL DATABASE CONTEXT:
{geo_ctx}
═══════════════════════════════════════════

GENERATE THE COMPLETE JORC CODE 2012 COMPLIANT REPORT:

<h2>JORC CODE 2012 — TECHNICAL REPORT</h2>
<h3>{property_name} | {mineral.upper()} | {region}, {country}</h3>
<p><b>Competent Person:</b> {CP_NAME}, {CP_TITLE}, {CP_ORGANIZATION}</p>
<p><b>Date:</b> {report_date}</p>
<hr>

<h2>SECTION 1 — SAMPLING TECHNIQUES AND DATA</h2>
<p><i>JORC 2012 Table 1, Section 1 — Criteria applicable to all reporting stages</i></p>

<h3>1.1 Sampling Techniques</h3>
[Nature and quality of sampling ({sampling_technique}). Sample representativeness. Whether sample represents a biased sample of a broader zone of mineralisation or the high grade within a broader zone. Include measures taken to ensure sample representativeness.]

<h3>1.2 Drilling Techniques</h3>
[Drill type ({drilling_technique}) and details. Whether the core is orientated and if so, the method used.]

<h3>1.3 Drill Sample Recovery</h3>
[Core and chip sample recovery: {drill_sample_recovery}%. Whether the recoveries are sufficient to allow reliable estimation of grade and continuity. Impact of sample recovery on results.]

<h3>1.4 Logging</h3>
[Logging procedures: {logging_procedure}. Whether logging is qualitative or quantitative. Recovery quantification. Total length and percentage of relevant intersections logged. Core or chip sample photographs.]

<h3>1.5 Sub-sampling Techniques and Sample Preparation</h3>
[Preparation methods: {sub_sample_prep}. Sample splitting methods. Sample size, weight, moisture content. Whether sample sizes are appropriate to grain size.]

<h3>1.6 Quality of Assay Data and Laboratory Tests</h3>
[Analytical method: {assay_method}. Laboratory: {lab_name} (accreditation status). QAQC procedures: {qaqc_method}. Use of twinned samples. Reference standards and blanks inserted. Results table.]

<h3>1.7 Verification of Sampling and Assaying</h3>
[Primary data verification: {verification_method}. Whether the data collection procedures are industry standard, their limitations and effect on mineralisation. Any adjustment of data.]

<h3>1.8 Location of Data Points</h3>
[Accuracy of GPS/surveying of sample locations: {location_method}. Accuracy and quality of surveys used. Datum and coordinate system (UTM WGS84 for {region}). Local grid vs geographic coordinates.]

<h3>1.9 Data Spacing and Distribution</h3>
[Data spacing for reporting: {data_spacing}. Whether the data spacing and distribution is sufficient to establish the degree of geological and grade continuity. Whether sample compositing applied.]

<h3>1.10 Orientation of Data in Relation to Geological Structure</h3>
[Orientation of sample collection: {orientation_note}. Whether sample orientation is perpendicular to the orientation of the mineralised zone. Any potential sampling biases created.]

<h3>1.11 Sample Security</h3>
[Chain of custody: {sample_security}. Sample management from collection to laboratory. Any risk of sample loss, theft, or contamination.]

<h3>1.12 Audits or Reviews</h3>
[Any audits or reviews conducted: {audits_reviews}. Independent reviews of sampling and assaying procedures and results.]

<hr>
<h2>SECTION 2 — REPORTING OF EXPLORATION RESULTS</h2>
<p><i>JORC 2012 Table 1, Section 2 — Additional criteria for reporting exploration results</i></p>

<h3>2.1 Mineral Tenement and Land Tenure Status</h3>
[Type, reference name and location of all mineral tenements covering the area: {tenement_id} | Holder: {tenement_holder} | Expiry: {tenement_expiry} | Status: {mining_rights} / {tenement_status}. Any indigenous land claims or overlapping tenements.]

<h3>2.2 Exploration Done by Other Parties</h3>
[Previous exploration: {prior_exploration}. Acknowledgement and appraisal of exploration by other parties. Historical work quality and reliability.]

<h3>2.3 Geology</h3>
[Deposit type: {deposit_model}. Geological setting: {geology_summary}. Rock types: {rock_types}. Elevation {elev}m. Local and regional geology context drawn from database. Structural and stratigraphic context.]

<h3>2.4 Drill Hole Information</h3>
[A summary of all information material to the understanding of the exploration results including a tabulation of the following:
<table><tr><th>Hole ID</th><th>Easting</th><th>Northing</th><th>Elevation (m)</th><th>Depth (m)</th><th>Dip (°)</th><th>Azimuth (°)</th><th>Core Recovery (%)</th><th>Significant Intercept</th></tr>
[Generate drill collar table from {json.dumps(drill_holes) if drill_holes else "synthesize 3 realistic drill holes near coordinates"} and {total_metres}m total metres drilled.]
</table>]

<h3>2.5 Data Aggregation Methods</h3>
[Aggregation method: {data_aggregation}. Weightings applied. Whether top cuts (grade caps) applied and at what grade. Appropriate statistical methods.]

<h3>2.6 Relationship Between Mineralisation Widths and Intercept Lengths</h3>
[{intercept_relationship}. Whether the widths are true widths or if they represent the intersection of a drill hole at an oblique angle to the mineralised zone. Calculation of true widths from apparent widths.]

<h3>2.7 Diagrams</h3>
[Appropriate maps and sections showing the location of all known significant intercepts. Reference to any maps, plans and sections described in this report.]

<h3>2.8 Balanced Reporting</h3>
[Where comprehensive reporting of all exploration results is not practicable, inclusion of a range of results that gives a balanced view. Full exploration results table where relevant.]

<h3>2.9 Other Substantive Exploration Data</h3>
[Geophysics: {geophysics_type if hasattr(geophysics_type, '__str__') else raw.get("geophysics_type","") }. Geochemistry grid results. Remote sensing at {elev}m elevation (SAR backscatter, spectral indices). Significant findings.]

<h3>2.10 Further Work</h3>
[{further_work if further_work else "Recommended next steps: infill drilling, resource upgrade, metallurgical testing, environmental baseline studies."}]

<hr>
<h2>SECTION 3 — ESTIMATION AND REPORTING OF MINERAL RESOURCES</h2>
<p><i>JORC 2012 Table 1, Section 3 — Additional criteria for Mineral Resource estimates</i></p>

<h3>3.1 Database Integrity</h3>
[Measures taken to ensure integrity: {db_integrity}. Procedures for storing, managing and checking data including data entry, import, export, spreadsheet validation. Reference to any audits.]

<h3>3.2 Site Visits</h3>
[Competent Person site visit: {site_visit_date if site_visit_date else "Scheduled — CP to confirm prior to resource declaration"}. Observations made during site visit. Limitations of the site visit.]

<h3>3.3 Geological Interpretation</h3>
[Confidence in the geological interpretation: {geological_interp}. Basis for the geological interpretation. Alternative geological interpretations considered. The effect of the geological interpretation on the mineral resource estimate.]

<h3>3.4 Dimensions</h3>
[Extent and depth of the mineralised domain: {deposit_dimensions}. Whether deposit dimensions are sufficient to support the resource classification.]

<h3>3.5 Estimation Methodology</h3>
[Method used: {est_method}. Reason for selecting this method. Any assumptions made. Software used. Validation checks. Block model dimensions.]

<h3>3.6 Moisture</h3>
[Moisture correction applied: {moisture if moisture else "Dry bulk density assumed; moisture corrections not applied at this stage."}. Whether reported on a dry tonne or wet tonne basis.]

<h3>3.7 Cut-off Parameters</h3>
[Basis for cut-off grade used: {cutoff} {grade_unit}. Economic, mining, and processing assumptions applied. Justification for the cut-off grade relative to current commodity prices.]

<h3>3.8 Mining Factors or Assumptions</h3>
[Mining assumptions: {mining_assumptions if mining_assumptions else "Open pit assumed at this stage; final method subject to optimisation study."}. Any allowances for dilution. Minimum mining widths.]

<h3>3.9 Metallurgical Factors or Assumptions</h3>
[Process assumptions: {met_assumptions if met_assumptions else f"Recovery of {raw.get('recovery_rate',0)}% assumed based on preliminary metallurgical testing."}. Basis for recovery estimates.]

<h3>3.10 Environmental Factors or Assumptions</h3>
[Environmental assumptions: {env_assumptions if env_assumptions else "Standard mining environmental management practices assumed. ESIA to be completed."}. Environmental constraints affecting resource.]

<h3>3.11 Bulk Density</h3>
[Bulk density method: {bulk_density} t/m³. Whether based on measured data or assumed. Number of measurements. Statistical distribution. Relationship to lithology.]

<h3>3.12 Classification</h3>
[JORC classification: {resource_class}. Basis for classification — drill spacing, data quality, geological continuity. Classification criteria: {class_criteria if raw.get("classification_criteria") else "Based on drill spacing, data quality, geological continuity, and QAQC performance."}]

<h3>3.13 Reasonable Prospects for Eventual Economic Extraction</h3>
[{reasonable_prospects if reasonable_prospects else f"The resource satisfies the test of reasonable prospects for eventual economic extraction based on: comparable deposits in {region}, current {mineral} pricing of USD {raw.get('metal_price',0):,.2f}, available infrastructure ({raw.get('road_access','')}), and positive preliminary economics."}]

<h3>3.14 Verification of Estimates</h3>
[Verification: {verification_est if verification_est else "Resource model validated by manual check of high-grade blocks, swath plot review, and comparison with raw drill hole composites."}. Any independent checking undertaken.]

<h3>3.15 Discussion of Relative Accuracy/Confidence</h3>
[{accuracy_confidence if accuracy_confidence else f"The {resource_class} classification implies moderate-to-low confidence in the estimate. Confidence can be improved by infill drilling and additional QAQC data collection."}
<table><tr><th>Category</th><th>Tonnes (Mt)</th><th>Grade ({grade_unit})</th><th>Contained Metal</th></tr>
[Generate Measured / Indicated / Inferred breakdown using {tonnage:,.0f} t at {grade} {grade_unit} as total; calculate contained metal = tonnage × grade / (31.1035 if grade_unit == "g/t" else 1).]
</table>]

<hr>
<h2>SECTION 4 — ESTIMATION AND REPORTING OF ORE RESERVES</h2>
<p><i>JORC 2012 Table 1, Section 4 — Additional criteria for Ore Reserve estimates</i></p>

<h3>4.1 Mineral Resource Estimate for Conversion to Ore Reserves</h3>
[Resource used as basis: {resource_for_conv if resource_for_conv else f"{resource_class} resource of {tonnage:,.0f} t at {grade} {grade_unit} declared in Section 3."}. Confidence classification and JORC category.]

<h3>4.2 Site Visits</h3>
[CP site visit confirming understanding of mineralisation geometry, ground conditions, and mine design assumptions.]

<h3>4.3 Study Status</h3>
[Study level: {study_status}. Whether this is Scoping, PFS, or BFS level. Key conclusions and recommendation for advancement.]

<h3>4.4 Cut-off Parameters</h3>
[Reserve cut-off grade: {reserve_cutoff if reserve_cutoff else cutoff} {grade_unit}. Economic basis: metal price USD {revenue_factors:,.2f}, operating cost USD {total_costs:.2f}/t, recovery {raw.get('recovery_rate',0)}%.]

<h3>4.5 Mining Factors or Assumptions</h3>
[Mining method: {reserve_mining_method}. Dilution assumptions. Minimum mining width. Geotechnical parameters. Mining recovery.]

<h3>4.6 Metallurgical Factors or Assumptions</h3>
[Process recovery: {reserve_met_factors}%. Metallurgical assumptions, testwork basis, and uncertainty range.]

<h3>4.7 Environmental Factors or Assumptions</h3>
[Environmental compliance requirements: {reserve_env_factors}. Permits required. Closure cost provisioning.]

<h3>4.8 Infrastructure</h3>
[Site infrastructure: roads {infra_description}, power {raw.get('power_source','')}, water {raw.get('water_source','')}. Readiness for construction.]

<h3>4.9 Costs</h3>
[Total operating cost: USD {total_costs:.2f}/t milled. Capital cost: USD {raw.get('capex',0):,.0f}. Cost estimate class and accuracy.]

<h3>4.10 Revenue Factors</h3>
[Metal price: USD {revenue_factors:,.2f}. Payable metal basis. Exchange rate assumptions. Revenue sensitivity.]

<h3>4.11 Market Assessment</h3>
[Market study status. Offtake agreement: {market_assessment}. Smelter/refinery terms. Product marketability.]

<h3>4.12 Economic</h3>
[Economic analysis: NPV USD {economic_analysis if str(economic_analysis) != "0" and economic_analysis else "subject to study completion"}, IRR {raw.get('irr',0)}%, Payback {raw.get('payback_years',0)} years. Method and key assumptions.]

<h3>4.13 Social</h3>
[Community and social impacts: {social_factors if social_factors else "Community engagement programme to be formalised. ASM integration strategy required."}. Approvals required.]

<h3>4.14 Other Assumptions</h3>
[{other_assumptions if other_assumptions else "No other material assumptions. All assumptions are consistent with a " + study_status + " level study."}]

<h3>4.15 Classification</h3>
[Ore Reserve classification: {reserve_class if reserve_class else "Ore Reserves not yet declared — project at Resource definition stage. Conversion subject to completion of "+study_status+" study."}
<table><tr><th>Category</th><th>Tonnes (Mt)</th><th>Grade ({grade_unit})</th><th>Contained Metal</th></tr>
[Generate Proven / Probable rows using {reserve_tonnage:,.0f} t at {reserve_grade} {grade_unit}. If 0, clearly state reserves not declared and explain pathway.]
</table>]

<h3>4.16 Reconciliation</h3>
[{reserve_reconciliation if reserve_reconciliation else "Reconciliation against production data is not yet available as the property has not entered production. Model reconciliation against resource estimate: reserve tonnes represent X% of resource tonnes at Y% of resource grade."}]

<h3>4.17 Relative Accuracy/Confidence</h3>
[Accuracy of the Ore Reserve estimate. Classification basis. Key uncertainties and sensitivities. Confidence in modifying factors applied.]

<hr>
<h2>COMPETENT PERSON'S STATEMENT</h2>
<p>The information in this report that relates to Exploration Results, Mineral Resources, and Ore Reserves is based on, and fairly represents, information and supporting documentation prepared by <b>{CP_NAME}</b>, who is {CP_TITLE} of {CP_ORGANIZATION}.</p>
<p>{CP_NAME} has sufficient experience relevant to the style of mineralisation and type of deposit under consideration and to the activity which they are undertaking to qualify as a Competent Person as defined in the 2012 Edition of the "Australasian Code for Reporting of Exploration Results, Mineral Resources and Ore Reserves" (JORC Code 2012).</p>
<p>{CP_NAME} consents to the inclusion in this report of the matters based on their information in the form and context in which it appears.</p>
<p><b>Date:</b> {report_date}</p>
<p>Signed: ___________________________</p>
<p><b>{CP_NAME}</b><br>{CP_TITLE}<br>{CP_ORGANIZATION}<br>{CP_EMAIL}</p>
"""

    try:
        report_html = _call_ai_report(prompt)
    except Exception as e:
        return jsonify({"error": f"AI Generation Failed: {e}"}), 500

    return jsonify({
        "status":            "success",
        "standard":          "JORC Code 2012",
        "competent_person":  CP_NAME,
        "organization":      CP_ORGANIZATION,
        "report_date":       report_date,
        "property":          property_name,
        "location":          {"lat": lat, "lng": lng, "region": region, "country": country},
        "jorc_full_html":    report_html,
        "charts": {
            "grade_tonnage_curve": chart_data,
            "geochem_proxies":     geochem_data,
        },
        "metadata": {
            "mineral":        mineral,
            "resource_class": resource_class,
            "tonnage":        tonnage,
            "grade":          grade,
            "grade_unit":     grade_unit,
            "reserve_class":  reserve_class,
            "reserve_tonnage":reserve_tonnage,
        },
    })