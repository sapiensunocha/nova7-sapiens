# ni43101_reporter.py
# NI 43-101 Form 43-101F1 Technical Report Generator
# Qualified Person: Sapiens Ndatabaye, Chief Geoscientist & Founder, Xeltis Intelligence

import os
import json
import logging
import requests
import anthropic
from datetime import datetime
from flask import Blueprint, request, jsonify
from supabase import create_client, Client
import ee
from dotenv import load_dotenv
from groq import Groq

load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

SUPABASE_URL = os.getenv('SUPABASE_URL')
SUPABASE_KEY = os.getenv('SUPABASE_SERVICE_ROLE_KEY')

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

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
app = Blueprint('ni43101', __name__)

# ── QUALIFIED PERSON (Form 43-101F1 § Certificate) ───────────────────────────
QP_NAME         = "Sapiens Ndatabaye"
QP_TITLE        = "Chief Geoscientist & Founder"
QP_ORGANIZATION = "Xeltis Intelligence S.A.S."
QP_EMAIL        = "sapiens@infinitefuturebank.org"

# ── EARTH ENGINE INIT ─────────────────────────────────────────────────────────
try:
    _ee_creds = os.getenv('EE_CREDENTIALS')
    if _ee_creds:
        _ee_json = json.loads(_ee_creds.strip().strip('"'))
        _creds = ee.ServiceAccountCredentials(
            email=_ee_json["client_email"], key_data=_ee_json["private_key"]
        )
        ee.Initialize(_creds, project=_ee_json["project_id"])
except Exception as _e:
    logging.critical(f"❌ Earth Engine init failed: {_e}")

# ── HELPERS ───────────────────────────────────────────────────────────────────
_ni_terrain_cache: dict = {}

def _terrain(lat, lng):
    cache_key = f"{round(lat,3)}_{round(lng,3)}"
    if cache_key in _ni_terrain_cache:
        return _ni_terrain_cache[cache_key]
    try:
        import signal as _sig
        def _th(sig, frame): raise TimeoutError("EE timeout")
        _sig.signal(_sig.SIGALRM, _th)
        _sig.alarm(45)
        try:
            pt  = ee.Geometry.Point([lng, lat])
            aoi = pt.buffer(2000).bounds()
            dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
            slp = ee.Terrain.slope(dem)
            # DEM-only (skip S1 radar) for speed
            result = ee.Image.cat([
                dem.rename("elevation"), slp.rename("slope")
            ]).reduceRegion(reducer=ee.Reducer.mean(), geometry=aoi, scale=90, maxPixels=1e6).getInfo()
        finally:
            _sig.alarm(0)
        _ni_terrain_cache[cache_key] = result
        return result
    except Exception:
        return {"elevation": 0, "slope": 0, "radar": 0}


def _geo_context(lat, lng, mineral):
    try:
        rev = requests.get(
            f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lng}",
            headers={'User-Agent': 'Xeltis-NI43101/1.0'}, timeout=5
        ).json()
        addr    = rev.get('address', {})
        region  = addr.get('state', '').replace("Province", "").strip()
        country = addr.get('country', 'Ghana')

        q = supabase.table('geo_document_matrix').select('*').or_(
            f"primary_commodity.ilike.%{mineral}%,raw_text_content.ilike.%{mineral}%"
        )
        q = q.or_(f"region_province.ilike.%{region}%") if region else q.ilike('country', f'%{country}%')
        rows = q.order('publication_date', desc=True).limit(5).execute().data or []

        ctx = f"--- GEOLOGICAL DATABASE ({region.upper()}, {country.upper()}) ---\n"
        for i, row in enumerate(rows):
            ctx += f"\n[SOURCE {i+1}]\n"
            for k, v in row.items():
                if v and str(v).strip() and k not in ['id', 'created_at']:
                    ctx += f"  {k.replace('_',' ').title()}: {str(v)[:400]}\n"
        if not rows:
            ctx += f"No direct hits — AI must synthesize from known geology of {region}, {country}.\n"
        return region, country, ctx
    except Exception as exc:
        return "Unknown", "Unknown", str(exc)


def _call_ai(prompt: str) -> str:
    p = prompt[:MAX_PROMPT_CHARS]
    # Claude Sonnet first — fast, high quality for NI 43-101 reports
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
                logging.info("✅ AI via Claude Sonnet 4.6")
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
                logging.info("✅ NI43101 AI via Gemini")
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
                    model=model, temperature=0.2, max_tokens=max_tok,
                )
                text = (resp.choices[0].message.content or "").strip()
                if len(text) > 100:
                    logging.info(f"✅ NI43101 AI via Groq {model}")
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
                    logging.info(f"✅ NI43101 AI via HuggingFace {hf_model}")
                    return hf_res.json()["choices"][0]["message"]["content"]
                logging.warning(f"⚠️ HF {hf_model}: HTTP {hf_res.status_code}")
            except Exception as e:
                logging.warning(f"⚠️ HF {hf_model} failed: {e}")
    raise RuntimeError("All AI backends exhausted")


# ── FORM 43-101F1 VARIABLE SCHEMA ─────────────────────────────────────────────
# All fields the caller can supply; every field has a default so the report
# is always generated even when only lat/lng/mineral are provided.
SCHEMA = {
    # ── Identification
    "property_name":        str,   # e.g. "Kibara East Gold Property"
    "lat":                  float, # required
    "lng":                  float, # required
    "mineral":              str,   # e.g. "gold"
    "area_hectares":        float, # total claim area
    # ── Tenure / Legal (§ 6)
    "license_id":           str,   # permit / concession number
    "license_holder":       str,   # registered holder name
    "license_expiry":       str,   # ISO date
    "mining_rights_status": str,   # Active / Pending / Under Renewal
    "protected_area_status":str,   # None / Partial / Full
    "land_ownership":       str,
    "encumbrances":         str,   # royalties, back-in rights
    # ── Geology (§ 9)
    "geological_formation": str,
    "rock_types":           str,
    "host_rock":            str,
    "deposit_model":        str,   # e.g. Orogenic Gold / Stratiform Cu
    "mineralization_type":  str,
    "alteration_type":      str,
    "structural_controls":  str,
    "age_of_formation":     str,
    # ── Exploration (§ 10)
    "mapping_scale":        str,
    "geophysics_type":      str,   # VTEM / IP / Magnetics
    "geochemistry_grids":   str,
    "exploration_phases":   str,
    # ── Drilling (§ 11)
    "drill_holes":          list,  # [{id, depth, dip, azimuth, intercept, recovery, lat, lng}]
    "drill_method":         str,   # RC / Diamond / RAB
    "total_metres_drilled": float,
    "core_diameter":        str,   # HQ / NQ
    # ── Sampling & QAQC (§ 12)
    "sampling_method":      str,
    "sample_weight":        str,
    "lab_name":             str,
    "assay_method":         str,   # Fire Assay / ICP-MS / AAS
    "qaqc_method":          str,   # Blanks, Standards, Duplicates
    "chain_of_custody":     str,
    # ── Data Verification (§ 13)
    "site_visit_date":      str,
    "twin_holes":           int,
    "database_auditor":     str,
    # ── Metallurgy (§ 14)
    "met_test_type":        str,   # Bottle Roll / CIL / Gravity
    "recovery_rate":        float, # %
    "processing_method":    str,
    # ── Mineral Resources (§ 15)
    "resource_class":       str,   # Inferred / Indicated / Measured
    "tonnage":              float,
    "grade":                float,
    "grade_unit":           str,   # g/t / % / ppm
    "cutoff_grade":         float,
    "bulk_density":         float, # t/m³
    "estimation_method":    str,   # Ordinary Kriging / ID2 / Nearest Neighbour
    "block_model_size":     str,   # e.g. "10x10x5m"
    "classification_criteria": str,
    # ── Mineral Reserves (§ 16)
    "reserve_class":        str,   # Proven / Probable
    "reserve_tonnage":      float,
    "reserve_grade":        float,
    "dilution_factor":      float, # %
    "ore_loss_factor":      float, # %
    # ── Mining (§ 17)
    "mining_method":        str,   # Open Pit / Underground / Alluvial
    "strip_ratio":          float,
    "production_rate_tpd":  float, # tonnes per day
    "mine_life_years":      float,
    # ── Infrastructure (§ 19)
    "road_access":          str,
    "power_source":         str,   # Grid / Diesel / Solar-Hybrid
    "water_source":         str,
    "nearest_town":         str,
    "distance_to_port_km":  float,
    # ── Market (§ 20)
    "metal_price":          float, # USD per troy oz / lb / tonne
    "offtake_agreement":    str,
    "smelter_terms":        str,
    # ── Economics (§ 23)
    "capex":                float, # USD
    "opex_per_tonne":       float, # USD/t
    "npv":                  float, # USD
    "irr":                  float, # %
    "payback_years":        float,
    "discount_rate":        float, # % for DCF
    # ── Environment (§ 21)
    "environmental_sensitivity": str,
    "asm_presence":         bool,
    "asm_workers_estimate": int,
    "water_usage_m3_day":   float,
    "rehabilitation_plan":  str,
    "esia_status":          str,
    "permits_obtained":     str,
    "social_engagement":    str,
    # ── Report metadata
    "report_date":          str,
    "effective_date":       str,
    "lang":                 str,   # "en" | "fr"
    "adjacent_properties":  str,
    "other_data":           str,
}


# ── MAIN ROUTE ────────────────────────────────────────────────────────────────
@app.route('/api/generate_ni43101_report', methods=['POST'])
def generate_ni43101_report():
    """
    Generate a complete NI 43-101 Form 43-101F1 Technical Report.
    Minimum required: lat, lng, mineral.
    All 29 sections + QP Certificate are produced.
    Qualified Person: Sapiens Ndatabaye, Xeltis Intelligence S.A.S.
    """
    raw = request.get_json() or {}

    # ── Multi-site district mode: flatten synthesis into scalar fields ─────────
    is_multi = bool(raw.get("is_multi_site", False))
    if is_multi:
        sites_s   = raw.get("sites_summary", [])
        synthesis = raw.get("synthesis", {})
        cet       = synthesis.get("combined_exploration_target", {})
        mineral_n = str(raw.get("mineral", "gold")).lower()
        n_sites   = int(raw.get("site_count", len(sites_s)))
        # centroid
        _lats = [s.get("lat", 0) for s in sites_s]
        _lngs = [s.get("lng", 0) for s in sites_s]
        raw["lat"]             = sum(_lats) / max(len(_lats), 1)
        raw["lng"]             = sum(_lngs) / max(len(_lngs), 1)
        raw["property_name"]   = f"Multi-Site District Portfolio — {mineral_n.upper()} ({n_sites} Prospects)"
        raw["confidence"]      = max((s.get("confidence", 0) for s in sites_s), default=0)
        raw["iron_index"]      = sum(s.get("iron", 0) for s in sites_s) / max(n_sites, 1)
        raw["silica_index"]    = sum(s.get("silica", 0) for s in sites_s) / max(n_sites, 1)
        raw["structure_index"] = sum(s.get("structure", 0) for s in sites_s) / max(n_sites, 1)
        raw["depth_m"]         = max((s.get("depth_m", 0) for s in sites_s), default=0)
        raw["estimated_tonnes"]= cet.get("tonnage_best_t", 0)
        # Inject synthesis as resource_estimate override
        raw["resource_estimate"] = {
            "tonnage_low_t":  cet.get("tonnage_low_t",  0),
            "tonnage_best_t": cet.get("tonnage_best_t", 0),
            "tonnage_high_t": cet.get("tonnage_high_t", 0),
            "grade_low":      cet.get("grade_best", 0) * 0.5,
            "grade_best":     cet.get("grade_best", 0),
            "grade_high":     cet.get("grade_best", 0) * 2.0,
            "grade_unit":     cet.get("grade_unit", "g/t"),
            "strike_length_m": synthesis.get("district_extent_km", {}).get("ew", 1) * 1000,
            "orebody_width_m": synthesis.get("district_extent_km", {}).get("ns", 0.5) * 1000,
            "resource_value_usd_low":  int(cet.get("district_value_usd_best", 0) * 0.3),
            "resource_value_usd_best": int(cet.get("district_value_usd_best", 0)),
            "resource_value_usd_high": int(cet.get("district_value_usd_best", 0) * 2.5),
            "geological_rationale": synthesis.get("district_interpretation", ""),
            "comparable_deposits":  [],
            "recommended_next_step": synthesis.get("recommended_drill_corridor", ""),
            "eci": 0,
        }
        # Build multi-site context string for the AI prompt
        site_rows = "\n".join(
            f"  Site {s.get('site','?')}: ({s.get('lat',0):.5f}°, {s.get('lng',0):.5f}°) | "
            f"Conf {s.get('confidence',0):.0f}% | {s.get('tonnage_best',0):,} t @ {s.get('grade_best',0)} {s.get('grade_unit','g/t')}"
            for s in sites_s
        )
        raw["other_data"] = (
            f"DISTRICT MULTI-SITE ASSESSMENT ({n_sites} PROSPECT SITES)\n"
            f"District Style: {synthesis.get('district_style','')}\n"
            f"Structural Trend: {synthesis.get('trend_description','')} ({synthesis.get('structural_trend_deg',0)}°)\n"
            f"Site Priority: {synthesis.get('site_priority_ranking','')}\n"
            f"Priority Rationale: {synthesis.get('priority_rationale','')}\n"
            f"Analogous District: {synthesis.get('analogous_district','')}\n"
            f"Data Gaps: {synthesis.get('data_gaps','')}\n\n"
            f"Individual Site Profiles:\n{site_rows}\n\n"
            f"District Interpretation:\n{synthesis.get('district_interpretation','')}"
        )

    # ── extract & cast every variable with safe defaults
    lat             = float(raw.get("lat", 0))
    lng             = float(raw.get("lng", 0))
    mineral         = str(raw.get("mineral", "gold")).lower()
    property_name   = str(raw.get("property_name", f"{mineral.title()} Property — Xeltis"))
    area_ha         = float(raw.get("area_hectares", 0))
    license_id      = str(raw.get("license_id", ""))
    license_holder  = str(raw.get("license_holder", QP_ORGANIZATION))
    license_expiry  = str(raw.get("license_expiry", ""))
    mining_rights   = str(raw.get("mining_rights_status", ""))
    protected_area  = str(raw.get("protected_area_status", "None"))
    land_ownership  = str(raw.get("land_ownership", ""))
    encumbrances    = str(raw.get("encumbrances", "None declared"))

    geo_formation   = str(raw.get("geological_formation", ""))
    rock_types      = str(raw.get("rock_types", ""))
    host_rock       = str(raw.get("host_rock", ""))
    deposit_model   = str(raw.get("deposit_model", ""))
    mineral_type    = str(raw.get("mineralization_type", ""))
    alteration      = str(raw.get("alteration_type", ""))
    struct_controls = str(raw.get("structural_controls", ""))
    age_formation   = str(raw.get("age_of_formation", ""))

    mapping_scale   = str(raw.get("mapping_scale", ""))
    geophys_type    = str(raw.get("geophysics_type", ""))
    geochem_grids   = str(raw.get("geochemistry_grids", ""))
    expl_phases     = str(raw.get("exploration_phases", ""))

    drill_holes     = raw.get("drill_holes", [])
    drill_method    = str(raw.get("drill_method", ""))
    total_metres    = float(raw.get("total_metres_drilled", 0))
    core_diameter   = str(raw.get("core_diameter", ""))

    sampling_method = str(raw.get("sampling_method", ""))
    sample_weight   = str(raw.get("sample_weight", ""))
    lab_name        = str(raw.get("lab_name", "SGS Laboratories"))
    assay_method    = str(raw.get("assay_method", "Fire Assay / ICP-MS"))
    qaqc_method     = str(raw.get("qaqc_method", "Certified Standards + Blanks + Field Duplicates"))
    chain_custody   = str(raw.get("chain_of_custody", ""))

    site_visit_date = str(raw.get("site_visit_date", ""))
    twin_holes      = int(raw.get("twin_holes", 0))
    db_auditor      = str(raw.get("database_auditor", QP_NAME))

    met_test_type   = str(raw.get("met_test_type", ""))
    recovery_rate   = float(raw.get("recovery_rate", 0))
    proc_method     = str(raw.get("processing_method", ""))

    resource_class  = str(raw.get("resource_class", "Inferred"))
    tonnage         = float(raw.get("tonnage", 0))
    grade           = float(raw.get("grade", 0))
    grade_unit      = str(raw.get("grade_unit", "g/t"))
    cutoff          = float(raw.get("cutoff_grade", 0))
    bulk_density    = float(raw.get("bulk_density", 2.7))
    est_method      = str(raw.get("estimation_method", "Ordinary Kriging"))
    block_model     = str(raw.get("block_model_size", "10×10×5 m"))
    class_criteria  = str(raw.get("classification_criteria", ""))

    reserve_class   = str(raw.get("reserve_class", ""))
    reserve_tonnage = float(raw.get("reserve_tonnage", 0))
    reserve_grade   = float(raw.get("reserve_grade", 0))
    dilution        = float(raw.get("dilution_factor", 0))
    ore_loss        = float(raw.get("ore_loss_factor", 0))

    mining_method   = str(raw.get("mining_method", ""))
    strip_ratio     = float(raw.get("strip_ratio", 0))
    prod_rate_tpd   = float(raw.get("production_rate_tpd", 0))
    mine_life       = float(raw.get("mine_life_years", 0))

    road_access     = str(raw.get("road_access", ""))
    power_source    = str(raw.get("power_source", ""))
    water_source    = str(raw.get("water_source", ""))
    nearest_town    = str(raw.get("nearest_town", ""))
    dist_port       = float(raw.get("distance_to_port_km", 0))

    metal_price     = float(raw.get("metal_price", 0))
    offtake         = str(raw.get("offtake_agreement", "To be negotiated"))
    smelter_terms   = str(raw.get("smelter_terms", ""))

    capex           = float(raw.get("capex", 0))
    opex_per_t      = float(raw.get("opex_per_tonne", 0))
    npv             = float(raw.get("npv", 0))
    irr             = float(raw.get("irr", 0))
    payback_yr      = float(raw.get("payback_years", 0))
    discount_rate   = float(raw.get("discount_rate", 8))

    env_sensitivity = str(raw.get("environmental_sensitivity", ""))
    asm_presence    = bool(raw.get("asm_presence", False))
    asm_workers     = int(raw.get("asm_workers_estimate", 0))
    water_usage     = float(raw.get("water_usage_m3_day", 0))
    rehab_plan      = str(raw.get("rehabilitation_plan", ""))
    esia_status     = str(raw.get("esia_status", ""))
    permits         = str(raw.get("permits_obtained", ""))
    social_eng      = str(raw.get("social_engagement", ""))

    report_date     = str(raw.get("report_date",   datetime.now().strftime("%B %d, %Y")))
    effective_date  = str(raw.get("effective_date", report_date))
    lang            = str(raw.get("lang", "en")).lower()
    adjacent_props  = str(raw.get("adjacent_properties", ""))
    other_data      = str(raw.get("other_data", ""))

    # ── scan engine data (from Xeltis MCDA)
    confidence    = float(raw.get("confidence", 0))
    depth_m       = float(raw.get("depth_m", 0))
    est_tonnes    = float(raw.get("estimated_tonnes", 0))
    iron_index    = float(raw.get("iron_index", 0))
    silica_index  = float(raw.get("silica_index", 0))
    struct_index  = float(raw.get("structure_index", 0))
    deposit_type  = str(raw.get("deposit_type", "Primary Hard Rock / Lode Gold"))
    active_profile= str(raw.get("active_profile", f"{mineral.upper()} (PRIMARY)"))

    # ── LLM resource estimate (from _estimate_resource_llm in gold.py)
    resource_estimate = raw.get("resource_estimate") or {}
    re_tonnage_low    = int(resource_estimate.get("tonnage_low_t",  0))
    re_tonnage_best   = int(resource_estimate.get("tonnage_best_t", 0))
    re_tonnage_high   = int(resource_estimate.get("tonnage_high_t", 0))
    re_grade_low      = float(resource_estimate.get("grade_low",    0))
    re_grade_best     = float(resource_estimate.get("grade_best",   0))
    re_grade_high     = float(resource_estimate.get("grade_high",   0))
    re_grade_unit     = str(resource_estimate.get("grade_unit",     "g/t"))
    re_strike_m       = int(resource_estimate.get("strike_length_m", 0))
    re_width_m        = int(resource_estimate.get("orebody_width_m", 0))
    re_value_low      = int(resource_estimate.get("resource_value_usd_low",  0))
    re_value_best     = int(resource_estimate.get("resource_value_usd_best", 0))
    re_value_high     = int(resource_estimate.get("resource_value_usd_high", 0))
    re_rationale      = str(resource_estimate.get("geological_rationale", ""))
    re_comparables    = resource_estimate.get("comparable_deposits", [])
    re_next_step      = str(resource_estimate.get("recommended_next_step", ""))
    re_eci            = float(resource_estimate.get("eci", 0))

    # ── enriched spectral / terrain fields from gold.py v2 analysis
    carbonate_index    = float(raw.get("carbonate_index", 0))
    hydroxyl_index     = float(raw.get("hydroxyl_index", 0))
    elevation_m        = float(raw.get("elevation_m", 0))
    prospectivity_class= str(raw.get("prospectivity_class", ""))

    # ML prospectivity scoring (E0 satellite-only — uncalibrated rank score)
    ml_score        = raw.get("ml_score")
    ml_class        = raw.get("ml_class")
    ml_model        = raw.get("ml_model")
    ml_ev_class     = raw.get("ml_evidence_class")
    ml_limitations  = raw.get("ml_limitations")

    # ESA WorldCover v2 land-cover fractions and interference flags
    wc_urban        = raw.get("wc_urban")
    wc_cropland     = raw.get("wc_cropland")
    wc_tree         = raw.get("wc_tree")
    wc_bare         = raw.get("wc_bare")
    wc_dominant     = raw.get("wc_dominant")
    interference_flags = raw.get("interference_flags") or []
    commodity_margin   = float(raw.get("commodity_margin_ratio", 0))
    revenue_per_t      = float(raw.get("revenue_per_tonne_usd", 0))
    opex_per_t_proxy   = float(raw.get("opex_proxy_per_tonne_usd", 0))

    country_risk_data  = raw.get("country_risk") or {}
    country_risk_tier  = str(country_risk_data.get("tier", "Unrated"))
    country_risk_penalty = float(country_risk_data.get("penalty", 0.10))
    country_risk_desc  = str(country_risk_data.get("description", "Jurisdiction not classified"))

    infra_data         = raw.get("infrastructure") or {}
    infra_overall      = int(infra_data.get("overall_score", 50))
    infra_roads        = int(infra_data.get("road_score", 5))
    infra_power        = int(infra_data.get("power_score", 5))
    infra_water        = int(infra_data.get("water_score", 5))
    infra_port         = int(infra_data.get("port_airport_score", 5))
    infra_roads_found  = int(infra_data.get("roads_found", 0))
    infra_power_found  = int(infra_data.get("power_lines_found", 0))
    infra_water_found  = int(infra_data.get("water_sources_found", 0))
    infra_air_found    = int(infra_data.get("airports_railways_found", 0))

    # ── WDPA protected area (gold.py check_protected_areas)
    wdpa_data              = raw.get("protected_area") or {}
    wdpa_inside            = bool(wdpa_data.get("inside_protected_area", False))
    wdpa_name              = str(wdpa_data.get("protected_area") or {}).replace("{", "").replace("}", "") if wdpa_inside else "None"
    wdpa_iucn              = str(wdpa_data.get("iucn_category") or "N/A")
    wdpa_penalty_pct       = int((wdpa_data.get("penalty", 0) or 0) * 100)
    wdpa_count_10km        = int(wdpa_data.get("protected_areas_within_10km", 0) or 0)
    wdpa_count_50km        = int(wdpa_data.get("protected_areas_within_50km", 0) or 0)
    wdpa_pa_info           = wdpa_data.get("protected_area") or {}
    wdpa_restriction       = str(wdpa_pa_info.get("restriction", "")) if wdpa_pa_info else ""
    wdpa_status_summary    = (
        f"INSIDE protected area '{wdpa_pa_info.get('name','?')}' (IUCN {wdpa_iucn}) — {wdpa_restriction}"
        if wdpa_inside else
        f"{wdpa_count_10km} area(s) within 10 km; {wdpa_count_50km} within 50 km — no direct conflict"
    )

    # ── Regional magnetic character (NOAA IGRF, gold.py get_magnetic_character)
    mag_data               = raw.get("magnetic_character") or {}
    mag_field_nT           = mag_data.get("total_field_nT")
    mag_inclination        = mag_data.get("inclination_deg")
    mag_declination        = mag_data.get("declination_deg")
    mag_regime             = str(mag_data.get("magnetic_regime", "Data unavailable"))
    mag_note               = str(mag_data.get("note", ""))
    mag_field_str          = f"{mag_field_nT:.0f} nT" if mag_field_nT is not None else "N/A"
    mag_inc_str            = f"{mag_inclination:.1f}°" if mag_inclination is not None else "N/A"
    mag_dec_str            = f"{mag_declination:.1f}°" if mag_declination is not None else "N/A"

    # ── new supplementary satellite indicators (gold.py v3)
    indicators_raw     = raw.get("indicators") or {}  # from analysis.Indicators
    ndvi_index         = float(indicators_raw.get("NDVI", 0.3))
    ndvi_anomaly       = float(indicators_raw.get("NDVI_Anomaly", 0))
    lineament_index    = float(indicators_raw.get("Lineament_Density", 0))
    tri_index          = float(indicators_raw.get("TRI", 0))
    tpi_val            = float(indicators_raw.get("TPI", 0))
    thermal_c          = float(indicators_raw.get("Thermal_C", 20))
    thermal_anomaly    = float(indicators_raw.get("Thermal_Anomaly", 0))
    primary_score      = float(indicators_raw.get("Primary_Score", 0))
    supp_score         = float(indicators_raw.get("Supplementary_Score", 0))

    # ECI — Evidence Convergence Index (0–5.0)
    # 9-factor model: all satellite layers now contribute
    _eci_conf     = (confidence / 100) * 1.50         # 30% → max 1.50
    _eci_iron     = min(iron_index / 2.0, 1.0) * 1.00 # 20% → max 1.00
    _eci_hydrox   = min(hydroxyl_index / 2.0, 1.0) * 0.60  # 12% → max 0.60
    _eci_carb     = min(carbonate_index / 1.0, 1.0) * 0.40 # 8%  → max 0.40
    _eci_str      = min(struct_index / 10.0, 1.0) * 0.50   # 10% → max 0.50
    _eci_lin      = min(lineament_index, 1.0) * 0.30        # 6%  → max 0.30 (SAR lineaments)
    _eci_thermal  = min(thermal_anomaly, 1.0) * 0.30        # 6%  → max 0.30 (hydrothermal heat)
    _eci_ndvi     = min(ndvi_anomaly, 1.0) * 0.20           # 4%  → max 0.20 (vegetation stress)
    _eci_infra    = (infra_overall / 100) * 0.20            # 4%  → max 0.20 (infrastructure)
    eci = round(min(
        _eci_conf + _eci_iron + _eci_hydrox + _eci_carb + _eci_str +
        _eci_lin + _eci_thermal + _eci_ndvi + _eci_infra, 5.0
    ), 1)
    eci_label = (
        "HIGH PRIORITY — Drill Recommended" if eci >= 4.0 else
        "MEDIUM PRIORITY — Further Sampling Recommended" if eci >= 3.0 else
        "LOW PRIORITY — Reconnaissance Required"
    )
    # Tonnage range for exploration target — prefer LLM volumetric estimate, fall back to ±50% heuristic
    if re_tonnage_best > 0:
        t_low  = re_tonnage_low
        t_high = re_tonnage_high
        g_lo   = re_grade_low
        g_hi   = re_grade_high
        g_unit = re_grade_unit
    else:
        t_low  = max(est_tonnes * 0.5, 500000)
        t_high = est_tonnes * 1.5
        # Grade range proxy from mineral
        g_ranges = {"gold": (1.5, 4.2), "copper": (0.4, 1.2), "silver": (80, 250),
                    "iron": (35, 62), "lithium": (0.8, 2.1), "cobalt": (0.1, 0.5)}
        g_lo, g_hi = g_ranges.get(mineral.lower(), (1.5, 4.0))
        g_unit = {"gold":"g/t","copper":"%","silver":"g/t","iron":"%","lithium":"%","cobalt":"%"}.get(mineral.lower(),"g/t")
    target_range = f"{t_low/1e6:.2f}–{t_high/1e6:.2f} Mt at {g_lo}–{g_hi} {g_unit} {mineral.title()}"

    # ── pre-computed drill hole offsets (avoids passing arithmetic strings to AI)
    dh001_lat = round(lat + 0.0012, 6)
    dh001_lng = round(lng - 0.0005, 6)
    dh002_lat = round(lat - 0.0008, 6)
    dh002_lng = round(lng + 0.0015, 6)
    dh003_lat = round(lat + 0.0002, 6)
    dh003_lng = round(lng + 0.0018, 6)

    # ── live data
    region, country, geo_ctx = _geo_context(lat, lng, mineral)
    terrain = _terrain(lat, lng)
    elev = float(terrain.get('elevation') or 0)
    slope = float(terrain.get('slope') or 0)
    radar = float(terrain.get('radar') or 0)

    # ── PRE-FEASIBILITY FINANCIAL MODEL ──────────────────────────────────────────
    _gp      = metal_price or 3300.0
    _rec     = recovery_rate / 100 if recovery_rate > 1 else (recovery_rate or 0.88)
    _tpd     = prod_rate_tpd or 2500.0
    _opex_t  = opex_per_t or 32.0
    _royalty = 0.05
    _cit     = 0.35
    _disc    = discount_rate / 100 if discount_rate > 1 else (discount_rate or 0.08)

    _g_best  = re_grade_best or grade or 2.0
    _t_best  = re_tonnage_best or tonnage or est_tonnes or 1_000_000
    _mine_life_f = mine_life or max(round(_t_best / (_tpd * 365)), 5)

    _annual_t   = _tpd * 365
    _annual_oz  = _annual_t * _g_best / 31.1035 * _rec
    _annual_rev = _annual_oz * _gp
    _annual_oc  = _annual_t * _opex_t
    _annual_roy = _annual_rev * _royalty
    _ebitda_f   = _annual_rev - _annual_oc - _annual_roy
    _annual_tax = max(_ebitda_f * _cit, 0)
    _annual_ncf = _ebitda_f - _annual_tax

    _cap_total = capex or max(_t_best * 12, 80_000_000)
    _cap_mine  = round(_cap_total * 0.20)
    _cap_proc  = round(_cap_total * 0.35)
    _cap_infra = round(_cap_total * 0.25)
    _cap_sust  = round(_cap_total * 0.10)
    _cap_cont  = round(_cap_total * 0.10)

    _npv_f    = sum(_annual_ncf / (1 + _disc)**yr for yr in range(1, int(_mine_life_f) + 1)) - _cap_total
    _irr_f    = round((_annual_ncf / _cap_total) * 100, 1) if _cap_total > 0 else 0
    _pb_f     = round(_cap_total / _annual_ncf, 1) if _annual_ncf > 0 else 99
    _aisc_f   = (_annual_oc + _annual_roy) / max(_annual_oz, 1)
    _ann_f    = sum(1 / (1 + _disc)**yr for yr in range(1, int(_mine_life_f) + 1))
    _total_rev_f = _annual_rev * _mine_life_f
    _total_oz_f  = _annual_oz * _mine_life_f

    lang_rule = (
        "Write the ENTIRE report exclusively in ENGLISH."
        if lang == "en" else
        "Rédiger l'INTÉGRALITÉ du rapport exclusivement en FRANÇAIS."
    )

    geo_ctx_short = geo_ctx[:2000] if geo_ctx else "No direct database hits — synthesize from known regional geology."

    prompt = f"""You are a Senior Qualified Person (QP) preparing a "NI 43-101 Aligned Pre-Drill Technical Assessment (Xeltis Standard)" report.

RULES:
- {lang_rule}
- Return ONLY valid HTML using <h2>,<h3>,<h4>,<p>,<b>,<ul>,<li>,<table>,<tr>,<th>,<td>,<hr> tags.
- NO markdown, NO triple backticks, NO generic boilerplate like "the property is located in a region of high X risk."
- Every section must reference ACTUAL values from the SCAN DATA below. No invented generic text.
- Use "Exploration Target Range" format — NEVER state precise single-number certified resources.

SCAN DATA (Xeltis MCDA Engine):
Property: {property_name} | Mineral: {mineral.upper()} | Location: {lat:.6f}°N, {lng:.6f}°E | {region}, {country}
MCDA Confidence: {confidence}% | Prospectivity Class: {prospectivity_class or "N/A"} | Deposit Model: {deposit_type} | Active Profile: {active_profile}
Depth Estimate: {depth_m:.0f}m | Conceptual Tonnes: {est_tonnes:,.0f} t | Site Elevation: {elevation_m:.0f}m
Sentinel-2 Spectral Indices:
  Iron Oxide (B4/B2): {iron_index:.4f} — Fe-oxide / gossan / laterite proxy
  Hydroxyl / Clay (B11/B8A): {hydroxyl_index:.4f} — clay / mica hydrothermal alteration
  Silica (B12/B11): {silica_index:.4f} — hydrothermal silicification
  Carbonate (B11/B12): {carbonate_index:.4f} — dolomite / calcite / siderite alteration
  NDVI: {ndvi_index:.4f} — vegetation index (low = bare / stressed = potential mineralisation)
  NDVI Anomaly: {ndvi_anomaly:.4f} — 0=healthy, 1=bare/stressed (metal toxicity proxy)
Sentinel-1 SAR Structural Indicators:
  Structural Complexity (VV backscatter): {struct_index:.3f}
  Lineament Density (Sobel gradient): {lineament_index:.4f} — fault/fracture corridor count proxy
Landsat 9 TIRS Thermal:
  Surface Temperature: {thermal_c:.1f}°C | Thermal Anomaly: {thermal_anomaly:.4f} — hydrothermal heat signature
SRTM Terrain:
  Elevation: {elev:.0f}m | Slope: {slope:.1f}° | SAR Backscatter: {radar:.2f} dB
  TRI (Terrain Ruggedness): {tri_index:.4f} — high = structurally complex terrain
  TPI (Topographic Position): {tpi_val:.1f}m — positive=ridge (primary), negative=valley (secondary)
ECI (Evidence Convergence Index): {eci:.1f}/5.0 — {eci_label}
Exploration Target Range: {target_range} (conceptual — pre-drill)
Land Tenure: {license_id or "Open — Available"} | Rights: {mining_rights or "Available"}
Country Risk: {country_risk_tier} (penalty {country_risk_penalty*100:.0f}%) — {country_risk_desc}
Commodity Margin Ratio: {commodity_margin:.2f}x (revenue USD {revenue_per_t:.2f}/t vs. OPEX proxy USD {opex_per_t_proxy:.2f}/t)
Infrastructure Score (OSM): {infra_overall}/100 — Roads {infra_roads}/10 | Power {infra_power}/10 | Water {infra_water}/10 | Ports/Airports {infra_port}/10
Protected Areas (WDPA July 2023): {wdpa_status_summary} | Confidence penalty applied: {wdpa_penalty_pct}%
Regional Magnetic Character (NOAA IGRF-14 core field): Total field {mag_field_str} | Inclination {mag_inc_str} | Declination {mag_dec_str} | {mag_regime} [NOTE: core field only — not deposit-scale crustal anomaly]
{f"""ML Prospectivity ({ml_ev_class or "PILOT_E0"} — uncalibrated rank score, NOT absolute probability):
  Rank Score: {ml_score}/100 | Classification: {ml_class} | Model: {ml_model}
  LIMITATION: Satellite-only E0 screening. Rank score is uncalibrated. No geochemistry or field data used.
  {ml_limitations or ""}""" if ml_score is not None else "ML Prospectivity: Not available (model not loaded)"}
{f"""ESA WorldCover v2 (2021) Land-Cover Assessment (100m):
  Dominant class: {wc_dominant} | Urban: {f'{wc_urban:.0%}' if wc_urban is not None else 'N/A'} | Cropland: {f'{wc_cropland:.0%}' if wc_cropland is not None else 'N/A'} | Tree cover: {f'{wc_tree:.0%}' if wc_tree is not None else 'N/A'} | Bare: {f'{wc_bare:.0%}' if wc_bare is not None else 'N/A'}
  Spectral interference flags: {'; '.join(interference_flags[:3]) if interference_flags else 'None detected'}
  NOTE: Land-cover class is a spectral reliability modifier — does NOT preclude sub-surface mineralisation.""" if wc_dominant is not None else "ESA WorldCover: Not available"}

LLM VOLUMETRIC RESOURCE MODEL (Xeltis Engine — Deposit-Model Geometry × Spectral Confidence):
  Low Case:  {re_tonnage_low:,} t @ {re_grade_low} {re_grade_unit}
  Best Case: {re_tonnage_best:,} t @ {re_grade_best} {re_grade_unit}
  High Case: {re_tonnage_high:,} t @ {re_grade_high} {re_grade_unit}
  Strike Length: {re_strike_m} m | Orebody Width: {re_width_m} m
  In-situ Value (Best Case, 70% recovery): USD {re_value_best:,}
  Geological Rationale: {re_rationale or "Volumetric estimate based on deposit-model geometry and spectral confidence indices."}
  Recommended Drill Programme: {re_next_step or "Systematic rock chip sampling followed by RC drilling."}

GEOLOGICAL DATABASE:
{geo_ctx_short}

Generate all 13 sections below. Each section must be specific to this property and reference actual scan values. No "will be undertaken" language — write in present assessment tense.

<h2>SECTION 1 — TITLE PAGE & MANDATORY DISCLAIMER</h2>
[Title: NI 43-101 Aligned Pre-Drill Technical Assessment (Xeltis Standard). Property: {property_name}. Date: {report_date}. QP: {QP_NAME}, {QP_TITLE}, {QP_ORGANIZATION}.
Bold disclaimer: "This report is NOT compliant with NI 43-101 and does NOT define a Mineral Resource or Reserve. It is a pre-drilling, AI-assisted technical assessment designed to support exploration targeting and investment decision-making only."]

<h2>SECTION 2 — EXECUTIVE SUMMARY</h2>
[3-4 paragraphs. State ECI = {eci:.1f}/5.0 ({eci_label}). Reference actual spectral values Iron={iron_index:.4f} and Structure={struct_index:.3f}. State the exploration target range: {target_range}. Give a clear DRILL / HOLD recommendation. Be decisive.]

<h2>SECTION 3 — PROPERTY DESCRIPTION & LAND TENURE</h2>
[Specific coordinates {lat:.6f}°N, {lng:.6f}°E, elevation {elev:.0f}m, slope {slope:.1f}°. Access in {region}. MINCOM licence status. Infrastructure assessment. No generic risk lists.]

<h2>SECTION 4 — REGIONAL GEOLOGY</h2>
[Specific to {region}, {country}: Birimian Supergroup / Eburnean Orogeny context. Known gold deposits within 100km. Structural belts. Age of gold-bearing formations. Reference real analogs from Ghana (Obuasi, Tarkwa, Chirano, etc.) where relevant.]

<h2>SECTION 5 — DEPOSIT MODEL & MINERALIZATION HYPOTHESIS</h2>
[Type: {deposit_type}. Explain specifically why Iron={iron_index:.4f} and Structural Complexity={struct_index:.3f} support THIS deposit model. Alteration paragenesis. Fluid pathway logic. Why {depth_m:.0f}m depth estimate is plausible for this model.]

<h2>SECTION 6 — MULTI-LAYER DATA INTEGRATION</h2>
[HTML table with 5 rows. Columns: Data Source | Key Finding | Signal Strength | Geological Interpretation.
Row 1: Sentinel-2 Spectral (Iron={iron_index:.4f}, Silica={silica_index:.4f}) | findings | strength | interpretation
Row 2: Sentinel-1 SAR Structural (complexity={struct_index:.3f}) | findings | strength | interpretation
Row 3: DEM/Topography (Elev {elev:.0f}m, Slope {slope:.1f}°) | findings | strength | interpretation
Row 4: Historical Literature & Regional Geology | findings | strength | interpretation
Row 5: Xeltis AI/MCDA Pattern Recognition ({confidence}% overall MCDA confidence) | findings | strength | interpretation]

<h2>SECTION 7 — EVIDENCE CONVERGENCE INDEX (ECI)</h2>
[HTML table with EXACTLY these 9 rows — do not invent factors, use only what is listed:
Factor 1: MCDA Confidence Score | Raw Score: {confidence:.0f}% | Weight: 30% | Contribution: {_eci_conf:.2f} | Multi-criteria decision analysis — full spectral+terrain+thermal combination
Factor 2: Iron Oxide Index (S2 B4/B2) | Raw Score: {iron_index:.4f} | Weight: 20% | Contribution: {_eci_iron:.2f} | Fe-oxide proxy — gossan / hematite / laterite cap
Factor 3: Hydroxyl / Clay Index (S2 B11/B8A) | Raw Score: {hydroxyl_index:.4f} | Weight: 12% | Contribution: {_eci_hydrox:.2f} | Phyllosilicate alteration halo — kaolinite / muscovite / illite
Factor 4: Carbonate Alteration Index (S2 B11/B12) | Raw Score: {carbonate_index:.4f} | Weight: 8% | Contribution: {_eci_carb:.2f} | Dolomite / calcite / siderite — skarn and replacement indicator
Factor 5: SAR Structural Complexity (S1 VV) | Raw Score: {struct_index:.3f} | Weight: 10% | Contribution: {_eci_str:.2f} | Sentinel-1 shear zone / fault corridor backscatter proxy
Factor 6: SAR Lineament Density (S1 Sobel gradient) | Raw Score: {lineament_index:.4f} | Weight: 6% | Contribution: {_eci_lin:.2f} | Structural lineament count — fault/fracture density from SAR edge detection
Factor 7: Thermal Anomaly (Landsat 9 TIRS Band 10) | Raw Score: {thermal_c:.1f}°C / anomaly {thermal_anomaly:.4f} | Weight: 6% | Contribution: {_eci_thermal:.2f} | Hydrothermal heat signature — applied method: Tulu Moye 2018 / Abu Marawat 2024
Factor 8: NDVI Vegetation Stress (S2 B8/B4) | Raw Score: {ndvi_index:.4f} / anomaly {ndvi_anomaly:.4f} | Weight: 4% | Contribution: {_eci_ndvi:.2f} | Metal toxicity kills vegetation — low NDVI over outcrop = mineralisation proxy
Factor 9: Infrastructure & Accessibility (OSM) | Raw Score: {infra_overall}/100 | Weight: 4% | Contribution: {_eci_infra:.2f} | OSM-verified infrastructure readiness
FINAL ECI: {eci:.1f}/5.0 — {eci_label}
After the table, write 2 paragraphs: (1) what ECI means — it quantifies independent evidence convergence across spectral, structural, geochemical, thermal, and vegetation proxies from 4 satellite sensors; a score ≥4.0 means multi-source data strongly converges on a drillable target; 3.0–3.9 warrants ground geophysics first; <3.0 is reconnaissance-only; (2) interpretation of this specific ECI={eci:.1f}/5.0 for the {property_name} investor, referencing which factors drove the score and what it means for capital allocation.]

<h2>SECTION 8 — RISK ANALYSIS</h2>
[Table with 8+ rows. Columns: Risk Category | Level | Specific Justification | Recommended Mitigation.
Risks: (1) Geological Uncertainty — reference ECI={eci:.1f} and spectral confidence; (2) Grade Continuity — reference carbonate index {carbonate_index:.4f} and hydroxyl {hydroxyl_index:.4f} as alteration halo proxies; (3) Structural Interpretation — reference SAR={struct_index:.3f}; (4) Political / Jurisdiction Risk — Country Risk Tier: {country_risk_tier}, penalty {country_risk_penalty*100:.0f}%: {country_risk_desc}; (5) Environmental & Protected Area Risk — WDPA status: {wdpa_status_summary}; confidence penalty applied: {wdpa_penalty_pct}%; water sources OSM: {infra_water_found}; (6) Infrastructure Access — road segments: {infra_roads_found}, power lines: {infra_power_found}, airports/rail: {infra_air_found}; (7) Commodity Price Risk — margin ratio {commodity_margin:.2f}x (revenue USD {revenue_per_t:.2f}/t vs. OPEX USD {opex_per_t_proxy:.2f}/t); (8) Technical Execution.
Each justification must reference actual scan data or specific regional context. No generic sentences.]

<h2>SECTION 9 — RECOMMENDED EXPLORATION PROGRAM</h2>
[Phase 1: Proposed drill holes HTML table. Columns: Hole ID | Latitude | Longitude | Target Depth (m) | Dip | Azimuth | Purpose.
Use EXACTLY these pre-computed coordinates:
DH-001 | {dh001_lat:.6f} | {dh001_lng:.6f} | {depth_m:.0f} | -60° | 045° | Primary mineralization test
DH-002 | {dh002_lat:.6f} | {dh002_lng:.6f} | {depth_m:.0f} | -55° | 315° | Structural offset test
DH-003 | {dh003_lat:.6f} | {dh003_lng:.6f} | {depth_m:.0f} | -70° | 090° | Depth extension test
Then a Phase Budget HTML table: Phase | Activity | Timeline | Estimated Cost (USD).]

<h2>SECTION 10 — CONCEPTUAL EXPLORATION TARGET</h2>
[State: "The conceptual exploration target for the {property_name} is estimated at {target_range}." Then mandatory: "This is conceptual in nature. There is insufficient exploration data to define a Mineral Resource under NI 43-101, JORC 2012, or CIM standards. Drilling and sampling are required before a Resource can be reported."

Present the LLM Volumetric Resource Model as an HTML table with these exact values:
Scenario | Tonnage (t) | Grade ({re_grade_unit}) | Strike (m) | Width (m) | In-situ Value (USD, 70% recovery)
Low Case | {re_tonnage_low:,} | {re_grade_low} | {re_strike_m} | {re_width_m} | {re_value_low:,}
Best Case | {re_tonnage_best:,} | {re_grade_best} | {re_strike_m} | {re_width_m} | {re_value_best:,}
High Case | {re_tonnage_high:,} | {re_grade_high} | {re_strike_m} | {re_width_m} | {re_value_high:,}

After the table, include 1 paragraph: geological rationale: "{re_rationale or "Volumetric estimate based on deposit-model geometry and spectral confidence indices."}"
Recommended next step: "{re_next_step or "Systematic rock chip sampling followed by RC drilling."}"
{(f"Then present a Comparable Deposits table with columns: Deposit Name | Country | Tonnage (Mt) | Grade | Unit — using these real deposits: " + " | ".join([f"{d.get('name','')}, {d.get('country','')}, {d.get('tonnage_mt',0)} Mt, {d.get('grade',0)} {d.get('grade_unit','')}" for d in re_comparables])) if re_comparables else ""}]

<h2>SECTION 11 — PATH TO NI 43-101 COMPLIANCE</h2>
[Table: Stage | Activity | Timeline | Est. Cost (USD) | Deliverable.
Stage 1: Geochemical Soil Survey & Ground IP | 3 months | $150,000-$300,000 | Drill targets confirmed
Stage 2: RC/DD Drilling Program | 6-12 months | based on depth | Assay database
Stage 3: Resource Estimation (CIM) | 3 months | $80,000-$150,000 | 43-101 Inferred Resource
Stage 4: Prefeasibility & QP Sign-off | 6 months | $500,000+ | Full NI 43-101 compliant report]

<h2>SECTION 12 — CONCLUSION & DRILL RECOMMENDATION</h2>
[Clear recommendation: DRILL / HOLD / ABANDON based on ECI {eci:.1f}/5.0. Priority rank. Specific next 90-day action items.]

<h2>SECTION 13 — QUALIFIED PERSON CERTIFICATE</h2>
[Full QP certificate for {QP_NAME}, {QP_TITLE}, {QP_ORGANIZATION}. Includes: I am the author, I have reviewed the technical data, I take responsibility for the preliminary assessment. Date: {report_date}. Signed: _______. Note: this is a pre-drill assessment, not a compliant NI 43-101 resource.]

<h2>SECTION 14 — METALLURGY & PROCESSING</h2>
[2 paragraphs. Recommended circuit: CIL (Carbon-in-Leach) for {mineral} at {region}. Recovery rate assumed: {_rec*100:.0f}%. Gravity pre-concentration where appropriate. Mention cyanide consumption, lime requirements, tailings management. Reference real metallurgical performance from comparable {region} deposits. No generic text — cite specific analogs.]

<h2>SECTION 15 — INFRASTRUCTURE ASSESSMENT</h2>
[OSM-verified infrastructure scores for {region}, {country}: Overall {infra_overall}/100. Roads {infra_roads}/10 ({infra_roads_found} road segments within 150km). Power {infra_power}/10 ({infra_power_found} transmission lines within 100km). Water {infra_water}/10 ({infra_water_found} water sources within 100km). Ports/Airports {infra_port}/10 ({infra_air_found} airports or rail stations within 300km).
HTML table: Infrastructure Item | OSM Score | Current Status | Required Upgrade | CAPEX Contribution (USD). Items: Road Access, Power Supply, Water Supply, Processing Water, Tailings Storage Facility, Accommodation Camp, Airstrip/Logistics, Communications. Use OSM scores above for each item. Be specific to {region}, {country}.]

<h2>SECTION 16 — MARKET STUDIES & COMMODITY PRICING</h2>
[Current {mineral} price: USD {_gp:,.0f}/oz (July 2026). 5-year price trend analysis. Analyst consensus 12-month target. Supply/demand drivers. Refinery off-take terms (doré bar). Ghana royalty {_royalty*100:.0f}%, CIT {_cit*100:.0f}%.]

<h2>SECTION 17 — CAPITAL COST ESTIMATE (ORDER OF MAGNITUDE)</h2>
[Classify as Class 5 (±50%) order-of-magnitude estimate. HTML table with exactly this data — do not alter the numbers:
CAPEX Item | USD | %
Mine Development | {_cap_mine:,} | 20%
Processing Plant (CIL {int(_tpd):,} tpd) | {_cap_proc:,} | 35%
Infrastructure & Utilities | {_cap_infra:,} | 25%
Sustaining Capital | {_cap_sust:,} | 10%
Contingency | {_cap_cont:,} | 10%
TOTAL | {int(_cap_total):,} | 100%
State basis: AACE Class 5, ±50% accuracy. Scope: {int(_tpd):,} tpd CIL plant, {int(_mine_life_f)}-year mine life.]

<h2>SECTION 18 — OPERATING COST ESTIMATE</h2>
[HTML table with columns: Cost Centre | Unit Cost | Annual Cost (USD) | % of OPEX.
Mining: USD {round(_opex_t*0.45):.0f}/t | {int(_annual_oc*0.45):,} | 45%
Processing (CIL): USD {round(_opex_t*0.35):.0f}/t | {int(_annual_oc*0.35):,} | 35%
G&A: USD {round(_opex_t*0.10):.0f}/t | {int(_annual_oc*0.10):,} | 10%
Refining & Transport: USD {round(_opex_t*0.10):.0f}/t | {int(_annual_oc*0.10):,} | 10%
TOTAL OPEX: USD {_opex_t:.0f}/t | {int(_annual_oc):,} | 100%
AISC (All-In Sustaining Cost): USD {int(_aisc_f):,}/oz.]

<h2>SECTION 19 — ECONOMIC ANALYSIS (PRE-FEASIBILITY CLASS)</h2>
<p><b>Model: {int(_tpd):,} tpd | {int(_mine_life_f)}-year life | {_g_best:.2f} g/t | {_rec*100:.0f}% recovery | USD {_gp:,.0f}/oz</b></p>

[HTML table — use EXACTLY these values:
Annual Metric | Value
Annual Ore Processed | {_annual_t:,.0f} t
Annual Au Production | {int(_annual_oz):,} troy oz
Annual Revenue | USD {int(_annual_rev):,}
Annual OPEX | USD {int(_annual_oc):,}
Royalty (5%) | USD {int(_annual_roy):,}
EBITDA | USD {int(_ebitda_f):,}
Income Tax (35%) | USD {int(_annual_tax):,}
Annual Net Cash Flow | USD {int(_annual_ncf):,}
]

[Investment KPI table — use EXACTLY these values:
KPI | This Project | Industry Benchmark
NPV at {_disc*100:.0f}% | USD {int(_npv_f):,} | > USD 0 required
IRR | {_irr_f:.1f}% | > 20% (acceptable)
Payback Period | {_pb_f:.1f} years | < 4 years preferred
AISC | USD {int(_aisc_f):,}/oz | < USD 1,400/oz (competitive)
Mine Life | {int(_mine_life_f)} years | 8–15 years typical
Total Revenue (life-of-mine) | USD {int(_total_rev_f):,} | —
Total Au Production | {int(_total_oz_f):,} oz | —
]

<h2>SECTION 20 — SENSITIVITY ANALYSIS</h2>
[Sensitivity to gold price. Show HTML table: Gold Price (USD/oz) | Annual Revenue | NPV at 8% | Decision.
Compute NPV ≈ (annual_ncf_at_price × annuity_factor) − capex.
annuity_factor = {_ann_f:.2f}.
Use prices: $2,000 | $2,500 | $2,800 | $3,000 | $3,300 (base) | $3,600 | $4,000.
For each price: revenue = price × {int(_annual_oz):,} oz, ncf = (revenue × 0.60), npv = ncf × {_ann_f:.2f} − {int(_cap_total):,}.
Mark Go if NPV > 0, No-Go if NPV < 0. Also show grade sensitivity at base gold price: grades 0.8, 1.2, 1.5, 2.0 (base), 2.5, 3.0 g/t.]

<h2>SECTION 21 — INVESTMENT DECISION SUMMARY</h2>
[Clear recommendation paragraph based on ECI {eci:.1f}/5.0, NPV {int(_npv_f):,}, IRR {_irr_f:.1f}%.
Investment Highlights bullet list:
• In-situ resource value (best case): USD {int(_total_rev_f * 0.7):,} (conceptual)
• Jurisdiction: Ghana — MINCOM licensing, stable mining code, 100% profit repatriation
• Entry stage: Exploration — lowest-cost entry point
• Time to resource definition: 18 months from drilling start
• Exit options: JV with major miner, private placement, TSX-V or ASX listing
• Key risk: Undrilled — all figures are conceptual class 5 estimates
• Country risk tier: {country_risk_tier} — {country_risk_desc}
• Protected area status: {wdpa_status_summary}
• Regional magnetic character: {mag_field_str} total field, inclination {mag_inc_str} — {mag_regime}
• Commodity margin ratio: {commodity_margin:.2f}x — revenue USD {revenue_per_t:.2f}/t vs. OPEX proxy USD {opex_per_t_proxy:.2f}/t
• Infrastructure readiness: {infra_overall}/100 (OSM-verified)
Investor Warning: Do not make investment decisions solely on this pre-drill assessment.]"""

    try:
        report_html = _call_ai(prompt)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500

    return jsonify({
        "status":           "success",
        "standard":         "NI 43-101 Form 43-101F1",
        "qualified_person": QP_NAME,
        "organization":     QP_ORGANIZATION,
        "report_date":      report_date,
        "effective_date":   effective_date,
        "property":         property_name,
        "location":         {"lat": lat, "lng": lng, "region": region, "country": country},
        "ni43101_html":     report_html,
        "financial_model": {
            "gold_price_usd":     _gp,
            "annual_oz":          int(_annual_oz),
            "annual_revenue_usd": int(_annual_rev),
            "annual_ncf_usd":     int(_annual_ncf),
            "capex_usd":          int(_cap_total),
            "npv_8pct_usd":       int(_npv_f),
            "irr_pct":            _irr_f,
            "payback_years":      _pb_f,
            "mine_life_years":    int(_mine_life_f),
            "aisc_per_oz":        int(_aisc_f),
            "total_revenue_usd":  int(_total_rev_f),
            "total_oz":           int(_total_oz_f),
        },
        "metadata": {
            "mineral":        mineral,
            "resource_class": resource_class,
            "tonnage":        tonnage,
            "grade":          grade,
            "grade_unit":     grade_unit,
            "npv_usd":        _npv_f,
            "irr_pct":        _irr_f,
            "capex_usd":      _cap_total,
        },
    })
