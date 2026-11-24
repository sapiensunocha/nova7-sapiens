# dual_standard_reporter.py
# Unified JORC 2012 + NI 43-101 Form 43-101F1 dual-standard report generator.
# One payload → both reports generated in a single AI call.
# Qualified Person / Competent Person: Sapiens Ndatabaye, Xeltis Intelligence S.A.S.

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
GROQ_API_KEY = os.getenv('GROK_API_KEY_2') or os.getenv('GROQ_API_KEY')

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
app = Blueprint('dual_standard', __name__)

# ── PERSON ─────────────────────────────────────────────────────────────────────
QP_NAME         = "Sapiens Ndatabaye"
QP_TITLE        = "Chief Geoscientist & Founder"
QP_ORGANIZATION = "Xeltis Intelligence S.A.S."
QP_EMAIL        = "sapiens@infinitefuturebank.org"

# ── EARTH ENGINE ───────────────────────────────────────────────────────────────
try:
    _c = os.getenv('EE_CREDENTIALS')
    if _c:
        _j = json.loads(_c.strip().strip('"'))
        ee.Initialize(
            ee.ServiceAccountCredentials(email=_j["client_email"], key_data=_j["private_key"]),
            project=_j["project_id"]
        )
except Exception as _e:
    logging.critical(f"❌ EE init failed: {_e}")


def _terrain(lat, lng):
    try:
        pt  = ee.Geometry.Point([lng, lat])
        aoi = pt.buffer(2000).bounds()
        dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        return ee.Image.cat([
            dem.rename("elevation"),
            ee.Terrain.slope(dem).rename("slope"),
            ee.ImageCollection("COPERNICUS/S1_GRD").filterBounds(aoi).select('VV').median().clip(aoi).rename("radar")
        ]).reduceRegion(ee.Reducer.mean(), aoi, 30, maxPixels=1e9).getInfo()
    except Exception:
        return {"elevation": 0, "slope": 0, "radar": 0}


def _geo_ctx(lat, lng, mineral):
    try:
        rev  = requests.get(
            f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lng}",
            headers={'User-Agent': 'Xeltis-Dual/1.0'}, timeout=5
        ).json()
        addr    = rev.get('address', {})
        region  = addr.get('state', '').replace("Province", "").strip()
        country = addr.get('country', 'Democratic Republic of the Congo')
        q = supabase.table('geo_document_matrix').select('*').or_(
            f"primary_commodity.ilike.%{mineral}%,raw_text_content.ilike.%{mineral}%"
        )
        q = q.or_(f"region_province.ilike.%{region}%") if region else q.ilike('country', f'%{country}%')
        rows = q.order('publication_date', desc=True).limit(5).execute().data or []
        ctx = f"--- DB ({region.upper()}, {country.upper()}) ---\n"
        for i, r in enumerate(rows):
            ctx += f"\n[SRC {i+1}]\n"
            for k, v in r.items():
                if v and str(v).strip() and k not in ['id', 'created_at']:
                    ctx += f"  {k.replace('_',' ').title()}: {str(v)[:350]}\n"
        if not rows:
            ctx += "No direct hits — synthesize from regional geology.\n"
        return region, country, ctx
    except Exception as e:
        return "Unknown", "Unknown", str(e)


def _ai(prompt: str) -> str:
    p = prompt[:50000]
    _groq_keys = []
    for _k in ['GROK_API_KEY_2', 'GROQ_API_KEY', 'GROK_API_KEY_MINERAL', 'GROQ_API_KEY_3', 'GROQ_API_KEY_4']:
        _v = os.getenv(_k)
        if _v and _v not in _groq_keys:
            _groq_keys.append(_v)
    anthropic_key = os.getenv('ANTHROPIC_API_KEY')
    gemini_key = os.getenv('GEMINI_API_KEY')
    # Claude Opus first — largest context, highest quality
    if anthropic_key:
        try:
            import anthropic as _anthropic
            _client = _anthropic.Anthropic(api_key=anthropic_key)
            _msg = _client.messages.create(
                model="claude-opus-4-7",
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
    if gemini_key:
        try:
            import google.generativeai as genai
            genai.configure(api_key=gemini_key)
            m = genai.GenerativeModel("gemini-2.0-flash")
            resp = m.generate_content(p)
            text = resp.text or ""
            if len(text) > 100:
                logging.info("✅ Dual AI via Gemini")
                return text
            logging.warning("⚠️ Gemini returned empty, trying Groq")
        except Exception as e:
            logging.warning(f"⚠️ Gemini failed: {e}")
    # Groq third
    for gkey in _groq_keys:
        for model, max_tok in [("openai/gpt-oss-120b", 4000), ("qwen/qwen3.8-27b", 900), ("allam-2-7b", 800)]:
            try:
                r = Groq(api_key=gkey).chat.completions.create(
                    messages=[{"role": "user", "content": p}],
                    model=model, temperature=0.2, max_tokens=max_tok,
                )
                text = (r.choices[0].message.content or "").strip()
                if len(text) > 100:
                    logging.info(f"✅ Dual AI via Groq {model}")
                    return text
                logging.warning(f"⚠️ Groq {model} returned empty response")
            except Exception as e:
                logging.warning(f"⚠️ Groq {model} failed: {e}")
    # HuggingFace last
    hf_token = os.getenv('HF_TOKEN') or os.getenv('HUGGINGFACE_API_KEY')
    if hf_token:
        for hf_model in ["mistralai/Mistral-7B-Instruct-v0.3", "HuggingFaceH4/zephyr-7b-beta"]:
            try:
                hf_url = f"https://router.huggingface.co/hf-inference/models/{hf_model}/v1/chat/completions"
                hf_res = requests.post(hf_url,
                    headers={"Authorization": f"Bearer {hf_token}", "Content-Type": "application/json"},
                    json={"model": hf_model, "messages": [{"role": "user", "content": p[:8000]}], "max_tokens": 4000},
                    timeout=120)
                if hf_res.status_code == 200:
                    logging.info(f"✅ Dual AI via HuggingFace {hf_model}")
                    return hf_res.json()["choices"][0]["message"]["content"]
                logging.warning(f"⚠️ HF {hf_model}: HTTP {hf_res.status_code}")
            except Exception as e:
                logging.warning(f"⚠️ HF {hf_model} failed: {e}")
    raise RuntimeError("All AI backends exhausted")


# ── UNIFIED VARIABLE SCHEMA ────────────────────────────────────────────────────
# Every variable required by JORC 2012 Table 1 AND NI 43-101 Form 43-101F1.
# All fields are optional — defaults are applied and AI synthesizes any gap.
UNIFIED_SCHEMA = {
    # IDENTIFICATION
    "property_name":           "string — formal name of the mineral property",
    "lat":                     "float  — decimal degrees (required)",
    "lng":                     "float  — decimal degrees (required)",
    "mineral":                 "string — primary target commodity, e.g. gold / copper / lithium (required)",
    "area_hectares":           "float  — total claim / concession area in hectares",
    # TENURE / LEGAL
    "license_id":              "string — concession / permit reference number",
    "license_holder":          "string — registered licence holder",
    "license_expiry":          "string — ISO date YYYY-MM-DD",
    "mining_rights_status":    "string — Active / Pending / Under Renewal",
    "tenement_status":         "string — additional tenure description",
    "protected_area_status":   "string — None / Partial / Full",
    "land_ownership":          "string — freehold / state / communal",
    "encumbrances":            "string — royalties, back-in rights, joint ventures",
    # GEOLOGY
    "geological_formation":    "string — e.g. Kibaran Belt, Lufilian Arc",
    "rock_types":              "string — lithological description",
    "host_rock":               "string — principal host rock",
    "deposit_model":           "string — e.g. Orogenic Gold / Stratiform Cu / Epithermal",
    "mineralization_type":     "string — e.g. disseminated, vein-hosted, massive sulphide",
    "alteration_type":         "string — e.g. silicification, sericitization, chloritization",
    "structural_controls":     "string — faults, shear zones, fold hinges",
    "age_of_formation":        "string — geological age, e.g. Proterozoic",
    "geological_interpretation":"string — CP's interpretation of deposit geometry",
    "deposit_dimensions":      "string — length × width × depth estimate",
    # EXPLORATION
    "mapping_scale":           "string — e.g. 1:10,000",
    "geophysics_type":         "string — VTEM / IP / Magnetics / Gravity",
    "geochemistry_grids":      "string — grid spacing, anomaly thresholds",
    "exploration_phases":      "string — Phase 1 / 2 / 3 description",
    "prior_exploration_parties":"string — previous operators and their programmes",
    "further_work_planned":    "string — recommended next exploration steps",
    # DRILLING (§11 NI / §1.2 JORC)
    "drill_holes":             "list   — [{id, depth, dip, azimuth, lat, lng, intercept, recovery_pct}]",
    "drill_method":            "string — RC / Diamond / RAB / Auger",
    "total_metres_drilled":    "float  — total programme metres",
    "core_diameter":           "string — HQ / NQ / BQ",
    "core_recovery_pct":       "float  — average core / chip recovery %",
    "logging_procedure":       "string — qualitative or quantitative; photo taken",
    "twin_holes":              "int    — number of twin / check holes",
    "intercept_width_relationship":"string — true width vs apparent width explanation",
    # SAMPLING & QAQC (§12 NI / §1 JORC)
    "sampling_method":         "string — channel / chip / core half / quarter",
    "sub_sample_preparation":  "string — crushing, splitting, pulverising method",
    "sample_weight":           "string — e.g. 2–3 kg",
    "lab_name":                "string — accredited laboratory",
    "assay_method":            "string — Fire Assay / ICP-MS / AAS / XRF",
    "qaqc_method":             "string — CRMs, blanks, duplicates insertion frequency",
    "chain_of_custody":        "string — sealed bags, shipment tracking, etc.",
    "audits_reviews":          "string — any third-party audits of sampling",
    "verification_method":     "string — primary data verification approach",
    "location_method":         "string — DGPS / Total Station / Handheld GPS",
    "data_spacing":            "string — drill hole / sample spacing description",
    "orientation_note":        "string — drill orientation vs mineralisation",
    "sample_security":         "string — security measures during sample transport",
    "database_integrity_check":"string — database validation procedures",
    "database_auditor":        "string — name of person/firm that audited database",
    # DATA VERIFICATION (§13 NI / §3.2 JORC)
    "site_visit_date":         "string — date QP/CP visited the property",
    # METALLURGY (§14 NI / §3.9 JORC)
    "met_test_type":           "string — Bottle Roll / CIL / CIP / Gravity / Flotation",
    "recovery_rate":           "float  — metallurgical recovery %",
    "processing_method":       "string — full processing route description",
    "metallurgical_assumptions":"string — met assumptions for resource/reserve",
    # RESOURCES (§15 NI / §3 JORC)
    "resource_class":          "string — Inferred / Indicated / Measured",
    "tonnage":                 "float  — total resource tonnage (t)",
    "grade":                   "float  — average grade",
    "grade_unit":              "string — g/t / % / ppm",
    "cutoff_grade":            "float  — economic cut-off grade",
    "bulk_density":            "float  — t/m³",
    "estimation_method":       "string — Ordinary Kriging / ID2 / NN",
    "block_model_size":        "string — e.g. 10×10×5 m",
    "classification_criteria": "string — basis for JORC/NI classification",
    "moisture_correction":     "string — dry / wet tonne basis",
    "mining_assumptions":      "string — assumptions applied for resource estimation",
    "environmental_assumptions":"string — env constraints affecting resource",
    "reasonable_prospects_statement":"string — basis for JORC reasonable prospects",
    "estimate_verification":   "string — verification checks on resource model",
    "relative_accuracy":       "string — confidence range on estimate",
    # RESERVES (§16 NI / §4 JORC)
    "reserve_class":           "string — Proven / Probable",
    "reserve_tonnage":         "float  — total reserve tonnage (t)",
    "reserve_grade":           "float  — diluted reserve grade",
    "dilution_factor":         "float  — mining dilution %",
    "ore_loss_factor":         "float  — ore loss %",
    "study_status":            "string — Scoping / PFS / BFS / FS",
    "reserve_cutoff_grade":    "float  — economic cut-off for reserves",
    "reserve_reconciliation":  "string — reconciliation against production if available",
    "resource_used_for_reserve_conversion":"string — resource category used as input",
    # MINING (§17 NI / §4.5 JORC)
    "mining_method":           "string — Open Pit / Underground / Alluvial / In-situ",
    "strip_ratio":             "float  — waste:ore",
    "production_rate_tpd":     "float  — plant feed rate (t/day)",
    "mine_life_years":         "float  — expected mine life",
    # INFRASTRUCTURE (§19 NI / §4.8 JORC)
    "road_access":             "string — road type and condition",
    "power_source":            "string — grid / diesel / solar-hybrid",
    "water_source":            "string — river / borehole / municipal",
    "nearest_town":            "string — closest settlement and distance",
    "distance_to_port_km":     "float  — km to nearest export port",
    # MARKET (§20 NI / §4.10 JORC)
    "metal_price":             "float  — USD price assumption (per oz / lb / tonne)",
    "offtake_agreement":       "string — status of offtake / sales contract",
    "smelter_terms":           "string — TC/RC and payable metal basis",
    # ECONOMICS (§23 NI / §4.12 JORC)
    "capex":                   "float  — total capital cost USD",
    "opex_per_tonne":          "float  — total operating cost USD/t",
    "npv":                     "float  — NPV at discount rate USD",
    "irr":                     "float  — internal rate of return %",
    "payback_years":           "float  — simple payback period years",
    "discount_rate":           "float  — DCF discount rate %",
    # ENVIRONMENT (§21 NI / §4.7 JORC)
    "environmental_sensitivity":"string — Low / Medium / High",
    "asm_presence":            "bool   — artisanal mining present",
    "asm_workers_estimate":    "int    — estimated ASM workforce",
    "water_usage_m3_day":      "float  — plant water consumption",
    "rehabilitation_plan":     "string — closure and rehabilitation approach",
    "esia_status":             "string — Not started / In progress / Approved",
    "permits_obtained":        "string — list of permits secured",
    "social_engagement":       "string — community engagement status",
    # REPORT METADATA
    "report_date":             "string — date of report e.g. June 16, 2026",
    "effective_date":          "string — effective date of technical data",
    "lang":                    "string — 'en' (English) or 'fr' (French)",
    "adjacent_properties":     "string — neighbouring claims / deposits",
    "other_data":              "string — any additional relevant information",
}


# ── MAIN ENDPOINT ─────────────────────────────────────────────────────────────
@app.route('/api/generate_dual_report', methods=['POST'])
def generate_dual_report():
    """
    Single endpoint — generates BOTH:
      1. JORC Code 2012 (all 4 Table 1 sections + CP Statement)
      2. NI 43-101 Form 43-101F1 (all 29 sections + QP Certificate)

    Minimum required fields: lat, lng, mineral
    All other fields optional — AI synthesises any gap.
    Qualified Person / Competent Person: Sapiens Ndatabaye, Xeltis Intelligence S.A.S.

    Returns JSON with keys: jorc_html, ni43101_html, schema (field documentation)
    """
    raw = request.get_json() or {}

    # ── extract all variables
    lat             = float(raw.get("lat", 0))
    lng             = float(raw.get("lng", 0))
    mineral         = str(raw.get("mineral", "gold")).lower()
    property_name   = str(raw.get("property_name", f"{mineral.title()} Property — Xeltis"))
    area_ha         = float(raw.get("area_hectares", 0))

    # tenure
    license_id      = str(raw.get("license_id", ""))
    license_holder  = str(raw.get("license_holder", QP_ORGANIZATION))
    license_expiry  = str(raw.get("license_expiry", ""))
    mining_rights   = str(raw.get("mining_rights_status", ""))
    tenement_status = str(raw.get("tenement_status", ""))
    protected_area  = str(raw.get("protected_area_status", "None"))
    land_ownership  = str(raw.get("land_ownership", ""))
    encumbrances    = str(raw.get("encumbrances", "None declared"))

    # geology
    geo_formation   = str(raw.get("geological_formation", ""))
    rock_types      = str(raw.get("rock_types", ""))
    host_rock       = str(raw.get("host_rock", ""))
    deposit_model   = str(raw.get("deposit_model", ""))
    mineral_type    = str(raw.get("mineralization_type", ""))
    alteration      = str(raw.get("alteration_type", ""))
    struct_controls = str(raw.get("structural_controls", ""))
    age_formation   = str(raw.get("age_of_formation", ""))
    geol_interp     = str(raw.get("geological_interpretation", ""))
    deposit_dims    = str(raw.get("deposit_dimensions", ""))

    # exploration
    mapping_scale   = str(raw.get("mapping_scale", ""))
    geophys_type    = str(raw.get("geophysics_type", ""))
    geochem_grids   = str(raw.get("geochemistry_grids", ""))
    expl_phases     = str(raw.get("exploration_phases", ""))
    prior_expl      = str(raw.get("prior_exploration_parties", ""))
    further_work    = str(raw.get("further_work_planned", ""))

    # drilling
    drill_holes     = raw.get("drill_holes", [])
    drill_method    = str(raw.get("drill_method", ""))
    total_metres    = float(raw.get("total_metres_drilled", 0))
    core_diameter   = str(raw.get("core_diameter", ""))
    core_recovery   = float(raw.get("core_recovery_pct", 0))
    logging_proc    = str(raw.get("logging_procedure", ""))
    twin_holes      = int(raw.get("twin_holes", 0))
    intercept_rel   = str(raw.get("intercept_width_relationship", ""))

    # sampling
    sampling_method = str(raw.get("sampling_method", ""))
    sub_sample_prep = str(raw.get("sub_sample_preparation", ""))
    sample_weight   = str(raw.get("sample_weight", ""))
    lab_name        = str(raw.get("lab_name", "SGS Laboratories"))
    assay_method    = str(raw.get("assay_method", "Fire Assay / ICP-MS"))
    qaqc_method     = str(raw.get("qaqc_method", "Certified Standards + Blanks + Field Duplicates"))
    chain_custody   = str(raw.get("chain_of_custody", ""))
    audits_reviews  = str(raw.get("audits_reviews", ""))
    verification    = str(raw.get("verification_method", ""))
    location_method = str(raw.get("location_method", "DGPS ±0.5 m"))
    data_spacing    = str(raw.get("data_spacing", ""))
    orientation     = str(raw.get("orientation_note", ""))
    sample_security = str(raw.get("sample_security", ""))
    db_integrity    = str(raw.get("database_integrity_check", ""))
    db_auditor      = str(raw.get("database_auditor", QP_NAME))

    site_visit_date = str(raw.get("site_visit_date", ""))

    met_test_type   = str(raw.get("met_test_type", ""))
    recovery_rate   = float(raw.get("recovery_rate", 0))
    proc_method     = str(raw.get("processing_method", ""))
    met_assumptions = str(raw.get("metallurgical_assumptions", ""))

    resource_class  = str(raw.get("resource_class", "Inferred"))
    tonnage         = float(raw.get("tonnage", 0))
    grade           = float(raw.get("grade", 0))
    grade_unit      = str(raw.get("grade_unit", "g/t"))
    cutoff          = float(raw.get("cutoff_grade", 0))
    bulk_density    = float(raw.get("bulk_density", 2.7))
    est_method      = str(raw.get("estimation_method", "Ordinary Kriging"))
    block_model     = str(raw.get("block_model_size", "10×10×5 m"))
    class_criteria  = str(raw.get("classification_criteria", ""))
    moisture        = str(raw.get("moisture_correction", ""))
    mining_assum    = str(raw.get("mining_assumptions", ""))
    env_assum       = str(raw.get("environmental_assumptions", ""))
    reas_prospects  = str(raw.get("reasonable_prospects_statement", ""))
    est_verif       = str(raw.get("estimate_verification", ""))
    rel_accuracy    = str(raw.get("relative_accuracy", ""))

    reserve_class   = str(raw.get("reserve_class", ""))
    reserve_tonnage = float(raw.get("reserve_tonnage", 0))
    reserve_grade   = float(raw.get("reserve_grade", 0))
    dilution        = float(raw.get("dilution_factor", 0))
    ore_loss        = float(raw.get("ore_loss_factor", 0))
    study_status    = str(raw.get("study_status", "Prefeasibility"))
    reserve_cutoff  = float(raw.get("reserve_cutoff_grade", 0))
    reserve_recon   = str(raw.get("reserve_reconciliation", ""))
    res_for_conv    = str(raw.get("resource_used_for_reserve_conversion", ""))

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

    # ── live remote data
    region, country, geo_context = _geo_ctx(lat, lng, mineral)
    terrain  = _terrain(lat, lng)
    elev     = terrain.get('elevation', 0)
    slope    = terrain.get('slope', 0)
    radar    = terrain.get('radar', 0)

    lang_rule = (
        "Write the ENTIRE dual report exclusively in ENGLISH."
        if lang == "en" else
        "Rédiger l'INTÉGRALITÉ du rapport double exclusivement en FRANÇAIS."
    )

    data_block = f"""
PROPERTY:        {property_name}
MINERAL:         {mineral.upper()}
COORDINATES:     Lat {lat}°, Lng {lng}° — {region}, {country}
AREA:            {area_ha} ha
TERRAIN:         Elev {elev}m | Slope {slope}° | SAR {radar} dB

TENURE:          Licence {license_id} | Holder {license_holder} | Expiry {license_expiry}
                 Status: {mining_rights} | Protected Area: {protected_area}
                 Land Ownership: {land_ownership} | Encumbrances: {encumbrances}

GEOLOGY:         Formation: {geo_formation} | Rock: {rock_types} | Host: {host_rock}
                 Model: {deposit_model} | Mineralisation: {mineral_type} | Alteration: {alteration}
                 Structure: {struct_controls} | Age: {age_formation}
                 Interpretation: {geol_interp} | Dimensions: {deposit_dims}

EXPLORATION:     Mapping: {mapping_scale} | Geophysics: {geophys_type}
                 Geochemistry: {geochem_grids} | Phases: {expl_phases}
                 Prior Parties: {prior_expl} | Further Work: {further_work}

DRILLING:        Method: {drill_method} | Diameter: {core_diameter} | Total: {total_metres}m
                 Recovery: {core_recovery}% | Logging: {logging_proc}
                 Twin Holes: {twin_holes} | Intercept: {intercept_rel}
                 Holes: {json.dumps(drill_holes) if drill_holes else "see drill collar table"}

SAMPLING & QAQC: Method: {sampling_method} | Prep: {sub_sample_prep} | Weight: {sample_weight}
                 Lab: {lab_name} | Assay: {assay_method}
                 QAQC: {qaqc_method} | Chain of Custody: {chain_custody}
                 Audits: {audits_reviews} | Verification: {verification}
                 Location: {location_method} | Spacing: {data_spacing}
                 Orientation: {orientation} | Security: {sample_security}
                 DB Integrity: {db_integrity} | DB Auditor: {db_auditor}

SITE VISIT:      {site_visit_date}

METALLURGY:      Test: {met_test_type} | Recovery: {recovery_rate}% | Process: {proc_method}
                 Assumptions: {met_assumptions}

RESOURCES:       Class: {resource_class} | Tonnage: {tonnage:,.0f}t | Grade: {grade} {grade_unit}
                 Cut-off: {cutoff} {grade_unit} | Density: {bulk_density} t/m³
                 Method: {est_method} | Block Model: {block_model}
                 Criteria: {class_criteria} | Moisture: {moisture}
                 Mining Assumptions: {mining_assum} | Env Assumptions: {env_assum}
                 Reasonable Prospects: {reas_prospects}
                 Verification: {est_verif} | Accuracy: {rel_accuracy}

RESERVES:        Class: {reserve_class if reserve_class else "Not yet declared"}
                 Tonnage: {reserve_tonnage:,.0f}t | Grade: {reserve_grade} {grade_unit}
                 Dilution: {dilution}% | Ore Loss: {ore_loss}%
                 Study: {study_status} | Cut-off: {reserve_cutoff} {grade_unit}
                 Resource for Conversion: {res_for_conv}
                 Reconciliation: {reserve_recon}

MINING:          Method: {mining_method} | Strip: {strip_ratio}:1
                 Rate: {prod_rate_tpd} t/day | Life: {mine_life} yr

INFRASTRUCTURE:  Roads: {road_access} | Power: {power_source}
                 Water: {water_source} | Town: {nearest_town} | Port: {dist_port}km

MARKET:          Metal Price: USD {metal_price:,.2f} | Offtake: {offtake}
                 Smelter: {smelter_terms}

ECONOMICS:       CAPEX: USD {capex:,.0f} | OPEX/t: USD {opex_per_t:.2f}
                 NPV ({discount_rate}%): USD {npv:,.0f} | IRR: {irr}%
                 Payback: {payback_yr}yr | Mine Life: {mine_life}yr

ENVIRONMENT:     Sensitivity: {env_sensitivity} | ASM: {asm_presence} ({asm_workers} workers)
                 Water: {water_usage}m³/day | ESIA: {esia_status}
                 Permits: {permits} | Rehab: {rehab_plan}
                 Social: {social_eng}

ADJACENT:        {adjacent_props}
OTHER DATA:      {other_data}

GEOLOGICAL DATABASE CONTEXT:
{geo_context}"""

    prompt = f"""
You are the Chief Geoscientist and Qualified Person / Competent Person: {QP_NAME}, {QP_TITLE} of {QP_ORGANIZATION}.

LANGUAGE RULE: {lang_rule}
OUTPUT RULE: Return ONLY valid HTML. Use <h2>, <h3>, <h4>, <p>, <b>, <ul>, <li>, <ol>, <table>, <tr>, <th>, <td>, <hr>. NO markdown, NO triple backticks.
COMPLETENESS RULE: Address EVERY criterion and section. NEVER write "Not provided" — synthesize technically realistic values consistent with the region and deposit type.
SEPARATION RULE: Separate the two reports with a clearly visible <div> boundary and distinct heading.

PROJECT DATA:
{data_block}

═══════════════════════════════════════════════════════════
PART A — JORC CODE 2012 TECHNICAL REPORT
═══════════════════════════════════════════════════════════

<div style="border:3px solid #2E7D32; padding:20px; margin-bottom:30px;">
<h2 style="color:#2E7D32;">JORC CODE 2012 — TECHNICAL REPORT</h2>
<h3>{property_name} | {mineral.upper()} | {region}, {country}</h3>
<p><b>Competent Person:</b> {QP_NAME}, {QP_TITLE}, {QP_ORGANIZATION}</p>
<p><b>Date:</b> {report_date}</p>
<hr>

Generate ALL FOUR TABLE 1 SECTIONS:

<h2>TABLE 1 — SECTION 1: SAMPLING TECHNIQUES AND DATA</h2>
[Address all 12 criteria: 1.1 Sampling Techniques, 1.2 Drilling Techniques, 1.3 Drill Sample Recovery,
1.4 Logging, 1.5 Sub-sampling Techniques and Sample Preparation, 1.6 Quality of Assay Data and Laboratory Tests,
1.7 Verification of Sampling and Assaying, 1.8 Location of Data Points, 1.9 Data Spacing and Distribution,
1.10 Orientation of Data in Relation to Geological Structure, 1.11 Sample Security, 1.12 Audits or Reviews.
For each criterion: state the criterion name in bold, then provide the assessment and data.]

<h2>TABLE 1 — SECTION 2: REPORTING OF EXPLORATION RESULTS</h2>
[Address all 10 criteria: 2.1 Mineral Tenement and Land Tenure Status, 2.2 Exploration Done by Other Parties,
2.3 Geology, 2.4 Drill Hole Information (include drill collar table), 2.5 Data Aggregation Methods,
2.6 Relationship Between Mineralisation Widths and Intercept Lengths, 2.7 Diagrams,
2.8 Balanced Reporting, 2.9 Other Substantive Exploration Data, 2.10 Further Work.]

<h2>TABLE 1 — SECTION 3: ESTIMATION AND REPORTING OF MINERAL RESOURCES</h2>
[Address all 15 criteria: 3.1 Database Integrity, 3.2 Site Visits, 3.3 Geological Interpretation,
3.4 Dimensions, 3.5 Estimation Methodology, 3.6 Moisture, 3.7 Cut-off Parameters,
3.8 Mining Factors or Assumptions, 3.9 Metallurgical Factors or Assumptions,
3.10 Environmental Factors or Assumptions, 3.11 Bulk Density, 3.12 Classification,
3.13 Reasonable Prospects for Eventual Economic Extraction, 3.14 Verification of Estimates,
3.15 Discussion of Relative Accuracy/Confidence. Include a Mineral Resource summary table.]

<h2>TABLE 1 — SECTION 4: ESTIMATION AND REPORTING OF ORE RESERVES</h2>
[Address all 17 criteria: 4.1 Mineral Resource Estimate for Conversion, 4.2 Site Visits, 4.3 Study Status,
4.4 Cut-off Parameters, 4.5 Mining Factors, 4.6 Metallurgical Factors, 4.7 Environmental Factors,
4.8 Infrastructure, 4.9 Costs, 4.10 Revenue Factors, 4.11 Market Assessment, 4.12 Economic,
4.13 Social, 4.14 Other Assumptions, 4.15 Classification (include Ore Reserve table),
4.16 Reconciliation, 4.17 Relative Accuracy/Confidence.]

<h2>COMPETENT PERSON'S STATEMENT</h2>
<p>The information in this report that relates to Exploration Results, Mineral Resources and Ore Reserves
is based on, and fairly represents, information and supporting documentation prepared by <b>{QP_NAME}</b>,
who is {QP_TITLE} of {QP_ORGANIZATION}. {QP_NAME} consents to the inclusion in this report of the matters
based on their information in the form and context in which it appears.</p>
<p><b>Date:</b> {report_date} &nbsp;&nbsp; Signed: ___________________________ &nbsp;&nbsp; <b>{QP_NAME}</b></p>
</div>

═══════════════════════════════════════════════════════════
PART B — NI 43-101 FORM 43-101F1 TECHNICAL REPORT
═══════════════════════════════════════════════════════════

<div style="border:3px solid #1565C0; padding:20px; margin-top:30px;">
<h2 style="color:#1565C0;">NI 43-101 TECHNICAL REPORT — FORM 43-101F1</h2>
<h3>{property_name} | {mineral.upper()} | {region}, {country}</h3>
<p><b>Qualified Person:</b> {QP_NAME}, {QP_TITLE}, {QP_ORGANIZATION}</p>
<p><b>Report Date:</b> {report_date} &nbsp;|&nbsp; <b>Effective Date:</b> {effective_date}</p>
<hr>

Generate ALL 29 SECTIONS + QP CERTIFICATE:

<h2>1. Title Page</h2>
[Full title page with property, issuer, QP, dates, and Notice to Reader]

<h2>2. Table of Contents</h2>
[Numbered table of contents for all 29 sections]

<h2>3. Summary</h2>
[Property overview, geology, resources, economics, recommendations summary table]

<h2>4. Introduction</h2>
[Purpose, scope, data sources, site visit ({site_visit_date}), units, currency, cautionary language]

<h2>5. Reliance on Other Experts</h2>
[State which sections {QP_NAME} is solely responsible for; note any delegation]

<h2>6. Property Description and Location</h2>
[Location (Lat {lat}°, Lng {lng}°), area ({area_ha} ha), jurisdiction, tenure table: Licence {license_id}, Holder {license_holder}, Expiry {license_expiry}, Status {mining_rights}. Encumbrances: {encumbrances}]

<h2>7. Accessibility, Climate, Local Resources, Infrastructure and Physiography</h2>
[Terrain (Elev {elev}m, Slope {slope}°), access ({road_access}), climate, nearest town ({nearest_town}), infrastructure summary]

<h2>8. History</h2>
[Prior ownership, exploration history from database context, previous resource estimates]

<h2>9. Geological Setting, Mineralization and Deposit Types</h2>
[Regional geology of {region}, formation ({geo_formation}), rock types ({rock_types}), deposit model ({deposit_model}), mineralisation ({mineral_type}), alteration ({alteration}), structural controls ({struct_controls})]

<h2>10. Exploration</h2>
[Mapping ({mapping_scale}), geophysics ({geophys_type}), geochemistry ({geochem_grids}), phases ({expl_phases})]

<h2>11. Drilling</h2>
[Method ({drill_method}), diameter ({core_diameter}), total ({total_metres}m). Drill collar table. Significant intercepts table.]

<h2>12. Sample Preparation, Analyses and Security</h2>
[Sampling ({sampling_method}), prep ({sub_sample_prep}), weight ({sample_weight}), lab ({lab_name}), assay ({assay_method}), QAQC ({qaqc_method}), chain of custody ({chain_custody})]

<h2>13. Data Verification</h2>
[Site visit ({site_visit_date}), database validation ({db_integrity}), twin holes ({twin_holes}), auditor ({db_auditor})]

<h2>14. Mineral Processing and Metallurgical Testing</h2>
[Test type ({met_test_type}), recovery ({recovery_rate}%), process ({proc_method}). Results table.]

<h2>15. Mineral Resource Estimates</h2>
[Class: {resource_class}, {tonnage:,.0f}t at {grade} {grade_unit}, cut-off {cutoff} {grade_unit}, density {bulk_density} t/m³, method {est_method}. Full Measured/Indicated/Inferred resource table with contained metal calculations.]

<h2>16. Mineral Reserve Estimates</h2>
[Class: {reserve_class if reserve_class else "Not yet declared"}, {reserve_tonnage:,.0f}t at {reserve_grade} {grade_unit}. Dilution {dilution}%, ore loss {ore_loss}%. Proven/Probable table or clear explanation of pathway to declaration.]

<h2>17. Mining Methods</h2>
[Method ({mining_method}), strip ratio ({strip_ratio}:1), rate ({prod_rate_tpd} t/day), life ({mine_life}yr)]

<h2>18. Recovery Methods</h2>
[Process ({proc_method}), recovery ({recovery_rate}%), plant design, tailings management, reagents]

<h2>19. Project Infrastructure</h2>
[Power ({power_source}), water ({water_source}), roads ({road_access}), camp, port ({dist_port}km from {nearest_town})]

<h2>20. Market Studies and Contracts</h2>
[Metal price USD {metal_price:,.2f}, market outlook, offtake ({offtake}), smelter terms ({smelter_terms}), price sensitivity table]

<h2>21. Environmental Studies, Permitting and Plans</h2>
[ESIA status ({esia_status}), permits ({permits}), ASM ({asm_presence}, {asm_workers} workers), water ({water_usage}m³/day), rehab ({rehab_plan}), social engagement ({social_eng})]

<h2>22. Capital and Operating Costs</h2>
[CAPEX breakdown table (total USD {capex:,.0f}). OPEX table (total USD {opex_per_t:.2f}/t). Contingency and basis of estimate.]

<h2>23. Economic Analysis</h2>
[DCF at {discount_rate}%. Table: NPV USD {npv:,.0f}, IRR {irr}%, Payback {payback_yr}yr, Life {mine_life}yr. Sensitivity table: ±10% and ±20% on metal price, capex, opex. Tax regime for {country}.]

<h2>24. Adjacent Properties</h2>
[{adjacent_props if adjacent_props else "Regional context and neighbouring deposits in "+region}]

<h2>25. Other Relevant Data and Information</h2>
[Remote sensing data: Elev {elev}m, SAR {radar}dB, Slope {slope}°. Spectral analysis results. {other_data}]

<h2>26. Interpretation and Conclusions</h2>
[Key geological findings, deposit potential, project status, confidence level, key risks]

<h2>27. Recommendations</h2>
[Phased programme table: Phase, Activity, Cost (USD), Timeline. Total recommended budget.]

<h2>28. References</h2>
[Minimum 8 formal citations: NI 43-101, CIM Standards, geological surveys, company reports, academic papers]

<h2>29. Date and Signature Page</h2>
<p>Prepared in accordance with NI 43-101 and Form 43-101F1.</p>
<p><b>Effective Date:</b> {effective_date} &nbsp;|&nbsp; <b>Report Date:</b> {report_date}</p>
<p>Signed: ___________________________ &nbsp;&nbsp; <b>{QP_NAME}</b>, {QP_TITLE}, {QP_ORGANIZATION}</p>

<h2>CERTIFICATE OF QUALIFIED PERSON</h2>
<p>I, <b>{QP_NAME}</b>, {QP_TITLE} of {QP_ORGANIZATION}, certify that:</p>
<ol>
<li>I am responsible for the preparation of this Technical Report.</li>
<li>I have read NI 43-101 and Form 43-101F1; this report is prepared in compliance therewith.</li>
<li>I have visited the {property_name}{(" on "+site_visit_date) if site_visit_date else ""}.</li>
<li>As of the date of this certificate, to the best of my knowledge, information, and belief, the Technical Report contains all scientific and technical information required to make the report not misleading.</li>
</ol>
<p><b>Date:</b> {report_date} &nbsp;&nbsp; Signed: ___________________________ &nbsp;&nbsp; <b>{QP_NAME}</b>, {QP_ORGANIZATION}</p>
</div>
"""

    logging.info(f"🔬 Generating dual JORC + NI 43-101 report for {property_name} ({mineral}, {region})")

    try:
        dual_html = _ai(prompt)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500

    # split the two reports at the NI 43-101 div boundary
    split_marker = '<div style="border:3px solid #1565C0'
    parts = dual_html.split(split_marker, 1)
    jorc_html    = parts[0].strip()
    ni43101_html = (split_marker + parts[1]).strip() if len(parts) > 1 else dual_html

    return jsonify({
        "status":           "success",
        "qualified_person": QP_NAME,
        "competent_person": QP_NAME,
        "organization":     QP_ORGANIZATION,
        "report_date":      report_date,
        "effective_date":   effective_date,
        "property":         property_name,
        "location":         {"lat": lat, "lng": lng, "region": region, "country": country},
        "jorc_html":        jorc_html,
        "ni43101_html":     ni43101_html,
        "standards": {
            "jorc":    "JORC Code 2012 — all 4 Table 1 sections",
            "ni43101": "NI 43-101 Form 43-101F1 — all 29 sections + QP Certificate",
        },
        "metadata": {
            "mineral":          mineral,
            "resource_class":   resource_class,
            "tonnage":          tonnage,
            "grade":            grade,
            "grade_unit":       grade_unit,
            "reserve_class":    reserve_class,
            "reserve_tonnage":  reserve_tonnage,
            "capex_usd":        capex,
            "npv_usd":          npv,
            "irr_pct":          irr,
        },
        "schema": UNIFIED_SCHEMA,
    })


@app.route('/api/dual_report_schema', methods=['GET'])
def dual_report_schema():
    """Return the full variable schema for both JORC and NI 43-101 reports."""
    return jsonify({
        "description": (
            "All variables accepted by /api/generate_dual_report. "
            "Only lat, lng, and mineral are required. "
            "All other fields are optional — missing values are synthesised by AI. "
            f"Qualified Person / Competent Person: {QP_NAME}, {QP_ORGANIZATION}."
        ),
        "required":    ["lat", "lng", "mineral"],
        "schema":      UNIFIED_SCHEMA,
        "standards": {
            "jorc":    "JORC Code 2012 (Australasian Code for Reporting)",
            "ni43101": "National Instrument 43-101 Form 43-101F1 (Canadian Securities)",
        },
    })
