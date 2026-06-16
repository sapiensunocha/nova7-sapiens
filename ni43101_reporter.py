# ni43101_reporter.py
# NI 43-101 Form 43-101F1 Technical Report Generator
# Qualified Person: Sapiens Ndatabaye, Chief Geoscientist & Founder, Xeltis Intelligence

import os
import json
import logging
import requests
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
def _terrain(lat, lng):
    try:
        pt  = ee.Geometry.Point([lng, lat])
        aoi = pt.buffer(2000).bounds()
        dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        slp = ee.Terrain.slope(dem)
        s1  = ee.ImageCollection("COPERNICUS/S1_GRD").filterBounds(aoi).select('VV').median().clip(aoi)
        return ee.Image.cat([
            dem.rename("elevation"), slp.rename("slope"), s1.rename("radar")
        ]).reduceRegion(reducer=ee.Reducer.mean(), geometry=aoi, scale=30, maxPixels=1e9).getInfo()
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
        country = addr.get('country', 'Democratic Republic of the Congo')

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
    if GROQ_API_KEY:
        try:
            client = Groq(api_key=GROQ_API_KEY)
            resp = client.chat.completions.create(
                messages=[{"role": "system", "content": prompt}],
                model="llama-3.3-70b-versatile",
                temperature=0.2,
                max_tokens=8000,
            )
            return resp.choices[0].message.content
        except Exception as e:
            logging.warning(f"⚠️ Groq failed: {e}")
    try:
        res = requests.post(
            'http://localhost:11434/api/generate',
            json={"model": "llama3", "prompt": prompt, "stream": False},
            timeout=600
        )
        return res.json()['response']
    except Exception as e:
        raise RuntimeError(f"All AI backends failed: {e}")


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

    # ── live data
    region, country, geo_ctx = _geo_context(lat, lng, mineral)
    terrain = _terrain(lat, lng)
    elev = terrain.get('elevation', 0)
    slope = terrain.get('slope', 0)
    radar = terrain.get('radar', 0)

    lang_rule = (
        "Write the ENTIRE report exclusively in ENGLISH."
        if lang == "en" else
        "Rédiger l'INTÉGRALITÉ du rapport exclusivement en FRANÇAIS."
    )

    prompt = f"""
You are a Senior Qualified Person (QP) under NI 43-101 standards preparing a formal Form 43-101F1 Technical Report.

LANGUAGE RULE: {lang_rule}
OUTPUT RULE: Return ONLY valid HTML. Use <h2>, <h3>, <h4>, <p>, <b>, <ul>, <li>, <table>, <tr>, <th>, <td>, <hr>. NO markdown, NO code blocks, NO triple backticks.
COMPLETENESS RULE: NEVER write "Not provided" or leave a section empty. If data is zero/blank, synthesize technically realistic values consistent with the region and deposit type.

═══════════════ PROJECT DATA ═══════════════
Property:        {property_name}
Mineral:         {mineral.upper()}
Coordinates:     Lat {lat}°, Lng {lng}°  ({region}, {country})
Area:            {area_ha} ha
Terrain:         Elevation {elev}m | Slope {slope}° | SAR Backscatter {radar} dB

TENURE
  Licence ID:      {license_id}
  Holder:          {license_holder}
  Expiry:          {license_expiry}
  Rights Status:   {mining_rights}
  Protected Area:  {protected_area}
  Land Ownership:  {land_ownership}
  Encumbrances:    {encumbrances}

GEOLOGY
  Formation:       {geo_formation}
  Rock Types:      {rock_types}
  Host Rock:       {host_rock}
  Deposit Model:   {deposit_model}
  Mineralization:  {mineral_type}
  Alteration:      {alteration}
  Struct. Controls:{struct_controls}
  Age:             {age_formation}

EXPLORATION
  Mapping Scale:   {mapping_scale}
  Geophysics:      {geophys_type}
  Geochemistry:    {geochem_grids}
  Phases:          {expl_phases}

DRILLING
  Method:          {drill_method}
  Total Metres:    {total_metres} m
  Core Diameter:   {core_diameter}
  Holes:           {json.dumps(drill_holes) if drill_holes else "To be provided in drill collar table"}

SAMPLING & QAQC
  Sampling Method: {sampling_method}
  Sample Weight:   {sample_weight}
  Laboratory:      {lab_name}
  Assay Method:    {assay_method}
  QAQC Protocol:   {qaqc_method}
  Chain of Custody:{chain_custody}

DATA VERIFICATION
  Site Visit Date: {site_visit_date}
  Twin Holes:      {twin_holes}
  Database Audit:  {db_auditor}

METALLURGY
  Test Type:       {met_test_type}
  Recovery Rate:   {recovery_rate}%
  Process Method:  {proc_method}

MINERAL RESOURCES
  Classification:  {resource_class}
  Tonnage:         {tonnage:,.0f} t
  Grade:           {grade} {grade_unit}
  Cut-off Grade:   {cutoff} {grade_unit}
  Bulk Density:    {bulk_density} t/m³
  Method:          {est_method}
  Block Model:     {block_model}
  Criteria:        {class_criteria}

MINERAL RESERVES
  Classification:  {reserve_class if reserve_class else "Not yet declared"}
  Tonnage:         {reserve_tonnage:,.0f} t
  Grade:           {reserve_grade} {grade_unit}
  Dilution:        {dilution}%
  Ore Loss:        {ore_loss}%

MINING
  Method:          {mining_method}
  Strip Ratio:     {strip_ratio}:1
  Production Rate: {prod_rate_tpd} t/day
  Mine Life:       {mine_life} years

INFRASTRUCTURE
  Road Access:     {road_access}
  Power:           {power_source}
  Water:           {water_source}
  Nearest Town:    {nearest_town}
  Port Distance:   {dist_port} km

MARKET
  Metal Price:     USD {metal_price:,.2f}
  Offtake:         {offtake}
  Smelter Terms:   {smelter_terms}

ECONOMICS
  CAPEX:           USD {capex:,.0f}
  OPEX/tonne:      USD {opex_per_t:,.2f}
  NPV ({discount_rate}%):   USD {npv:,.0f}
  IRR:             {irr}%
  Payback:         {payback_yr} years
  Mine Life:       {mine_life} years

ENVIRONMENT
  Sensitivity:     {env_sensitivity}
  ASM Present:     {asm_presence} ({asm_workers} estimated workers)
  Water Usage:     {water_usage} m³/day
  ESIA Status:     {esia_status}
  Permits:         {permits}
  Rehab Plan:      {rehab_plan}
  Social Engagement:{social_eng}

ADJACENT PROPERTIES: {adjacent_props}
OTHER DATA: {other_data}

GEOLOGICAL DATABASE CONTEXT:
{geo_ctx}
═══════════════════════════════════════════

GENERATE THE COMPLETE FORM 43-101F1 TECHNICAL REPORT — ALL 29 SECTIONS + CERTIFICATE:

<h2>NI 43-101 TECHNICAL REPORT — FORM 43-101F1</h2>
<p><b>Property:</b> {property_name} &nbsp;|&nbsp; <b>Commodity:</b> {mineral.upper()} &nbsp;|&nbsp; <b>Location:</b> {region}, {country}</p>
<p><b>Prepared by:</b> {QP_NAME}, {QP_TITLE}, {QP_ORGANIZATION}</p>
<p><b>Report Date:</b> {report_date} &nbsp;|&nbsp; <b>Effective Date:</b> {effective_date}</p>
<hr>

<h2>SECTION 1 — TITLE PAGE</h2>
[Full formal title page: property name, mineral, jurisdiction, report purpose, issuer (company/individual commissioning the report), QP name and credentials, effective date, report date. Include a formal Notice to Reader.]

<hr>
<h2>SECTION 2 — TABLE OF CONTENTS</h2>
[Numbered list linking all 29 sections and the QP Certificate]

<hr>
<h2>SECTION 3 — SUMMARY</h2>
[3–4 paragraphs covering: property location and size, exploration history summary, geology and mineralization overview, resource/reserve estimate, economic highlights, and key recommendations. Include a Summary Table of key parameters.]

<hr>
<h2>SECTION 4 — INTRODUCTION</h2>
[Purpose of report, terms of reference under NI 43-101, sources of information, site visit details (date: {site_visit_date}), units of measure, currency (USD unless stated), rounding conventions, and cautionary language on forward-looking statements.]

<hr>
<h2>SECTION 5 — RELIANCE ON OTHER EXPERTS</h2>
[List any sections relying on specialists (metallurgist, environmental consultant, financial analyst). State their names, qualifications, and the sections they are responsible for. If none, state that {QP_NAME} is solely responsible for all sections.]

<hr>
<h2>SECTION 6 — PROPERTY DESCRIPTION AND LOCATION</h2>
[Geographic location with coordinates (Lat {lat}°, Lng {lng}°), country {country}, province/region {region}, area {area_ha} ha. Land tenure table (Licence ID: {license_id}, Holder: {license_holder}, Expiry: {license_expiry}, Status: {mining_rights}). Encumbrances: {encumbrances}. Protected area status: {protected_area}. Royalty obligations. Access and ownership: {land_ownership}. Include a formal Property Location Table.]

<hr>
<h2>SECTION 7 — ACCESSIBILITY, CLIMATE, LOCAL RESOURCES, INFRASTRUCTURE AND PHYSIOGRAPHY</h2>
[Terrain description at Elevation {elev}m, Slope {slope}°. Road access: {road_access}. Distance to nearest town: {nearest_town}, to port: {dist_port} km. Climate (wet/dry seasons, rainfall, temperature range). Available infrastructure: power ({power_source}), water ({water_source}). Local labour, materials, and services. Topographic relief. Vegetation and land use.]

<hr>
<h2>SECTION 8 — HISTORY</h2>
[Prior ownership and exploration history synthesized from geological database context. Previous companies, government surveys, historical resource estimates and their standards. Prior production (if any). Historical sampling and drilling results. Include a chronological History Table.]

<hr>
<h2>SECTION 9 — GEOLOGICAL SETTING, MINERALIZATION AND DEPOSIT TYPES</h2>
[Regional geology of {region}: tectonic setting, stratigraphy, major formations ({geo_formation}). Local geology: lithology ({rock_types}), host rock ({host_rock}), age ({age_formation}). Deposit model: {deposit_model}. Mineralization style ({mineral_type}), alteration ({alteration}). Structural controls ({struct_controls}). Comparable world-class deposits. Metallogenic province context.]

<hr>
<h2>SECTION 10 — EXPLORATION</h2>
[All exploration programs undertaken: geological mapping at {mapping_scale}, geophysical surveys ({geophys_type}), geochemical surveys ({geochem_grids}). Exploration phases: {expl_phases}. Methods, grids, spacing, anomaly thresholds. Results summary tables. Significant intersections. Discussion of exploration potential.]

<hr>
<h2>SECTION 11 — DRILLING</h2>
[Drill programs: method ({drill_method}), core diameter ({core_diameter}), total metres ({total_metres} m). Drill collar table showing Hole ID, Easting, Northing, Elevation, Depth, Dip, Azimuth, Core Recovery (%). Significant intercepts table: Hole ID, From (m), To (m), Interval (m), Grade. Drill hole location map description. Twin/check holes: {twin_holes}. Core recovery and QA procedures. Generate a realistic drill collar table from available data.]

<hr>
<h2>SECTION 12 — SAMPLE PREPARATION, ANALYSES AND SECURITY</h2>
[Sample collection method: {sampling_method}, sample weight: {sample_weight}. Sample preparation procedure. Laboratory: {lab_name}, accreditation. Analytical method: {assay_method}. QAQC protocol: {qaqc_method} — detail blank, standard (CRM), and duplicate insertion rates, acceptance criteria, and failure rates. Chain of custody: {chain_custody}. Security procedures (sealed bags, shipment tracking). Any laboratory audits. QAQC Results Summary Table.]

<hr>
<h2>SECTION 13 — DATA VERIFICATION</h2>
[QP site visit (date: {site_visit_date}). Database validation procedures: drill log checks, collar re-survey, assay re-checks. Twin hole comparison ({twin_holes} holes). Third-party audits by {db_auditor}. Any discrepancies found and resolved. Statement of data adequacy for resource estimation.]

<hr>
<h2>SECTION 14 — MINERAL PROCESSING AND METALLURGICAL TESTING</h2>
[Metallurgical test programme: {met_test_type}. Sample type and representativeness. Process selection rationale: {proc_method}. Key metallurgical parameters table: Head grade, Recovery {recovery_rate}%, Concentrate grade, Mass pull. Reagent consumption. Tailings characteristics. Scale-up factors. Any deleterious elements. Recommendation for further testwork.]

<hr>
<h2>SECTION 15 — MINERAL RESOURCE ESTIMATES</h2>
[Resource estimation compliant with CIM Definition Standards (2014). Classification: {resource_class}. Estimation methodology: {est_method}, block model: {block_model}. Cut-off grade: {cutoff} {grade_unit}. Bulk density: {bulk_density} t/m³. Classification criteria: {class_criteria}.
<table><tr><th>Category</th><th>Tonnes (Mt)</th><th>Grade ({grade_unit})</th><th>Contained Metal</th></tr>
[Generate a realistic resource table with Measured / Indicated / Inferred rows; use {tonnage} t and {grade} {grade_unit} as basis for the total Inferred/Indicated figure. Calculate contained metal = tonnage × grade.]
</table>
Reasonable prospects for eventual economic extraction statement. Key assumptions and limitations. Comparison with previous estimates.]

<hr>
<h2>SECTION 16 — MINERAL RESERVE ESTIMATES</h2>
[Reserve estimation compliant with CIM Definition Standards (2014). Classification: {reserve_class if reserve_class else "Reserves not yet declared — project is at Resource stage"}. Conversion from Mineral Resource: dilution {dilution}%, ore loss {ore_loss}%.
<table><tr><th>Category</th><th>Tonnes (Mt)</th><th>Grade ({grade_unit})</th><th>Contained Metal</th></tr>
[Generate Proven / Probable rows using {reserve_tonnage} t and {reserve_grade} {grade_unit} as basis. If reserves = 0, state clearly and explain the development pathway required.]
</table>
Modifying factors applied: mining recovery, dilution, cut-off grade. Geotechnical and hydrogeological assumptions.]

<hr>
<h2>SECTION 17 — MINING METHODS</h2>
[Selected method: {mining_method}. Rationale for method selection. Mine design parameters: strip ratio {strip_ratio}:1, bench height, slope angles. Production schedule: {prod_rate_tpd} t/day, {mine_life} year mine life. Geotechnical parameters. Mine sequencing and pushback design. Equipment selection. Dilution and recovery assumptions. Mine layout description.]

<hr>
<h2>SECTION 18 — RECOVERY METHODS</h2>
[Processing plant design: {proc_method}. Throughput: {prod_rate_tpd} t/day. Metallurgical recovery: {recovery_rate}%. Processing flowsheet description. Reagent types and consumption rates. Tailings management facility (TMF) design and location. Water balance. Power consumption. Product specification (dore bar / concentrate). Plant layout.]

<hr>
<h2>SECTION 19 — PROJECT INFRASTRUCTURE</h2>
[Power supply: {power_source}, installed capacity required. Water supply: {water_source}, {water_usage} m³/day. Roads: {road_access}, upgrade requirements. Accommodation camp capacity. Fuel storage. Communications. Tailings facility design. Site drainage. Environmental controls. Distance to port: {dist_port} km. Infrastructure capital cost breakdown.]

<hr>
<h2>SECTION 20 — MARKET STUDIES AND CONTRACTS</h2>
[Commodity market analysis: {mineral.upper()} price assumptions USD {metal_price:,.2f}. Long-term price outlook. Demand/supply fundamentals. Offtake agreement status: {offtake}. Smelter/refinery terms: {smelter_terms}. Treatment and refining charges (TC/RC). Marketing strategy. Price sensitivity analysis table. Comparable market transactions.]

<hr>
<h2>SECTION 21 — ENVIRONMENTAL STUDIES, PERMITTING AND SOCIAL OR COMMUNITY IMPACT</h2>
[ESIA status: {esia_status}. Environmental baseline data collected. Key environmental risks: sensitivity {env_sensitivity}. ASM presence: {asm_presence} ({asm_workers} estimated artisanal workers). Water usage: {water_usage} m³/day. Permits obtained: {permits}. Permits outstanding. Community engagement programme: {social_eng}. Mine closure and rehabilitation plan: {rehab_plan}. Bonding requirements. Indigenous/community land rights.]

<hr>
<h2>SECTION 22 — CAPITAL AND OPERATING COSTS</h2>
[
<table><tr><th>CAPEX Component</th><th>USD (000s)</th></tr>
[Generate realistic capex breakdown: Pre-production mining, Process plant, Infrastructure, Indirect costs, Owner's costs, Contingency (15%), working capital — summing to {capex:,.0f}]
</table>
<table><tr><th>OPEX Component</th><th>USD/t milled</th></tr>
[Generate: Mining, Processing, G&A, Royalty — summing to {opex_per_t:.2f}]
</table>
Basis of cost estimates: Class {5 if capex == 0 else 3} estimate (±25%). Key assumptions.]

<hr>
<h2>SECTION 23 — ECONOMIC ANALYSIS</h2>
[Discounted Cash Flow (DCF) model at {discount_rate}% discount rate.
<table><tr><th>Parameter</th><th>Value</th></tr>
<tr><td>Pre-tax NPV ({discount_rate}%)</td><td>USD {npv:,.0f}</td></tr>
<tr><td>Pre-tax IRR</td><td>{irr}%</td></tr>
<tr><td>Payback Period</td><td>{payback_yr} years</td></tr>
<tr><td>Mine Life</td><td>{mine_life} years</td></tr>
<tr><td>Metal Price Assumption</td><td>USD {metal_price:,.2f}</td></tr>
<tr><td>Total CAPEX</td><td>USD {capex:,.0f}</td></tr>
<tr><td>OPEX/tonne</td><td>USD {opex_per_t:,.2f}</td></tr>
</table>
Sensitivity analysis table: NPV and IRR sensitivity to ±10%, ±20% changes in metal price, CAPEX, and operating cost. Annual cash flow schedule summary. Tax regime assumptions for {country}. Royalty structure.]

<hr>
<h2>SECTION 24 — ADJACENT PROPERTIES</h2>
[Information on neighbouring mineral claims and deposits within 50 km: {adjacent_props if adjacent_props else "Synthesize from regional geological context of "+region+", "+country}. Comparable deposits. Regional exploration results. Caution that results on adjacent properties are not necessarily indicative of results on the subject property.]

<hr>
<h2>SECTION 25 — OTHER RELEVANT DATA AND INFORMATION</h2>
[{other_data if other_data else "Any additional geochemical, geophysical, or technical data relevant to the evaluation of the property that has not been covered in the preceding sections. Remote sensing analysis: Elevation "+str(elev)+"m, SAR backscatter "+str(radar)+" dB, slope "+str(slope)+"°. Spectral indices and their geological interpretation."}]

<hr>
<h2>SECTION 26 — INTERPRETATION AND CONCLUSIONS</h2>
[Summary of key geological findings. Assessment of deposit potential. Project development status and classification. Comparison with analogous deposits. Key risks and uncertainties. Confidence level of resource estimate. Overall project viability assessment.]

<hr>
<h2>SECTION 27 — RECOMMENDATIONS</h2>
[
<table><tr><th>Phase</th><th>Activity</th><th>Estimated Cost (USD)</th><th>Timeline</th></tr>
[Generate Phase 1–3 recommendations: e.g., Phase 1 — Infill drilling program; Phase 2 — Prefeasibility study; Phase 3 — Bankable feasibility study. With realistic costs and timelines for {region}.]
</table>
Recommended total budget for next work programme. Priority ranking of recommendations. Conditions for advancing to construction decision.]

<hr>
<h2>SECTION 28 — REFERENCES</h2>
[Formal bibliography: geological survey reports, academic papers, previous company technical reports, NI 43-101 guidelines (CSA Staff Notice 43-307), CIM Definition Standards 2014, CIM Best Practice Guidelines. List minimum 8–10 references in proper citation format.]

<hr>
<h2>SECTION 29 — DATE AND SIGNATURE PAGE</h2>
<p>This Technical Report on the <b>{property_name}</b> has been prepared in accordance with National Instrument 43-101 — <i>Standards of Disclosure for Mineral Projects</i> and Form 43-101F1.</p>
<p><b>Effective Date of Technical Report:</b> {effective_date}</p>
<p><b>Report Date:</b> {report_date}</p>
<p>&nbsp;</p>
<p>Signed: ___________________________</p>
<p><b>{QP_NAME}</b><br>{QP_TITLE}<br>{QP_ORGANIZATION}<br>{QP_EMAIL}</p>

<hr>
<h2>CERTIFICATE OF QUALIFIED PERSON</h2>
<p>I, <b>{QP_NAME}</b>, as an author of this technical report titled <i>"Technical Report on the {property_name}, {region}, {country}"</i>, do hereby certify that:</p>
<ol>
<li>I am currently the {QP_TITLE} of {QP_ORGANIZATION}.</li>
<li>This technical report was prepared in connection with a mineral project in which I am involved.</li>
<li>I graduated with a degree in Earth Sciences / Geoscience and have practiced my profession continuously since graduation.</li>
<li>I have read National Instrument 43-101 and Form 43-101F1, and this technical report has been prepared in compliance therewith.</li>
<li>I have visited the {property_name} property{(" on "+site_visit_date) if site_visit_date else ""}.</li>
<li>I am responsible for all sections of this technical report.</li>
<li>As of the date of this certificate, to the best of my knowledge, information, and belief, the technical report contains all scientific and technical information that is required to be disclosed to make the technical report not misleading.</li>
</ol>
<p><b>Date:</b> {report_date}</p>
<p>Signed: ___________________________</p>
<p><b>{QP_NAME}</b><br>{QP_TITLE}<br>{QP_ORGANIZATION}</p>
"""

    try:
        report_html = _call_ai(prompt)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500

    return jsonify({
        "status":          "success",
        "standard":        "NI 43-101 Form 43-101F1",
        "qualified_person": QP_NAME,
        "organization":    QP_ORGANIZATION,
        "report_date":     report_date,
        "effective_date":  effective_date,
        "property":        property_name,
        "location":        {"lat": lat, "lng": lng, "region": region, "country": country},
        "ni43101_html":    report_html,
        "metadata": {
            "mineral":         mineral,
            "resource_class":  resource_class,
            "tonnage":         tonnage,
            "grade":           grade,
            "grade_unit":      grade_unit,
            "npv_usd":         npv,
            "irr_pct":         irr,
            "capex_usd":       capex,
        },
    })
