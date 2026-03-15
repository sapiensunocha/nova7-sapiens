import os
import json
import time
import logging
import requests
import random
import re
from flask import Flask, request, jsonify
from flask_cors import CORS
from supabase import create_client, Client
import ee
from dotenv import load_dotenv
from groq import Groq

# 1. INIT ENV & LOGGING
load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

SUPABASE_URL = os.getenv('SUPABASE_URL')
SUPABASE_KEY = os.getenv('SUPABASE_SERVICE_ROLE_KEY')
GROQ_API_KEY = os.getenv('GROK_API_KEY_2') or os.getenv('GROQ_API_KEY')

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
app = Flask(__name__)
CORS(app)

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
def get_live_terrain_data(lat, lng):
    try:
        point = ee.Geometry.Point([lng, lat])
        aoi = point.buffer(2000).bounds()
        dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        slope = ee.Terrain.slope(dem)
        s1 = ee.ImageCollection("COPERNICUS/S1_GRD").filterBounds(aoi).select('VV').median().clip(aoi)
        return ee.Image.cat([dem.rename("elevation"), slope.rename("slope"), s1.rename("radar")]).reduceRegion(reducer=ee.Reducer.mean(), geometry=aoi, scale=30, maxPixels=1e9).getInfo()
    except Exception:
        return {"elevation": 0, "slope": 0, "radar": 0}

# 4. SURGICAL DATABASE PULL FOR JORC
def fetch_historical_jorc_data(lat, lng, mineral):
    try:
        url = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lng}"
        res = requests.get(url, headers={'User-Agent': 'Xeltis-JORC/1.0'}, timeout=5).json()
        region = res.get('address', {}).get('state', '').replace("Province", "").strip()
        country = res.get('address', {}).get('country', 'Democratic Republic of the Congo')
        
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
    data = request.get_json()
    lat = float(data.get("lat"))
    lng = float(data.get("lng"))
    target_mineral = data.get("mineral", "gold")
    
    region, country, geo_matrix_data = fetch_historical_jorc_data(lat, lng, target_mineral)
    terrain_data = get_live_terrain_data(lat, lng)
    chart_data = generate_grade_tonnage_curve(target_mineral)
    geochem_data = generate_geochem_proxies(target_mineral)
    
    prompt = f"""
    You are the Chief AI Geologist of Xeltis. 
    Write an exhaustive, highly advanced "AI Exploration Target Report – Pre-JORC Stage" ENTIRELY IN ENGLISH.
    
    TARGET MINERAL: {target_mineral.upper()}
    COORDINATES: Lat {lat}, Lng {lng}
    REGION: {region}, {country}
    
    TERRAIN SATELLITE DATA:
    Elevation: {terrain_data.get('elevation')}m, Slope: {terrain_data.get('slope')} deg, Radar: {terrain_data.get('radar')} dB
    
    DATABASE CONTEXT:
    {geo_matrix_data}
    
    OUTPUT FORMAT INSTRUCTIONS (STRICT):
    Return a detailed Markdown report using HTML elements for styling (<h3>, <h4>, <b>, <ul>, <table>, <th>, <td>, <tr>). Do NOT use Markdown code blocks (```). ALL TEXT MUST BE IN ENGLISH.
    
    CRITICAL RULE: You MUST use EXACTLY THREE <hr> tags to divide the text into 4 blocks.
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
    [Create an HTML <table> with headers "Source", "Year", "Data Type", "Coverage". Synthesize realistic citations like "Geological Survey of Congo", "Academic Paper", "Exploration Company Report".]

    <hr>
    
    <h3>5. Expected Regional and Local Geology</h3>
    <p>[Detail the exact expected formation, e.g., Kibaran belt, greenstone, and stratigraphy].</p>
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
    """

    try:
        if GROQ_API_KEY:
            client = Groq(api_key=GROQ_API_KEY)
            response = client.chat.completions.create(
                messages=[{"role": "system", "content": prompt}],
                model="llama-3.3-70b-versatile",
                temperature=0.3,
            )
            report_markdown = response.choices[0].message.content
        else:
            raise Exception("No Groq API Key found.")
    except Exception as e:
        logging.warning(f"⚠️ Groq Failed ({e}). Falling back to Local Ollama...")
        try:
            res = requests.post('http://localhost:11434/api/generate', json={"model": "llama3", "prompt": prompt, "stream": False}, timeout=600) 
            report_markdown = res.json()['response']
        except Exception as ollama_e:
            return jsonify({"error": f"AI Generation Failed: {ollama_e}"}), 500

    return jsonify({
        "status": "success",
        "jorc_markdown": report_markdown,
        "charts": {
            "grade_tonnage_curve": chart_data,
            "geochem_proxies": geochem_data
        }
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5002)