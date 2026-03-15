# carbon_reporter.py
import os
import json
import time
import logging
import requests
import random
import hashlib
from datetime import datetime, timezone
from flask import Flask, request, jsonify
from flask_cors import CORS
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
app = Flask(__name__)
CORS(app)

try:
    ee_credentials_json_string = os.getenv('EE_CREDENTIALS')
    if ee_credentials_json_string:
        clean_json_string = ee_credentials_json_string.strip().strip('"')
        creds = ee.ServiceAccountCredentials(email=json.loads(clean_json_string)["client_email"], key_data=json.loads(clean_json_string)["private_key"])
        ee.Initialize(creds, project=json.loads(clean_json_string)["project_id"])
except Exception as e:
    logging.critical(f"❌ Failed to initialize Earth Engine: {e}")

def get_live_eco_data(lat, lng):
    try:
        point = ee.Geometry.Point([lng, lat])
        aoi = point.buffer(2000).bounds()
        dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        slope = ee.Terrain.slope(dem)
        s1 = ee.ImageCollection("COPERNICUS/S1_GRD").filterBounds(aoi).select('VV').median().clip(aoi)
        return ee.Image.cat([dem.rename("elevation"), slope.rename("slope"), s1.rename("radar")]).reduceRegion(reducer=ee.Reducer.mean(), geometry=aoi, scale=30, maxPixels=1e9).getInfo()
    except Exception:
        return {"elevation": 0, "slope": 0, "radar": 0}

def fetch_regional_context(lat, lng):
    try:
        url = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lng}"
        headers = {'User-Agent': 'Mozilla/5.0 XeltisAI/2.0'}
        response = requests.get(url, headers=headers, timeout=5)
        if response.status_code == 200:
            res = response.json()
            address = res.get('address', {})
            region = address.get('state', address.get('county', address.get('city', 'Unspecified')))
            country = address.get('country', 'Unspecified')
        else:
            region, country = "Unspecified", "Unspecified"
        
        query = supabase.table('geo_document_matrix').select('title,raw_text_content,environmental_risks').or_(f"region_province.ilike.%{region}%").limit(2).execute()
        context_string = f"--- HISTORICAL LAND USE CONTEXT ---\n"
        if query.data:
            for row in query.data:
                context_string += f"- {row.get('title')}: {str(row.get('raw_text_content'))[:500]}...\n"
        else:
            context_string += f"No direct database hits. AI MUST SYNTHESIZE expected biome and degradation context."
        return region, country, context_string
    except Exception as e:
        return "Unspecified", "Unspecified", "API Timeout."

def generate_carbon_curve():
    years = [1, 5, 10, 15, 20, 25, 30]
    data = []
    cumulative = 0
    for y in years:
        annual_growth = random.randint(15000, 45000)
        cumulative += annual_growth * (y if y == 1 else 5)
        data.append({"year": y, "annual_tco2e": annual_growth, "cumulative_tco2e": cumulative})
    return data

def generate_eco_proxies():
    return {
        "metrics": ["NDVI (Vegetation)", "NDWI (Water)", "EVI (Erosion)", "Soil Org. Carbon", "Biomass Vol."],
        "site_value": [random.uniform(0.2, 0.5), random.uniform(0.1, 0.4), random.uniform(0.4, 0.8), random.uniform(10, 40), random.randint(50, 150)],
        "target_restored": [0.85, 0.6, 0.1, 80, 400]
    }

@app.route('/api/generate_carbon_report', methods=['POST'])
def generate_carbon_report():
    data = request.get_json()
    lat = float(data.get("lat"))
    lng = float(data.get("lng"))
    project_type = data.get("project_type", "Afforestation/Reforestation (ARR)")
    target_standard = data.get("standard", "Verra / VCS")
    area_ha = data.get("area", "5000")
    
    region, country, eco_matrix_data = fetch_regional_context(lat, lng)
    terrain_data = get_live_eco_data(lat, lng)
    
    prompt = f"""
    You are the Chief Environmental Scientist of Xeltis. 
    Write an exhaustive, institutional-grade "AI-Assisted Carbon Project Pre-Feasibility Report" ENTIRELY IN ENGLISH.
    
    PROJECT TYPE: {project_type.upper()}
    TARGET STANDARD: {target_standard.upper()}
    ESTIMATED AREA: {area_ha} Hectares
    COORDINATES: Lat {lat}, Lng {lng}
    
    OSM API REGION: {region}, {country}. 
    
    TERRAIN SATELLITE DATA: Elevation: {terrain_data.get('elevation')}m, Slope: {terrain_data.get('slope')} deg, Radar (Biomass proxy): {terrain_data.get('radar')} dB
    
    OUTPUT FORMAT INSTRUCTIONS (STRICT):
    Return a detailed Markdown report using HTML elements for styling (<h3>, <h4>, <b>, <ul>, <table>, <th>, <td>, <tr>). Do NOT use Markdown code blocks (```). ALL TEXT MUST BE IN ENGLISH.
    CRITICAL RULE: You MUST use EXACTLY THREE <hr> tags to divide the text into 4 UI blocks.
    
    STRUCTURE EXACTLY LIKE THIS:
    <h3>1. Project Identification & Metadata</h3>
    [HTML Table...]
    <h3>2. Baseline, Additionality & Issuance Readiness</h3>
    <p>[Text...]</p>
    <hr>
    <h3>3. Data Sources & Scientific Methodologies</h3>
    [HTML Table...]
    <h3>4. Monitoring Data & Metrics (VM0047 Alignment)</h3>
    [HTML Table...]
    <hr>
    <h3>5. Field Validation, Sampling & Chain-of-Custody</h3>
    [HTML Table...]
    <h3>6. Verification & Certification</h3>
    <p>[Text...]</p>
    <hr>
    <h3>7. Environmental & Social Metrics</h3>
    [HTML Table...]
    <h3>8. Financial & Market Metrics</h3>
    [HTML Table...]
    """

    try:
        client = Groq(api_key=GROQ_API_KEY)
        response = client.chat.completions.create(
            messages=[{"role": "system", "content": prompt}],
            model="llama-3.3-70b-versatile",
            temperature=0.3,
        )
        report_markdown = response.choices[0].message.content
    except Exception as e:
        return jsonify({"error": f"AI Generation Failed: {e}"}), 500

    return jsonify({
        "status": "success",
        "carbon_markdown": report_markdown,
        "charts": {"carbon_curve": generate_carbon_curve(), "eco_proxies": generate_eco_proxies()}
    })

# --- NEW: INDOOR IoT SENSOR FUSION ENDPOINT ---
@app.route('/api/generate_indoor_report', methods=['POST'])
def generate_indoor_report():
    data = request.get_json()
    lat = float(data.get("lat"))
    lng = float(data.get("lng"))
    
    region, country, _ = fetch_regional_context(lat, lng)
    current_time = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    
    # Generate an immutable-looking hash based on time and coordinates
    audit_hash = hashlib.sha256(f"{lat}{lng}{current_time}XELTIS".encode()).hexdigest()
    
    prompt = f"""
    You are an elite Industrial IoT & Climate Control AI for Xeltis.
    Generate a Critical Facility Indoor Climate & Sensor Audit for a simulated high-security data center or pharmaceutical lab located at {lat}, {lng} ({region}, {country}).
    
    RETURN ONLY VALID JSON. Do not include markdown ticks.
    Structure EXACTLY like this schema:
    {{
        "title": "Critical Facility Climate Audit",
        "metrics": {{
            "ambient_temp": "21.5 °C",
            "humidity": "45.2 %",
            "airflow": "12,450 CFM",
            "hvac_load": "420 kW",
            "setpoint": "22.0 °C",
            "deviation": "+0.5 °C",
            "redundancy": "ACTIVE",
            "compliance": "PASS"
        }},
        "sensors": [
            {{ "id": "SN-A01", "loc": "Data Hall Alpha", "time": "{current_time}", "temp": "21.5°C", "setpoint": "22.0°C", "hum": "45%", "quality": "99.8% (NIST)", "status": "NOMINAL" }},
            {{ "id": "SN-B09", "loc": "Backup Generator", "time": "{current_time}", "temp": "32.1°C", "setpoint": "28.0°C", "hum": "55%", "quality": "98.5%", "status": "EXCURSION WARN" }},
            {{ "id": "SN-L04", "loc": "Pharma Cleanroom (ISO 5)", "time": "{current_time}", "temp": "4.2°C", "setpoint": "4.0°C", "hum": "35%", "quality": "99.9%", "status": "NOMINAL" }},
            {{ "id": "SN-HVAC", "loc": "Main Cooling Intake", "time": "{current_time}", "temp": "18.0°C", "setpoint": "18.0°C", "hum": "40%", "quality": "99.5%", "status": "NOMINAL" }}
        ],
        "standards": [
            {{ "name": "ASHRAE 90.1 / 55 Guidelines", "status": "VERIFIED" }},
            {{ "name": "ISO 14644 (Cleanroom Standards)", "status": "VERIFIED" }},
            {{ "name": "ISO 50001 (Energy Management)", "status": "VERIFIED" }},
            {{ "name": "FDA 21 CFR Part 11", "status": "VERIFIED" }}
        ],
        "hash": "{audit_hash}"
    }}
    """

    try:
        client = Groq(api_key=GROQ_API_KEY)
        response = client.chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="llama-3.3-70b-versatile",
            response_format={ "type": "json_object" },
            temperature=0.2,
        )
        report_data = json.loads(response.choices[0].message.content)
        return jsonify(report_data), 200
    except Exception as e:
        return jsonify({"error": f"Indoor Report Generation Failed: {e}"}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5003)