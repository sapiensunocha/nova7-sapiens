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
import urllib.parse

load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

SUPABASE_URL = os.getenv('SUPABASE_URL')
SUPABASE_KEY = os.getenv('SUPABASE_SERVICE_ROLE_KEY')
GROQ_API_KEY = os.getenv('GROK_API_KEY_2') or os.getenv('GROQ_API_KEY')
RAPIDAPI_KEY = "9a06e2e65emsh7dbdeb7e7f6e6afp140d6ajsn5c693dbe3e4b"

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
app = Flask(__name__)
CORS(app)

# --- EARTH ENGINE INITIALIZATION ---
try:
    ee_credentials_json_string = os.getenv('EE_CREDENTIALS')
    if ee_credentials_json_string:
        clean_json_string = ee_credentials_json_string.strip().strip('"')
        creds = ee.ServiceAccountCredentials(email=json.loads(clean_json_string)["client_email"], key_data=json.loads(clean_json_string)["private_key"])
        ee.Initialize(creds, project=json.loads(clean_json_string)["project_id"])
        logging.info("✅ Earth Engine Initialized Successfully")
except Exception as e:
    logging.critical(f"❌ Failed to initialize Earth Engine: {e}")

# --- ENHANCED ECO DATA (TREES & OUTDOOR TEMP) ---
def get_live_eco_data(lat, lng):
    try:
        point = ee.Geometry.Point([lng, lat])
        aoi = point.buffer(2000).bounds() 
        
        dem = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        slope = ee.Terrain.slope(dem)
        
        s1 = ee.ImageCollection("COPERNICUS/S1_GRD").filterBounds(aoi).select('VV').median().clip(aoi)
        s2 = ee.ImageCollection('COPERNICUS/S2_SR').filterBounds(aoi).filterDate('2023-01-01', '2023-12-31').median().clip(aoi)
        ndvi = s2.normalizedDifference(['B8', 'B4']).rename('ndvi')
        
        lst = ee.ImageCollection('MODIS/061/MOD11A1').filterBounds(aoi).filterDate('2023-01-01', '2023-12-31').select('LST_Day_1km').median().clip(aoi)
        lst_celsius = lst.multiply(0.02).subtract(273.15).rename('temperature_c')
        
        combined = ee.Image.cat([dem.rename("elevation"), slope.rename("slope"), s1.rename("radar"), ndvi, lst_celsius])
        stats = combined.reduceRegion(reducer=ee.Reducer.mean(), geometry=aoi, scale=30, maxPixels=1e9).getInfo()
        
        return stats
    except Exception as e:
        logging.error(f"EE Fetch Error: {e}")
        return {"elevation": 0, "slope": 0, "radar": 0, "ndvi": 0.45, "temperature_c": 22.5}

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

# --- REAL PROPERTY ENGINE (ZILLOW / RAPIDAPI) ---
def fetch_real_zillow_data(lat, lng):
    """
    Calls the RapidAPI Real Estate API to find active listings in the area.
    Creates a bounding box around the coordinates to pass to the Zillow search URL.
    """
    properties = []
    
    try:
        # Create a tiny bounding box around the click (approx 5 miles)
        offset = 0.05
        north = lat + offset
        south = lat - offset
        east = lng + offset
        west = lng - offset

        # Construct the Zillow Search JSON string
        search_query_state = {
            "isMapVisible": True,
            "mapBounds": {
                "north": north, "south": south,
                "east": east, "west": west
            },
            "filterState": {
                "sort": {"value": "globalrelevanceex"},
                "isLotLand": {"value": True}  # ONLY LOOK FOR LAND
            },
            "isListVisible": True
        }
        
        # Encode it for the URL
        encoded_query = urllib.parse.quote(json.dumps(search_query_state))
        zillow_url = f"https://www.zillow.com/homes/?searchQueryState={encoded_query}"
        
        url = "https://real-estate101.p.rapidapi.com/api/search/byurl"
        querystring = {"url": zillow_url, "page": "1"}
        
        headers = {
            "x-rapidapi-host": "real-estate101.p.rapidapi.com",
            "x-rapidapi-key": RAPIDAPI_KEY,
            "Content-Type": "application/json"
        }

        response = requests.get(url, headers=headers, params=querystring)
        
        if response.status_code == 200:
            data = response.json()
            results = data.get('searchResults', {}).get('listResults', [])
            
            for prop in results:
                # Extract real data from Zillow
                zpid = prop.get('zpid', 'Unknown')
                price = prop.get('price', '$Unknown')
                acreage = prop.get('lotAreaValue', 0)
                prop_lat = prop.get('latLong', {}).get('latitude')
                prop_lng = prop.get('latLong', {}).get('longitude')
                
                if not prop_lat or not prop_lng:
                    continue
                    
                carbon_capacity = acreage * 150 if isinstance(acreage, (int, float)) else 0

                properties.append({
                    "id": f"ZPID-{zpid}",
                    "coordinates": {"lat": prop_lat, "lng": prop_lng},
                    "first_level_features": {
                        "acreage": acreage,
                        "status": "On Market (Live MLS)",
                        "price_estimate": str(price),
                        "type": "Land / Lot"
                    },
                    "second_level_features": {
                        "last_sale_year": "Zillow Active",
                        "likelihood_to_sell": "ACTIVE LISTING",
                        "est_carbon_tco2e": round(carbon_capacity, 2),
                        "buffer_repair_cost": "Requires Deep Scan",
                        "remediation_cost": "Requires Deep Scan"
                    }
                })
                
    except Exception as e:
        logging.error(f"RapidAPI Error: {e}")
        
    return properties

# --- ENDPOINTS ---

@app.route('/api/property_intelligence', methods=['POST'])
def property_intelligence():
    """
    Endpoint: Feeds the UI map with real Zillow properties based on coordinates.
    """
    data = request.get_json()
    lat = float(data.get("lat"))
    lng = float(data.get("lng"))
    
    properties = fetch_real_zillow_data(lat, lng)
    
    return jsonify({
        "status": "success",
        "center": {"lat": lat, "lng": lng},
        "total_identified": len(properties),
        "properties": properties
    }), 200

@app.route('/api/generate_carbon_report', methods=['POST'])
def generate_carbon_report():
    data = request.get_json()
    lat = float(data.get("lat"))
    lng = float(data.get("lng"))
    project_type = data.get("project_type", "Afforestation/Reforestation (ARR)")
    target_standard = data.get("standard", "Verra / VCS")
    area_ha = data.get("area", "150") 
    
    region, country, eco_matrix_data = fetch_regional_context(lat, lng)
    terrain_data = get_live_eco_data(lat, lng)
    
    prompt = f"""
    You are the Chief Intelligence Officer of Xeltis. 
    Write an exhaustive, institutional-grade "Strategic Land Acquisition & Carbon Feasibility Report".
    
    TARGET AREA: {area_ha} Acres
    COORDINATES: Lat {lat}, Lng {lng}
    OSM API REGION: {region}, {country}. 
    
    LIVE SATELLITE TELEMETRY: 
    - Elevation: {terrain_data.get('elevation')}m
    - Outdoor Temperature (LST): {terrain_data.get('temperature_c')} °C
    - Tree Health (NDVI): {terrain_data.get('ndvi')}
    - Radar (Biomass proxy): {terrain_data.get('radar')} dB
    
    INTELLIGENCE DIRECTIVES TO INCLUDE:
    1. Cost-Benefit Analysis of retaining forest vs. repairing farmland buffers.
    2. Environmental anomalies and waste pollution considerations (UCSD models/Wastewater).
    3. Climate resilience based on MERRA-2 outdoor temperature sets.
    
    OUTPUT FORMAT INSTRUCTIONS (STRICT):
    Return a detailed Markdown report using HTML elements for styling (<h3>, <h4>, <b>, <ul>, <table>, <th>, <td>, <tr>). Do NOT use Markdown code blocks (```). ALL TEXT MUST BE IN ENGLISH.
    CRITICAL RULE: You MUST use EXACTLY THREE <hr> tags to divide the text into 4 UI blocks.
    
    STRUCTURE EXACTLY LIKE THIS:
    <h3>1. Geospatial & Real Estate Market Context</h3>
    [HTML Table...]
    <h3>2. Ecological Cost-Benefit (Forest Preservation vs. Buffer Repair)</h3>
    <p>[Text...]</p>
    <hr>
    <h3>3. Tree Evaluation & Biomass Telemetry</h3>
    [HTML Table incorporating the NDVI and LST data...]
    <h3>4. Brownfield, Superfund & Waste Anomalies</h3>
    [HTML Table...]
    <hr>
    <h3>5. Climate Modeling & Outdoor Temperature (MERRA-2 Synthesis)</h3>
    [HTML Table...]
    <h3>6. Acquisition Prediction & "Likelihood to Sell" Logic</h3>
    <p>[Text explaining the 1980 tax record acquisition strategy...]</p>
    <hr>
    <h3>7. Financial & Carbon Credit Yield (Verra / VCS)</h3>
    [HTML Table...]
    <h3>8. Insurance & Broker Risk Metrics</h3>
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
        "charts": {
            "carbon_curve": [{"year": 1, "annual_tco2e": 1500, "cumulative_tco2e": 1500}, {"year": 5, "annual_tco2e": 3200, "cumulative_tco2e": 17500}], 
            "eco_proxies": {
                "metrics": ["NDVI (Trees)", "LST (Temp °C)", "Carbon Cap."],
                "site_value": [terrain_data.get('ndvi', 0.5), terrain_data.get('temperature_c', 22), 85],
                "target_restored": [0.85, 20, 200]
            }
        }
    })

@app.route('/api/generate_indoor_report', methods=['POST'])
def generate_indoor_report():
    data = request.get_json()
    lat = float(data.get("lat"))
    lng = float(data.get("lng"))
    
    region, country, _ = fetch_regional_context(lat, lng)
    current_time = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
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
            {{ "id": "SN-L04", "loc": "Pharma Cleanroom (ISO 5)", "time": "{current_time}", "temp": "4.2°C", "setpoint": "4.0°C", "hum": "35%", "quality": "99.9%", "status": "NOMINAL" }}
        ],
        "standards": [
            {{ "name": "ASHRAE 90.1 / 55 Guidelines", "status": "VERIFIED" }},
            {{ "name": "ISO 14644 (Cleanroom Standards)", "status": "VERIFIED" }},
            {{ "name": "ISO 50001 (Energy Management)", "status": "VERIFIED" }}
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