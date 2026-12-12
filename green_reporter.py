import os
import json
import random
import logging
import requests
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

def fetch_location_context(lat, lng):
    try:
        url = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lng}"
        headers = {'User-Agent': 'Mozilla/5.0 XeltisAI/2.0'}
        response = requests.get(url, headers=headers, timeout=5)
        if response.status_code == 200:
            res = response.json()
            address = res.get('address', {})
            return address.get('state', address.get('city', 'Unknown')), address.get('country', 'Unknown')
        return "Unknown", "Unknown"
    except:
        return "Unknown", "Unknown"

@app.route('/api/generate_green_report', methods=['POST'])
def generate_green_report():
    data = request.get_json() or {}
    lat = float(data.get("lat") or 0)
    lng = float(data.get("lng") or data.get("lon") or 0)
    scan_type = data.get("scan_type", "agriculture") # 'agriculture' or 'ewaste'
    
    region, country = fetch_location_context(lat, lng)
    
    # Generate realistic dummy metrics based on the scan type
    if scan_type == "agriculture":
        title = "Precision Agriculture & Food Security Analysis"
        metrics = {"NDVI (Crop Health)": random.uniform(0.3, 0.8), "Soil Moisture (NDWI)": random.uniform(0.1, 0.6), "Drought Risk Index": random.uniform(10, 40)}
    else:
        title = "Urban E-Waste & Soil Toxicity Assessment"
        metrics = {"Heavy Metal Leaching Index": random.uniform(0.5, 0.9), "Thermal Urban Island": f"+{random.uniform(2.0, 5.0):.1f}°C", "Water Contamination Risk": random.uniform(60, 95)}

    prompt = f"""
    You are the Chief Environmental & Agricultural AI of Xeltis. Write a highly advanced "Green Digital Innovation Report" ENTIRELY IN ENGLISH.
    
    SCAN TYPE: {scan_type.upper()} ({title})
    LOCATION: Lat {lat}, Lng {lng} (Region: {region}, {country}. If Unknown, deduce from coordinates).
    
    OUTPUT FORMAT (STRICT):
    Return a detailed Markdown report using HTML elements (<h3>, <p>, <ul>, <table>, <th>, <td>, <tr>). No markdown code blocks (```). Use EXACTLY THREE <hr> tags to divide into 4 blocks.
    
    STRUCTURE:
    <h3>1. Executive Summary & Policy Impact</h3>
    <p>[Write 4 advanced sentences explaining the AI analysis for this exact location. For agriculture: focus on food security and crop yield. For e-waste: focus on heavy metal toxicity and circular economy.]</p>
    
    <hr>
    
    <h3>2. Earth Observation Data Matrix</h3>
    [Create an HTML <table> with headers "Sensor/Source", "Measured Parameter", "Value". Include Sentinel-2 (Multispectral), Sentinel-1 (Radar SAR), and Thermal Infrared data.]
    
    <h3>3. Key Risk Factors & Anomalies</h3>
    <ul>
        <li><b>[Factor 1]:</b> [Explanation]</li>
        <li><b>[Factor 2]:</b> [Explanation]</li>
        <li><b>[Factor 3]:</b> [Explanation]</li>
    </ul>
    
    <hr>
    
    <h3>4. Actionable Mitigation Strategy</h3>
    <p>[Detail the exact steps local governments or farmers/agencies should take based on the AI findings. Mention 'Smart Africa' digital integration goals.]</p>
    
    <hr>
    
    <h3>5. Sustainable Development Goals (SDGs) Alignment</h3>
    [Create an HTML <table> detailing how this specific site remediation or agricultural boost aligns with UN SDGs (e.g., Zero Hunger, Good Health, Sustainable Cities).]
    """

    try:
        client = Groq(api_key=GROQ_API_KEY)
        response = client.chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="qwen/qwen3.8-27b",
            temperature=0.3,
        )
        report_markdown = response.choices[0].message.content
    except Exception as e:
        return jsonify({"error": f"AI Generation Failed: {e}"}), 500

    return jsonify({
        "status": "success",
        "title": title,
        "green_markdown": report_markdown,
        "charts": {"metrics": metrics}
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5004)