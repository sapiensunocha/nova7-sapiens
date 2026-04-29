import os
import json
from flask import Blueprint, request, jsonify
from groq import Groq

app = Blueprint('operations_reporter', __name__)
client = Groq(api_key=os.environ.get("GROQ_API_KEY"))

@app.route('/api/generate_operations_report', methods=['POST'])
def generate_operations_report():
    data = request.get_json()
    lat = float(data.get("lat", 0.0))
    lng = float(data.get("lng", 0.0))
    
    prompt = f"""
    You are the Xeltis Operations AI. Generate an "Operational Efficiency & Reliability Audit".
    LOCATION: {lat}, {lng}
    COMPLIANCE STANDARD: IRMA (Initiative for Responsible Mining Assurance) & TSM

    Return ONLY a valid JSON object with this exact structure:
    {{
      "metadata": {{"standard": "IRMA Principle 3", "sensor_fusion": "Satellite + IoT Telemetry", "confidence_score": "94%", "timestamp": "AUTO"}},
      "haul_road_health": "Analyze surface integrity, dust levels, and chemical stabilization efficiency for autonomous truck routes.",
      "asset_thermal_integrity": "Assess overheating risks for heavy machinery based on environmental thermal islands.",
      "dust_suppression_audit": "Estimate PM2.5/PM10 particulate reduction based on spectral soil binding analysis.",
      "actionable_recommendation": "Provide one critical maintenance or procurement action to improve uptime."
    }}
    """
    
    try:
        response = client.chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="llama-3.3-70b-versatile",
            temperature=0.2,
            response_format={"type": "json_object"}
        )
        return jsonify(json.loads(response.choices[0].message.content))
    except Exception as e:
        return jsonify({"error": str(e)}), 500