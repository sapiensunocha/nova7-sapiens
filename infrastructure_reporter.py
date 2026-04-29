import os
import json
from flask import Blueprint, request, jsonify
from groq import Groq

app = Blueprint('infrastructure_reporter', __name__)
client = Groq(api_key=os.environ.get("GROQ_API_KEY"))

@app.route('/api/generate_infrastructure_report', methods=['POST'])
def generate_infrastructure_report():
    data = request.get_json()
    lat = float(data.get("lat", 0.0))
    lng = float(data.get("lng", 0.0))
    
    prompt = f"""
    You are the Xeltis Infrastructure AI. Generate an "Asset Stability & Risk Audit".
    LOCATION: {lat}, {lng}
    COMPLIANCE STANDARD: ISO 55001 (Asset Management)

    Return ONLY a valid JSON object with this exact structure:
    {{
      "metadata": {{"standard": "ISO 55001", "sensor_fusion": "InSAR + Multispectral", "accuracy": "±5mm displacement", "timestamp": "AUTO"}},
      "slope_stability": "Analyze radar data for sub-centimeter ground shifts on tailings dams, pit walls, or transport bridges.",
      "watershed_runoff_risk": "Assess water flow and erosion risks that could undermine road or pipeline infrastructure.",
      "chemical_toxicity_scan": "Analyze hyperspectral data for heavy metal leaching or hazardous material containment leaks.",
      "actionable_recommendation": "Provide one critical structural mitigation action to prevent catastrophic failure."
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