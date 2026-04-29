import os
import json
from flask import Blueprint, request, jsonify
from groq import Groq

app = Blueprint('strategic_reporter', __name__)
client = Groq(api_key=os.environ.get("GROQ_API_KEY"))

@app.route('/api/generate_strategic_report', methods=['POST'])
def generate_strategic_report():
    data = request.get_json()
    lat = float(data.get("lat", 0.0))
    lng = float(data.get("lng", 0.0))
    
    prompt = f"""
    You are the Xeltis Strategic Executive AI. Generate an "Investment & ROI Assessment".
    LOCATION: {lat}, {lng}
    COMPLIANCE STANDARD: IFRS & SASB (Sustainability Accounting Standards Board)

    Return ONLY a valid JSON object with this exact structure:
    {{
      "metadata": {{"standard": "IFRS & SASB EM-MM", "focus": "Executive Due Diligence", "market_context": "Emerging Markets", "timestamp": "AUTO"}},
      "predictive_roi_model": "Estimate the financial viability and long-term yield based on geospatial resource density.",
      "supply_chain_stress_test": "Identify logistical bottlenecks (distance to ports, road quality, power grid access) affecting project timelines.",
      "esg_alpha_score": "Quantify the premium value added by superior carbon sequestration or environmental compliance.",
      "actionable_recommendation": "Provide a definitive 'Go/No-Go' or capital allocation advice for the investment committee."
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