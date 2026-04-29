import os
import json
from flask import Blueprint, request, jsonify
from groq import Groq

app = Blueprint('sentinel_engine', __name__)
client = Groq(api_key=os.environ.get("GROQ_API_KEY"))

# In-memory dictionary to store active "watches"
active_sentinels = {}

@app.route('/api/sentinel/activate', methods=['POST'])
def activate_sentinel():
    data = request.get_json()
    lat = data.get("lat")
    lng = data.get("lng")
    target = data.get("target_type", "anomaly")
    
    task_id = f"SNTNL_{lat}_{lng}".replace(".", "_")
    
    active_sentinels[task_id] = {
        "lat": lat,
        "lng": lng,
        "target_type": target,
        "status": "SCANNING",
        "mode": data.get("mode", "DEFENSE")
    }
    
    return jsonify({"message": "Sentinel Eye Activated", "task_id": task_id, "status": "SCANNING"})

@app.route('/api/sentinel/check', methods=['POST'])
def check_sentinel():
    data = request.get_json()
    lat = data.get("lat")
    lng = data.get("lng")
    target = data.get("target_type", "anomaly")
    
    prompt = f"""
    You are the Xeltis Sentinel Persistence Engine. Compare temporal satellite data for coordinate {lat}, {lng}.
    Target Watch: {target}
    
    Return ONLY a valid JSON object with this exact structure representing a detected change:
    {{
      "change_detected": true,
      "delta_description": "Provide a tactical description of the newly detected activity or ground disturbance.",
      "confidence_score": "98%",
      "alert_level": "CRITICAL",
      "recommended_action": "Deploy drone to coordinates for high-res verification."
    }}
    """
    
    try:
        response = client.chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="llama-3.3-70b-versatile",
            temperature=0.1,
            response_format={"type": "json_object"}
        )
        return jsonify(json.loads(response.choices[0].message.content))
    except Exception as e:
        return jsonify({"error": str(e)}), 500