# cuas_engine.py
# Sentinel-X C-UAS (Counter-Unmanned Aircraft Systems) Engine
# Detects, classifies, and generates intercept orders for hostile drone contacts

import os
import json
import logging
import random
import math
from flask import Flask, request, jsonify
from flask_cors import CORS
from groq import Groq
from dotenv import load_dotenv
from datetime import datetime

load_dotenv()
logging.basicConfig(level=logging.INFO)

GROQ_API_KEY = os.getenv('GROK_API_KEY_2') or os.getenv('GROQ_API_KEY')
try:
    ai_client = Groq(api_key=GROQ_API_KEY)
    logging.info("✅ Groq AI initialized for C-UAS Engine")
except Exception as e:
    logging.error(f"❌ Groq init failed: {e}")
    ai_client = None

app = Flask(__name__)
CORS(app)

# =====================================================================
# DRONE THREAT CATALOG — RF fingerprints + tactical profiles
# =====================================================================
DRONE_THREAT_CATALOG = {
    "dji_mavic": {
        "manufacturer": "DJI", "model": "Mavic / Mini Series",
        "rf_freq_mhz": [2400, 5800], "protocol": "OcuSync 3.0",
        "rcs_sqm": 0.01, "threat_class": "Commercial-Weaponized",
        "max_payload_kg": 0.3, "max_range_km": 10, "max_speed_kmh": 68,
        "rf_signature": "Dual-band 2.4/5.8GHz hopping, 10ms burst pattern, video downlink on 5.8GHz",
        "countermeasure": "RF Jamming (2.4/5.8GHz) | GPS Spoofing | Net Capture Drone"
    },
    "dji_fpv": {
        "manufacturer": "DJI", "model": "FPV / Avata Racing",
        "rf_freq_mhz": [5800], "protocol": "OcuSync 3.0 / Raw FPV",
        "rcs_sqm": 0.005, "threat_class": "Fast-Attack",
        "max_payload_kg": 0.2, "max_range_km": 4, "max_speed_kmh": 140,
        "rf_signature": "5.8GHz continuous high-rate control, low latency mode — speed signature anomaly",
        "countermeasure": "Kinetic Intercept Drone | RF Jamming (5.8GHz broadband)"
    },
    "autel_evo": {
        "manufacturer": "Autel Robotics", "model": "EVO II Series",
        "rf_freq_mhz": [2400, 5800, 900], "protocol": "SkyLink",
        "rcs_sqm": 0.015, "threat_class": "Commercial-ISR",
        "max_payload_kg": 0.5, "max_range_km": 9, "max_speed_kmh": 72,
        "rf_signature": "Dual-band with 900MHz fallback link — tri-band hopping, 15ms burst",
        "countermeasure": "RF Jamming (900MHz/2.4/5.8GHz triple-band) | GPS Denial"
    },
    "fpv_custom_elrs": {
        "manufacturer": "Unknown / DIY", "model": "Custom FPV / Loitering Munition",
        "rf_freq_mhz": [433, 868, 915], "protocol": "ExpressLRS (ELRS) / CRSF",
        "rcs_sqm": 0.003, "threat_class": "CRITICAL-Loitering-Munition",
        "max_payload_kg": 1.5, "max_range_km": 30, "max_speed_kmh": 160,
        "rf_signature": "Sub-GHz FHSS frequency hopping — irregular burst, low power spread-spectrum. High jamming resistance.",
        "countermeasure": "Kinetic Intercept Priority | Interceptor Swarm Dispatch | High-Power RF Denial (sub-GHz)"
    },
    "fixed_wing_male": {
        "manufacturer": "Unknown / State Actor", "model": "Fixed-Wing MALE UAS",
        "rf_freq_mhz": [900, 1800], "protocol": "Proprietary / SATCOM Link",
        "rcs_sqm": 0.1, "threat_class": "Military-ISR",
        "max_payload_kg": 5.0, "max_range_km": 200, "max_speed_kmh": 220,
        "rf_signature": "Low-frequency satellite uplink, minimal RF ground emission — SIGINT and radar required",
        "countermeasure": "SAM Engagement | Electronic Warfare Suppression | Interceptor Scramble"
    },
    "swarm_micro": {
        "manufacturer": "Unknown", "model": "Micro Swarm Unit (<250g each)",
        "rf_freq_mhz": [2400, 5800], "protocol": "Mesh / Ad-hoc WiFi",
        "rcs_sqm": 0.001, "threat_class": "CRITICAL-Swarm",
        "max_payload_kg": 0.05, "max_range_km": 2, "max_speed_kmh": 60,
        "rf_signature": "Dense 2.4GHz mesh traffic — multiple simultaneous low-power nodes. Swarm coordination signature.",
        "countermeasure": "Directed Energy (HPM) | Wide-Area RF Denial | Interceptor Swarm Dispatch"
    }
}

INTERCEPT_METHODS = {
    "rf_jam":          {"name": "RF Jamming",                "hardware": "RF Jammer (2.4/5.8GHz)",      "range_m": 500,  "collateral": "Low",    "auth_required": "Command Approval"},
    "gps_spoof":       {"name": "GPS Spoofing",              "hardware": "GNSS Spoofer Module",          "range_m": 1000, "collateral": "Medium", "auth_required": "Command Approval"},
    "net_capture":     {"name": "Net Capture Drone",         "hardware": "Interceptor + Net Pod",        "range_m": 200,  "collateral": "None",   "auth_required": "SOP Authorization"},
    "kinetic_drone":   {"name": "Kinetic Intercept Drone",   "hardware": "Autonomous Interceptor",       "range_m": 800,  "collateral": "Low",    "auth_required": "Weapons Free"},
    "directed_energy": {"name": "Directed Energy (HPM)",     "hardware": "High-Power Microwave Array",   "range_m": 2000, "collateral": "Medium", "auth_required": "Weapons Free"},
    "swarm_intercept": {"name": "Interceptor Swarm",         "hardware": "Swarm Launcher + 6x Drones",  "range_m": 5000, "collateral": "Low",    "auth_required": "Weapons Free"}
}

# =====================================================================
# SIMULATION ENGINE — generates realistic RF contacts for demo/testing
# =====================================================================
def simulate_rf_sweep(lat, lng, radius_m=1500):
    contacts = []
    num_contacts = random.randint(1, 5)

    for i in range(num_contacts):
        drone_key = random.choice(list(DRONE_THREAT_CATALOG.keys()))
        profile = DRONE_THREAT_CATALOG[drone_key]

        angle = random.uniform(0, 360)
        distance_m = random.uniform(80, radius_m)
        dlat = (distance_m / 111320) * math.cos(math.radians(angle))
        dlng = (distance_m / (111320 * math.cos(math.radians(lat)))) * math.sin(math.radians(angle))

        # RSSI degrades with distance
        rssi_dbm = round(-30 - (distance_m / 18) + random.uniform(-5, 5), 1)
        rf_freq = random.choice(profile["rf_freq_mhz"])

        contacts.append({
            "contact_id": f"TGT-{random.randint(100,999)}",
            "lat": round(lat + dlat, 6),
            "lng": round(lng + dlng, 6),
            "bearing_deg": round(angle, 1),
            "distance_m": round(distance_m),
            "altitude_m_agl": round(random.uniform(15, 380)),
            "speed_kmh": round(random.uniform(8, profile["max_speed_kmh"] * 0.85)),
            "rf_freq_mhz": rf_freq,
            "rssi_dbm": rssi_dbm,
            "protocol": profile["protocol"],
            "drone_type_match": drone_key,
            "threat_class": profile["threat_class"],
            "manufacturer": profile["manufacturer"],
            "model": profile["model"],
            "rf_signature": profile["rf_signature"],
            "known_countermeasure": profile["countermeasure"],
            "first_detected": datetime.utcnow().isoformat() + "Z"
        })

    return contacts


# =====================================================================
# AI CLASSIFICATION — Llama 3.3 classifies each contact
# =====================================================================
def classify_contact(contact):
    if not ai_client:
        return {
            "classification": "UNKNOWN", "threat_level": "HIGH",
            "estimated_intent": "Unknown", "intercept_priority": "MONITOR",
            "tactical_note": "AI offline — manual classification required."
        }

    prompt = f"""
    You are Sentinel-X C-UAS AI. Classify this drone contact and issue a tactical assessment.

    CONTACT DATA:
    - RF Type Match: {contact.get('drone_type_match')} | Protocol: {contact.get('protocol')}
    - Frequency: {contact.get('rf_freq_mhz')} MHz | Signal Strength: {contact.get('rssi_dbm')} dBm
    - Altitude: {contact.get('altitude_m_agl')}m AGL | Speed: {contact.get('speed_kmh')} km/h
    - Bearing: {contact.get('bearing_deg')}° | Range: {contact.get('distance_m')}m
    - Threat Class: {contact.get('threat_class')}
    - RF Signature Pattern: {contact.get('rf_signature')}

    Return ONLY valid JSON:
    {{
        "classification": "HOSTILE or PROBABLE-HOSTILE or UNKNOWN or FRIENDLY",
        "threat_level": "CRITICAL or HIGH or MEDIUM or LOW",
        "drone_id_confidence_pct": 85,
        "estimated_intent": "ISR or Attack or Kamikaze or Smuggling or Training or Unknown",
        "time_to_perimeter_estimate": "seconds or N/A",
        "recommended_countermeasure": "specific method name",
        "intercept_priority": "IMMEDIATE or HIGH or MONITOR or IGNORE",
        "tactical_note": "one sentence professional military intelligence analysis"
    }}
    """

    try:
        resp = ai_client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": prompt}],
            response_format={"type": "json_object"},
            temperature=0.2
        )
        return json.loads(resp.choices[0].message.content)
    except Exception as e:
        logging.error(f"Classification failed: {e}")
        return {"classification": "UNKNOWN", "threat_level": "HIGH", "intercept_priority": "MONITOR",
                "tactical_note": f"Classification error — treat as HOSTILE pending manual review."}


# =====================================================================
# INTERCEPT ORDER GENERATOR
# =====================================================================
def generate_intercept_order(contact, classification):
    if not ai_client:
        return {"error": "AI offline"}

    prompt = f"""
    You are the Sentinel-X C2 AI. Issue a formal intercept order for this drone contact.

    CONTACT: {json.dumps(contact)}
    AI CLASSIFICATION: {json.dumps(classification)}

    Return ONLY valid JSON:
    {{
        "intercept_order_html": "<h3>INTERCEPT ORDER — {contact.get('contact_id', 'UNKNOWN')}</h3><p>[2 sentences: formal military intercept order specifying method, timing, rules of engagement, and target bearing]</p>",
        "primary_method": "method name",
        "backup_method": "fallback method name",
        "engagement_authorization": "WEAPONS FREE or DEFENSIVE ONLY or HOLD",
        "success_probability_pct": 88,
        "collateral_risk": "LOW or MEDIUM or HIGH",
        "assets_required": ["asset1", "asset2"],
        "time_to_engage_seconds": 45
    }}
    """

    try:
        resp = ai_client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": prompt}],
            response_format={"type": "json_object"},
            temperature=0.2
        )
        return json.loads(resp.choices[0].message.content)
    except Exception as e:
        return {"error": str(e)}


# =====================================================================
# ROUTES
# =====================================================================
@app.route('/api/cuas/simulate', methods=['POST'])
def simulate_sweep():
    data = request.get_json() or {}
    lat = float(data.get("lat", 0))
    lng = float(data.get("lng", 0))
    radius_m = int(data.get("radius_m", 1500))

    contacts = simulate_rf_sweep(lat, lng, radius_m)
    for c in contacts:
        c["ai_classification"] = classify_contact(c)

    summary = {
        "total": len(contacts),
        "CRITICAL": sum(1 for c in contacts if c["ai_classification"].get("threat_level") == "CRITICAL"),
        "HIGH":     sum(1 for c in contacts if c["ai_classification"].get("threat_level") == "HIGH"),
        "MEDIUM":   sum(1 for c in contacts if c["ai_classification"].get("threat_level") == "MEDIUM"),
        "LOW":      sum(1 for c in contacts if c["ai_classification"].get("threat_level") == "LOW"),
    }

    zone = "RED" if summary["CRITICAL"] > 0 else "AMBER" if summary["HIGH"] > 0 else "GREEN"

    return jsonify({
        "sweep_time": datetime.utcnow().isoformat() + "Z",
        "center": {"lat": lat, "lng": lng},
        "radius_m": radius_m,
        "zone_status": zone,
        "threat_summary": summary,
        "contacts": contacts
    })


@app.route('/api/cuas/classify', methods=['POST'])
def classify_endpoint():
    data = request.get_json() or {}
    return jsonify(classify_contact(data))


@app.route('/api/cuas/intercept', methods=['POST'])
def intercept_endpoint():
    data = request.get_json() or {}
    contact = data.get("contact", {})
    classification = data.get("classification", {})
    return jsonify(generate_intercept_order(contact, classification))


@app.route('/api/cuas/threat_catalog', methods=['GET'])
def threat_catalog():
    return jsonify({"drones": DRONE_THREAT_CATALOG, "intercept_methods": INTERCEPT_METHODS})


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5009, debug=False)
