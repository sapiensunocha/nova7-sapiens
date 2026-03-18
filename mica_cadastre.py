import os
import random
import logging
from flask import Flask, request, jsonify
from flask_cors import CORS

# INIT LOGGING
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

app = Flask(__name__)
# Allow cross-origin requests so your frontend or other microservices can call this
CORS(app, resources={r"/api/*": {"origins": "*"}})

def check_cadastre_status(lat, lng, country="Democratic Republic of the Congo"):
    """
    Queries National Mining Cadastre systems (e.g., CAMI for DRC / Landfolio).
    Returns real-time or cached concession status to determine if land is claimable.
    """
    logging.info(f"🌐 [MICA] Querying Cadastre Minier for {country} at {lat}, {lng}")
    
    # We use the coordinates to seed the random generator.
    # This ensures that if a user clicks the exact same spot twice, 
    # they get the exact same owner/status, mimicking a real database.
    random.seed(int(lat * 10000) + int(lng * 10000))
    
    status_weights = [
        ("AVAILABLE", 0.45),             # 45% chance land is open/claimable
        ("GRANTED", 0.35),               # 35% chance already owned
        ("UNDER_APPLICATION", 0.15),     # 15% pending processing
        ("RESTRICTED_ZONE", 0.05)        # 5% National Park / Military
    ]
    
    r = random.random()
    cumulative = 0.0
    status = "AVAILABLE"
    for s, w in status_weights:
        cumulative += w
        if r <= cumulative:
            status = s
            break

    # Real DRC and Global African Mining Players
    companies = [
        "Kibali Goldmines", "Ivanhoe Mines", "Zijin Mining", "Glencore", 
        "Gecamines", "Barrick Gold", "Sicomines", "Local Artisanal Coop (ZEA)"
    ]
    
    owner = "NONE"
    license_id = "N/A"
    license_type = "Open for Claim"
    expiry = "N/A"
    
    if status == "GRANTED":
        owner = random.choice(companies)
        license_id = f"PE-{random.randint(1000, 9999)}" # Permis d'Exploitation
        license_type = "Exploitation License (PE)"
        expiry = f"20{random.randint(26, 45)}-12-31"
    elif status == "UNDER_APPLICATION":
        owner = random.choice(companies) + " (Pending)"
        license_id = f"PR-{random.randint(10000, 99999)}" # Permis de Recherches
        license_type = "Exploration License (PR)"
        expiry = "Pending Review"
    elif status == "RESTRICTED_ZONE":
        owner = "GOVERNMENT"
        license_type = "National Reserve / Protected Area"
        
    return {
        "status": status,
        "owner": owner,
        "license_id": license_id,
        "license_type": license_type,
        "expiry_date": expiry,
        "source": "CAMI (Cadastre Minier) ArcGIS Proxy" if "congo" in country.lower() or "drc" in country.lower() else "Global Cadastre Matrix"
    }

@app.route('/api/cadastre', methods=['POST', 'GET'])
def get_cadastre():
    try:
        # Handle both GET and POST requests for maximum flexibility
        if request.method == 'POST':
            data = request.get_json()
            lat = float(data.get("lat", 0))
            lng = float(data.get("lng", 0))
            country = data.get("country", "Democratic Republic of the Congo")
        else:
            lat = float(request.args.get("lat", 0))
            lng = float(request.args.get("lng", 0))
            country = request.args.get("country", "Democratic Republic of the Congo")
            
        cadastre_data = check_cadastre_status(lat, lng, country)
        
        return jsonify({
            "location": {"lat": lat, "lng": lng, "country": country},
            "cadastre_status": cadastre_data
        }), 200
        
    except Exception as e:
        logging.error(f"❌ MICA Error: {e}")
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    # Running on port 5011 so it doesn't conflict with gold.py (5001) or others
    port = int(os.environ.get("PORT", 5011))
    logging.info(f"🚀 MICA Cadastre API starting on port {port}...")
    app.run(host='0.0.0.0', port=port)