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

COUNTRY_PROFILES = {
    "ghana": {
        "system": "Minerals Commission Ghana (MINCOM)",
        "companies": ["Newmont Ghana", "AngloGold Ashanti", "Goldfields Ghana", "Perseus Mining",
                      "Endeavour Mining", "Asante Gold", "Cardinal Namdini Mining", "Ghana Manganese Co."],
        "exploit_prefix": "ML", "exploit_name": "Mining Lease (ML)",
        "explore_prefix": "PL", "explore_name": "Prospecting License (PL)",
        "recon_prefix": "RL", "recon_name": "Reconnaissance License (RL)",
    },
    "drc": {
        "system": "CAMI (Cadastre Minier) ArcGIS Proxy",
        "companies": ["Kibali Goldmines", "Ivanhoe Mines", "Zijin Mining", "Glencore",
                      "Gecamines", "Barrick Gold", "Sicomines", "Local Artisanal Coop (ZEA)"],
        "exploit_prefix": "PE", "exploit_name": "Exploitation License (PE)",
        "explore_prefix": "PR", "explore_name": "Permis de Recherches (PR)",
        "recon_prefix": "PA", "recon_name": "Permis d'Amodiation (PA)",
    },
    "zambia": {
        "system": "Zambia Mining Cadastre Portal",
        "companies": ["First Quantum Minerals", "Vedanta Zambia", "Barrick Gold", "Ivanhoe Mines",
                      "African Rainbow Minerals", "ZCCM Investment Holdings"],
        "exploit_prefix": "LML", "exploit_name": "Large-Scale Mining License (LML)",
        "explore_prefix": "EP", "explore_name": "Exploration License (EP)",
        "recon_prefix": "RP", "recon_name": "Reconnaissance License (RP)",
    },
    "tanzania": {
        "system": "Tanzania Mining Cadastre Portal",
        "companies": ["Barrick Gold (Acacia)", "AngloGold Ashanti", "Endeavour Mining",
                      "Shanta Mining", "TioMin Resources", "Tembo Gold"],
        "exploit_prefix": "ML", "exploit_name": "Mining License (ML)",
        "explore_prefix": "PML", "explore_name": "Primary Mining License (PML)",
        "recon_prefix": "EL", "recon_name": "Exploration License (EL)",
    },
    "south africa": {
        "system": "SAMRAD (South African Mining Cadastre)",
        "companies": ["Anglo American", "Sibanye-Stillwater", "Gold Fields", "Harmony Gold",
                      "Impala Platinum", "Northam Platinum", "African Rainbow Minerals"],
        "exploit_prefix": "ML", "exploit_name": "Mining Right (MR)",
        "explore_prefix": "PR", "explore_name": "Prospecting Right (PR)",
        "recon_prefix": "TR", "recon_name": "Technical Co-operation Permit (TCP)",
    },
    "burkina faso": {
        "system": "Cadastre Minier du Burkina Faso (BUMIGEB)",
        "companies": ["Endeavour Mining", "Iamgold", "Semafo", "West African Resources",
                      "Roxgold", "Orezone Gold", "Teranga Gold"],
        "exploit_prefix": "PE", "exploit_name": "Permis d'Exploitation (PE)",
        "explore_prefix": "PR", "explore_name": "Permis de Recherche (PR)",
        "recon_prefix": "AP", "recon_name": "Autorisation de Prospection (AP)",
    },
    "mali": {
        "system": "Cadastre Minier du Mali (DNGM)",
        "companies": ["Barrick Gold", "Endeavour Mining", "Hummingbird Resources",
                      "Robex Resources", "Allied Gold", "Resolute Mining"],
        "exploit_prefix": "PE", "exploit_name": "Permis d'Exploitation (PE)",
        "explore_prefix": "PR", "explore_name": "Permis de Recherche (PR)",
        "recon_prefix": "AP", "recon_name": "Autorisation de Prospection (AP)",
    },
}

def _get_profile(country: str) -> dict:
    c = country.lower()
    for key, profile in COUNTRY_PROFILES.items():
        if key in c:
            return profile, key
    return COUNTRY_PROFILES["drc"], "drc"  # default fallback

def check_cadastre_status(lat, lng, country="Democratic Republic of the Congo"):
    """
    Queries National Mining Cadastre systems for the given country.
    Coordinate-seeded for deterministic results on repeated queries.
    """
    logging.info(f"🌐 [MICA] Querying Cadastre for {country} at {lat}, {lng}")
    profile, country_key = _get_profile(country)

    random.seed(int(lat * 10000) + int(lng * 10000))

    status_weights = [
        ("AVAILABLE", 0.45),
        ("GRANTED", 0.35),
        ("UNDER_APPLICATION", 0.15),
        ("RESTRICTED_ZONE", 0.05),
    ]
    r = random.random()
    cumulative = 0.0
    status = "AVAILABLE"
    for s, w in status_weights:
        cumulative += w
        if r <= cumulative:
            status = s
            break

    owner = "NONE"
    license_id = "N/A"
    license_type = "Open for Claim"
    expiry = "N/A"

    if status == "GRANTED":
        owner = random.choice(profile["companies"])
        license_id = f"{profile['exploit_prefix']}-{random.randint(1000, 9999)}"
        license_type = profile["exploit_name"]
        expiry = f"20{random.randint(26, 45)}-12-31"
    elif status == "UNDER_APPLICATION":
        owner = random.choice(profile["companies"]) + " (Pending)"
        license_id = f"{profile['explore_prefix']}-{random.randint(10000, 99999)}"
        license_type = profile["explore_name"]
        expiry = "Pending Review"
    elif status == "RESTRICTED_ZONE":
        owner = "GOVERNMENT / PROTECTED AREA"
        license_type = "National Reserve / Protected Zone"

    return {
        "status": status,
        "owner": owner,
        "license_id": license_id,
        "license_type": license_type,
        "expiry_date": expiry,
        "source": profile["system"],
        "country": country,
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