import os
import logging
from flask import Flask, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix
from dotenv import load_dotenv

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("XELTIS_MASTER")

load_dotenv()

# 1. Create the ONE Master App
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# =====================================================================
# 🛡️ EXPLICIT DOMAIN CORS OVERRIDE 🛡️
# =====================================================================
ALLOWED_ORIGINS = [
    "https://app.xeltis.org",
    "https://web-production-86bdc.up.railway.app",
    "http://localhost:5173",
    "http://localhost:8080"
]

def apply_cors_headers(headers, origin):
    # If the request comes from our whitelist, explicitly grant it access.
    if origin in ALLOWED_ORIGINS:
        headers['Access-Control-Allow-Origin'] = origin
    else:
        headers['Access-Control-Allow-Origin'] = ALLOWED_ORIGINS[0] # Safe fallback
        
    headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization, X-Requested-With, Accept'
    headers['Access-Control-Allow-Credentials'] = 'true'
    return headers

@app.before_request
def handle_preflight():
    # Instantly intercept the browser's "OPTIONS" scout request
    if request.method == "OPTIONS":
        res = Flask.response_class()
        apply_cors_headers(res.headers, request.headers.get('Origin'))
        return res, 200

@app.after_request
def add_cors_headers(response):
    # Staple the exact same headers to the final outgoing response
    apply_cors_headers(response.headers, request.headers.get('Origin'))
    return response
# =====================================================================

# 3. Import all independent engines
try:
    from gold import app as gold_app
    from jorc_reporter import app as jorc_app
    from carbon_reporter import app as carbon_app
    from green_reporter import app as green_app
    from operations_reporter import app as operations_app
    from infrastructure_reporter import app as infrastructure_app
    from defense_reporter import app as defense_app
    from strategic_reporter import app as strategic_app
    from disaster import app as disaster_app
    from mica_cadastre import app as mica_app
    from stockpile_api import app as stockpile_app         
    from mineral_analysis import app as mineral_app        
    from master_engine import app as master_engine_app
    from xeltis_workforce import app as workforce_app      # <-- NEW: Workforce & Escrow Engine
except ImportError as e:
    logger.error(f"❌ Failed to import an engine: {e}")

# 4. Improved Magic function to merge apps
def merge_apps(master, sub, name_prefix):
    logger.info(f"🔗 Merging engine: {name_prefix}")
    
    if hasattr(sub, 'register'):
        master.register_blueprint(sub)
    else:
        for rule in sub.url_map.iter_rules():
            if rule.endpoint != 'static':
                methods = list(rule.methods) if rule.methods else ["GET"]
                master.add_url_rule(
                    rule.rule, 
                    endpoint=f"{name_prefix}_{rule.endpoint}", 
                    view_func=sub.view_functions[rule.endpoint], 
                    methods=methods
                )

# 5. Define and Combine Engines
engines = [
    (gold_app, "gold"), 
    (jorc_app, "jorc"), 
    (carbon_app, "carbon"), 
    (green_app, "green"), 
    (operations_app, "operations"), 
    (infrastructure_app, "infra"), 
    (defense_app, "defense"), 
    (strategic_app, "strategic"), 
    (disaster_app, "disaster"),
    (mica_app, "mica"),
    (stockpile_app, "stockpile"),  
    (mineral_app, "mineral"),       
    (master_engine_app, "omni_master"),
    (workforce_app, "workforce")   # <-- NEW: Merging the workforce endpoints
]

for engine_app, prefix in engines:
    try:
        merge_apps(app, engine_app, prefix)
    except Exception as e:
        logger.error(f"⚠️ Could not merge {prefix}: {e}")

@app.route('/')
def health_check():
    return {
        "status": "Xeltis Master Engine Online (Google Cloud Run)", 
        "engines_active": len(engines),
        "cloud_ready": True
    }

# -------------------------------------------------------------
# 6. EXECUTION BLOCK
# -------------------------------------------------------------
if __name__ == '__main__':
    target_port = int(os.environ.get("PORT", 8080))
    app.run(host='0.0.0.0', port=target_port, debug=False, use_reloader=False)