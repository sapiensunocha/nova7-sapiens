import os
import logging
from flask import Flask, jsonify, request
from flask_cors import CORS
from dotenv import load_dotenv

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("XELTIS_MASTER")

load_dotenv()

# 1. Create the ONE Master App
app = Flask(__name__)

# 2. ROBUST CORS CONFIGURATION
# This explicitly allows your React Frontend (5173) to talk to this backend (5003)
CORS(app, resources={
    r"/api/*": {
        "origins": ["http://localhost:5173", "http://127.0.0.1:5173"],
        "methods": ["GET", "POST", "OPTIONS"],
        "allow_headers": ["Content-Type", "Authorization"]
    }
})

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
    from master_engine import app as master_engine_app     # 🟠 ADDED MASTER OMNI-ENGINE IMPORT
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
                # Ensure methods is a list and includes OPTIONS for CORS
                methods = list(rule.methods) if rule.methods else ["GET"]
                if "OPTIONS" not in methods:
                    methods.append("OPTIONS")
                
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
    (master_engine_app, "omni_master")  # 🟠 ADDED TO MASTER ENGINE COMBINE LIST
]

for engine_app, prefix in engines:
    try:
        merge_apps(app, engine_app, prefix)
    except Exception as e:
        logger.error(f"⚠️ Could not merge {prefix}: {e}")

# Global Preflight Handler (Double-Layer Security for CORS)
@app.route('/api/<path:path>', methods=['OPTIONS'])
def handle_options(path):
    return jsonify({"status": "ok"}), 200

@app.route('/')
def health_check():
    return {
        "status": "Xeltis Master Engine Online", 
        "engines_active": len(engines),
        "port_assigned": 5003
    }

# -------------------------------------------------------------
# 6. EXECUTION BLOCK
# -------------------------------------------------------------
if __name__ == '__main__':
    target_port = 5003
    
    print("\n" + "="*50)
    print(f"🚀 XELTIS MASTER SERVER STARTING")
    print(f"📡 TARGET PORT: {target_port}")
    print(f"🛠️  MAP COMPONENT EXPECTS: http://localhost:{target_port}/api/property_intelligence")
    print("="*50 + "\n")
    
    app.run(host='0.0.0.0', port=target_port, debug=True, use_reloader=False)