import os
import threading
from dotenv import load_dotenv

load_dotenv()

# Import all your apps (some are Flask apps, some are Blueprints)
from gold import app as gold_app
from jorc_reporter import app as jorc_app
from carbon_reporter import app as carbon_app
from green_reporter import app as green_app
from operations_reporter import app as operations_app
from infrastructure_reporter import app as infrastructure_app
from defense_reporter import app as defense_app
from strategic_reporter import app as strategic_app
from disaster import app as disaster_app             # NEW ENGINE


# ===================================================================
# UNIVERSAL RUNNER — Handles BOTH Flask apps AND Blueprints
# ===================================================================
def run_service(service_app, port_num, name):
    print(f"🚀 Starting {name} on port {port_num}...")
    
    if hasattr(service_app, 'run'):
        # It's a full Flask app
        service_app.run(host='0.0.0.0', port=port_num, use_reloader=False)
    else:
        # It's a Blueprint → wrap it in a temporary app
        from flask import Flask
        from flask_cors import CORS
        
        temp_app = Flask(name)
        CORS(temp_app)
        temp_app.register_blueprint(service_app)
        temp_app.run(host='0.0.0.0', port=port_num, use_reloader=False)


# Updated run functions (now crash-proof)
def run_gold():
    port = int(os.environ.get("PORT", 5001))
    run_service(gold_app, port, "Gold Engine")

def run_jorc():
    run_service(jorc_app, 5002, "JORC Reporter")

def run_carbon():
    run_service(carbon_app, 5003, "Carbon/ESG Engine")

def run_green():
    run_service(green_app, 5004, "Green Innovation Engine")

def run_operations():
    run_service(operations_app, 5005, "Operations Hub")

def run_infrastructure():
    run_service(infrastructure_app, 5006, "Infrastructure Hub")

def run_defense():
    run_service(defense_app, 5007, "Sovereign Defense Engine")

def run_strategic():
    run_service(strategic_app, 5008, "Strategic Assessment Engine")

def run_disaster():
    run_service(disaster_app, 5010, "Disaster Assessment Engine")


# ===================================================================
if __name__ == '__main__':
    print("🚀 INITIALIZING XELTIS UNIFIED SERVER (9 ENGINES)...")
    
    engines = [
        threading.Thread(target=run_gold),
        threading.Thread(target=run_jorc),
        threading.Thread(target=run_carbon),
        threading.Thread(target=run_green),
        threading.Thread(target=run_operations),
        threading.Thread(target=run_infrastructure),
        threading.Thread(target=run_defense),
        threading.Thread(target=run_strategic),
        threading.Thread(target=run_disaster)
    ]

    for thread in engines:
        thread.start()

    for thread in engines:
        thread.join()