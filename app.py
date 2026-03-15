import os
from flask import Flask
from flask_cors import CORS
from dotenv import load_dotenv

load_dotenv()

# 1. Create the ONE Master App for Gunicorn
app = Flask(__name__)
CORS(app)

# 2. Import all your independent engines
from gold import app as gold_app
from jorc_reporter import app as jorc_app
from carbon_reporter import app as carbon_app
from green_reporter import app as green_app
from operations_reporter import app as operations_app
from infrastructure_reporter import app as infrastructure_app
from defense_reporter import app as defense_app
from strategic_reporter import app as strategic_app
from disaster import app as disaster_app

# 3. Magic function to merge all your independent apps into ONE master app
def merge_apps(master, sub, name_prefix):
    # If it's a Blueprint, register it normally
    if hasattr(sub, 'register'):
        master.register_blueprint(sub)
    else:
        # If it's a full Flask app, extract its routes and move them to the master app
        for rule in sub.url_map.iter_rules():
            if rule.endpoint != 'static':
                master.add_url_rule(
                    rule.rule, 
                    endpoint=f"{name_prefix}_{rule.endpoint}", 
                    view_func=sub.view_functions[rule.endpoint], 
                    methods=rule.methods
                )

# 4. Combine them all into 'app'
engines = [
    (gold_app, "gold"), 
    (jorc_app, "jorc"), 
    (carbon_app, "carbon"), 
    (green_app, "green"), 
    (operations_app, "operations"), 
    (infrastructure_app, "infra"), 
    (defense_app, "defense"), 
    (strategic_app, "strategic"), 
    (disaster_app, "disaster")
]

for engine, prefix in engines:
    merge_apps(app, engine, prefix)

@app.route('/')
def health_check():
    return {"status": "Xeltis Master Engine Online", "engines_active": len(engines)}

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 8080))
    print(f"🚀 INITIALIZING XELTIS MASTER SERVER ON PORT {port}...")
    app.run(host='0.0.0.0', port=port)