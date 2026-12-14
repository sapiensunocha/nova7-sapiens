# xeltis_workforce.py
import os
import json
import logging
import re
import io
import base64
import PyPDF2
import docx
import pandas as pd
import psycopg2
import psycopg2.extras
from flask import Flask, request, jsonify
from groq import Groq
from dotenv import load_dotenv

# --- NEW: Import the Neural Memory Engine ---
from memory_engine import XeltisMemory

# --- SETUP & CONFIGURATION ---
load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - WORKFORCE ENGINE - %(message)s')

app = Flask(__name__)

DB_HOST = os.getenv('DB_HOST')
DB_PORT = os.getenv('DB_PORT', '5432')
DB_NAME = os.getenv('DB_NAME')
DB_USER = os.getenv('DB_USER')
DB_PASS = os.getenv('DB_PASS')

GROQ_API_KEY = os.getenv('GROK_API_KEY_2') or os.getenv('GROQ_API_KEY')
ai_client = Groq(api_key=GROQ_API_KEY) if GROQ_API_KEY else None

# Initialize Pinecone Memory
try:
    memory_db = XeltisMemory()
except Exception as e:
    logging.error(f"⚠️ Failed to initialize memory engine: {e}")
    memory_db = None

def get_db_connection():
    try:
        conn = psycopg2.connect(
            host=DB_HOST, port=DB_PORT, database=DB_NAME, user=DB_USER, password=DB_PASS
        )
        conn.autocommit = True
        return conn
    except Exception as e:
        logging.error(f"❌ DB Connection Failed: {e}")
        return None

# --- DATABASE INITIALIZATION ---
def initialize_workforce_tables():
    """Creates the automated HR and Escrow tables if they don't exist."""
    conn = get_db_connection()
    if not conn: return
    try:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS xeltis_personnel (
                    geologist_id SERIAL PRIMARY KEY,
                    full_name VARCHAR(255) NOT NULL,
                    expertise_level VARCHAR(50) NOT NULL,
                    hourly_rate_usd DECIMAL(10, 2) NOT NULL,
                    kyc_status VARCHAR(50) DEFAULT 'Verified',
                    backend_ifb_wallet VARCHAR(255) UNIQUE NOT NULL,
                    user_currency_account VARCHAR(255) NOT NULL,
                    reputation_score INT DEFAULT 100,
                    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
                );
                
                CREATE TABLE IF NOT EXISTS exploration_blocs (
                    bloc_id SERIAL PRIMARY KEY,
                    target_region VARCHAR(255) NOT NULL,
                    latitude DOUBLE PRECISION NOT NULL,
                    longitude DOUBLE PRECISION NOT NULL,
                    target_mineral VARCHAR(100) NOT NULL,
                    bloc_status VARCHAR(50) DEFAULT 'Open', 
                    total_budget_locked_usd DECIMAL(15, 2) DEFAULT 0.00,
                    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
                );
                
                CREATE TABLE IF NOT EXISTS geologist_tasks (
                    task_id SERIAL PRIMARY KEY,
                    bloc_id INT REFERENCES exploration_blocs(bloc_id),
                    geologist_id INT REFERENCES xeltis_personnel(geologist_id),
                    task_type VARCHAR(100) NOT NULL,
                    hours_logged DECIMAL(5, 2) NOT NULL,
                    calculated_payout_usd DECIMAL(10, 2) GENERATED ALWAYS AS (hours_logged * 50.00) STORED, 
                    task_status VARCHAR(50) DEFAULT 'Submitted',
                    submitted_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
                );
                
                CREATE TABLE IF NOT EXISTS bloc_settlements (
                    settlement_id SERIAL PRIMARY KEY,
                    bloc_id INT REFERENCES exploration_blocs(bloc_id) UNIQUE,
                    payout_status VARCHAR(50) DEFAULT 'Locked_in_Escrow',
                    cleared_at TIMESTAMP WITH TIME ZONE
                );
            """)
        logging.info("✅ Workforce & Acquisition schema initialized.")
    except Exception as e:
        logging.error(f"❌ Schema Init Error: {e}")
    finally:
        conn.close()

# Initialize tables only when running standalone — not on import by master engine
if __name__ == '__main__':
    initialize_workforce_tables()

# --- UNIVERSAL FILE READER ---
def extract_text_from_file(file):
    ext = file.filename.split('.')[-1].lower()
    file_bytes = file.read()
    file.seek(0) 
    
    if ext == 'pdf':
        pdf_reader = PyPDF2.PdfReader(io.BytesIO(file_bytes))
        return "\n".join([page.extract_text() for page in pdf_reader.pages])
    elif ext in ['docx']:
        doc = docx.Document(io.BytesIO(file_bytes))
        return "\n".join([para.text for para in doc.paragraphs])
    elif ext in ['txt', 'csv']:
        return file_bytes.decode('utf-8', errors='ignore')
    elif ext in ['png', 'jpg', 'jpeg']:
        return {"is_image": True, "base64": base64.b64encode(file_bytes).decode('utf-8'), "ext": ext}
    else:
        raise ValueError(f"Unsupported format: {ext}")

# --- 1. THE AI RECRUITER (ONBOARDING) ---
@app.route('/api/workforce/apply', methods=['POST'])
def geologist_apply():
    if 'cv' not in request.files:
        return jsonify({"error": "Missing CV file"}), 400
        
    try:
        cv_text = extract_text_from_file(request.files['cv'])
        
        prompt = """
        You are Xeltis HR AI. Analyze this geologist's CV. 
        Extract their full name, years of experience, and assign an expertise level STRICTLY from this list: ['Junior', 'Senior', 'Principal']. 
        Assign 'Junior' (1-4 years), 'Senior' (5-10 years), 'Principal' (11+ years).
        Return STRICT JSON format: {"full_name": "Name", "expertise_level": "Level", "years_experience": 0, "is_valid_geologist": true/false}
        """
        
        messages = [{"role": "user", "content": f"{prompt}\n\nCV DATA:\n{cv_text[:10000]}"}]
        response = ai_client.chat.completions.create(model="qwen/qwen3.8-27b", messages=messages, temperature=0.1)
        
        clean_json = re.sub(r'```json\n|\n```|```', '', response.choices[0].message.content.strip()).strip()
        hr_data = json.loads(clean_json)
        
        if not hr_data.get("is_valid_geologist"):
            return jsonify({"error": "AI rejected application. CV does not indicate valid geological experience."}), 400
            
        rates = {"Junior": 50.00, "Senior": 150.00, "Principal": 300.00}
        hourly_rate = rates.get(hr_data["expertise_level"], 50.00)
        user_wallet = f"IFB-0x{os.urandom(8).hex()}" 
        
        conn = get_db_connection()
        if conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO xeltis_personnel (full_name, expertise_level, hourly_rate_usd, kyc_status, backend_ifb_wallet, user_currency_account)
                    VALUES (%s, %s, %s, 'Verified', %s, %s) RETURNING geologist_id;
                """, (hr_data["full_name"], hr_data["expertise_level"], hourly_rate, user_wallet, request.form.get('bank_routing', 'PENDING')))
                new_id = cur.fetchone()[0]
            conn.close()
            
        logging.info(f"✅ Onboarded: {hr_data['full_name']} | {hr_data['expertise_level']} | ${hourly_rate}/hr")
        return jsonify({"success": True, "geologist_id": new_id, "rate": hourly_rate, "level": hr_data["expertise_level"]})

    except Exception as e:
        logging.error(f"❌ Onboarding Error: {e}")
        return jsonify({"error": str(e)}), 500

# --- 2. THE AI AUDITOR & BLOC CLOSER ---
@app.route('/api/workforce/submit_task', methods=['POST'])
def submit_task_data():
    if 'document' not in request.files:
        return jsonify({"error": "Missing task document"}), 400
        
    task_id = request.form.get('task_id')
    task_type = request.form.get('task_type', 'Geological Report')
    hours_logged = float(request.form.get('hours', 0))
    bloc_id = request.form.get('bloc_id')
    
    # Metadata for neural memory
    lat = float(request.form.get('lat', 0.0))
    lng = float(request.form.get('lng', 0.0))
    target_mineral = request.form.get('target_mineral', 'Unknown')
    
    try:
        doc_data = extract_text_from_file(request.files['document'])
        
        prompt = f"""
        You are the Xeltis Chief Geological Auditor. 
        A field geologist has submitted this document to fulfill the task: "{task_type}".
        Analyze the document thoroughly. Does it contain legitimate, scientifically valid data matching the requested task type?
        Return STRICT JSON format: {{"status": "VALID" or "REJECTED", "reason": "Detailed explanation."}}
        """
        
        if isinstance(doc_data, dict) and doc_data.get("is_image"):
            messages = [{"role": "user", "content": [{"type": "text", "text": prompt}, {"type": "image_url", "image_url": {"url": f"data:image/{doc_data['ext']};base64,{doc_data['base64']}"}}]}]
            response = ai_client.chat.completions.create(model="openai/gpt-oss-120b", messages=messages, temperature=0.1)
        else:
            messages = [{"role": "user", "content": f"{prompt}\n\nDOCUMENT TEXT:\n{doc_data[:15000]}"}]
            response = ai_client.chat.completions.create(model="qwen/qwen3.8-27b", messages=messages, temperature=0.1)

        clean_json = re.sub(r'```json\n|\n```|```', '', response.choices[0].message.content.strip()).strip()
        audit_result = json.loads(clean_json)
        
        if audit_result.get("status") != "VALID":
            logging.warning(f"⚠️ AI Rejected Task: {audit_result.get('reason')}")
            return jsonify({"success": False, "error": "AI Audit Failed", "reason": audit_result.get('reason')}), 400

        # --- WRITE TO NEURAL MEMORY (PINECONE) ---
        if memory_db and not isinstance(doc_data, dict):
            try:
                memory_db.memorize_report(task_id, bloc_id, lat, lng, target_mineral, doc_data)
            except Exception as e:
                logging.error(f"⚠️ Failed to write to Neural Memory: {e}")

        conn = get_db_connection()
        acquisition_triggered = False
        
        if conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                # 1. Update task to verified
                cur.execute("""
                    UPDATE geologist_tasks 
                    SET task_status = 'Verified', hours_logged = %s
                    WHERE task_id = %s RETURNING calculated_payout_usd;
                """, (hours_logged, task_id))
                payout_row = cur.fetchone()
                payout_usd = payout_row['calculated_payout_usd'] if payout_row else 0.0
                
                # 2. Check Bloc Completion Status
                cur.execute("""
                    SELECT COUNT(*) as total_tasks,
                           SUM(CASE WHEN task_status = 'Verified' THEN 1 ELSE 0 END) as verified_tasks
                    FROM geologist_tasks WHERE bloc_id = %s;
                """, (bloc_id,))
                bloc_stats = cur.fetchone()
                
                # 3. Trigger Acquisition if 100% Filled
                if bloc_stats['total_tasks'] > 0 and bloc_stats['total_tasks'] == bloc_stats['verified_tasks']:
                    cur.execute("UPDATE exploration_blocs SET bloc_status = 'Data_Filled' WHERE bloc_id = %s;", (bloc_id,))
                    cur.execute("""
                        INSERT INTO bloc_settlements (bloc_id, payout_status, cleared_at) 
                        VALUES (%s, 'Distributed', CURRENT_TIMESTAMP)
                        ON CONFLICT (bloc_id) DO UPDATE SET payout_status = 'Distributed', cleared_at = CURRENT_TIMESTAMP;
                    """, (bloc_id,))
                    acquisition_triggered = True
                    logging.info(f"🏆 BLOC {bloc_id} COMPLETE. LAND ACQUISITION TRIGGERED.")

            conn.close()

        return jsonify({
            "success": True, 
            "ai_audit": "Passed", 
            "payout_logged_usd": payout_usd,
            "bloc_completed": acquisition_triggered,
            "message": "Land acquisition triggered and payouts distributed!" if acquisition_triggered else "Data verified. Escrow locked until bloc completes."
        })

    except Exception as e:
        logging.error(f"❌ Task Audit Error: {e}")
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 8081))
    app.run(host='0.0.0.0', port=port, debug=True)