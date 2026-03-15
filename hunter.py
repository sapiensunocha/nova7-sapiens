import os
import json
import io
import time
import logging
import requests
from googlesearch import search
import google.generativeai as genai
import PyPDF2
from supabase import create_client, Client

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# --- CONFIGURATION ---
SUPABASE_URL = 'https://weabfpujnqiefcoypybf.supabase.co'
SUPABASE_KEY = os.getenv('SUPABASE_SERVICE_ROLE_KEY') 
GEMINI_API_KEY = os.getenv('GEMINI_API_KEY')

if not SUPABASE_KEY:
    logging.critical("❌ Missing SUPABASE_SERVICE_ROLE_KEY.")
    exit()

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
genai.configure(api_key=GEMINI_API_KEY)
model = genai.GenerativeModel('gemini-1.5-flash')

# --- WHAT TO HUNT FOR ---
# You can add as many queries as you want here. 
# "filetype:pdf" forces Google to ONLY return PDF documents.
SEARCH_QUERIES = [
    '"geological survey" "Kivu" "gold" filetype:pdf',
    '"exploration report" "DRC" "cobalt" filetype:pdf',
    '"mineralization" "Tanzania" "geology" filetype:pdf'
]

# --- 1. DOWNLOAD PDF FROM WEB ---
def download_pdf(url):
    try:
        # Pretend to be a normal web browser so we don't get blocked
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200 and 'application/pdf' in response.headers.get('Content-Type', ''):
            return response.content
    except Exception as e:
        logging.warning(f"   ⚠️ Could not download {url}: {e}")
    return None

# --- 2. EXTRACT TEXT ---
def extract_text(pdf_bytes):
    try:
        reader = PyPDF2.PdfReader(io.BytesIO(pdf_bytes))
        text = ""
        for page in reader.pages[:15]: # Read the first 15 pages (usually holds the abstract and location)
            text += page.extract_text() + "\n"
        return text[:30000]
    except Exception:
        return ""

# --- 3. AI ANALYSIS ---
def analyze_document_with_ai(text):
    prompt = """
    You are an expert Geological Intelligence AI. Read the following raw document extract.
    1. Translate the core findings into a highly professional English summary (under 4 sentences). Focus heavily on the specific minerals mentioned and the exact regions.
    2. Extract the primary geographical location. Provide an estimated Latitude and Longitude if exact coordinates are missing but a region, town, or mine is named.
    
    Return ONLY a valid JSON object in this exact format:
    {"summary": "...", "lat": float, "lng": float}
    
    Document Text:
    """ + text

    try:
        response = model.generate_content(prompt)
        clean_json = response.text.replace('```json', '').replace('```', '').strip()
        return json.loads(clean_json)
    except Exception:
        return {"summary": "Processing failed.", "lat": 0.0, "lng": 0.0}

# --- 4. THE HUNTER PIPELINE (INFINITE DAEMON) ---
def run_hunter():
    logging.info("🛰️ Initializing Autonomous Data Hunter Daemon...")
    
    while True: # This loop keeps the script running forever
        for query in SEARCH_QUERIES:
            logging.info(f"\n🔍 Searching Web for: {query}")
            
            try:
                # FIX: Updated syntax for the latest googlesearch library
                urls = search(query, num_results=5, sleep_interval=5)
                
                for url in urls:
                    logging.info(f"📄 Found target: {url}")
                    
                    # 1. Check if we already have this URL in Supabase to avoid duplicates
                    existing = supabase.table('geological_archives').select('id').eq('file_name', url).execute()
                    if len(existing.data) > 0:
                        logging.info("   ⏭️ Already in memory bank. Skipping.")
                        continue
                    
                    # 2. Download
                    logging.info("   ⬇️ Downloading PDF...")
                    pdf_bytes = download_pdf(url)
                    if not pdf_bytes:
                        continue
                    
                    # 3. Read
                    text = extract_text(pdf_bytes)
                    if not text.strip():
                        logging.info("   ⚠️ PDF unreadable or empty.")
                        continue
                    
                    # 4. AI Analysis
                    logging.info("   🧠 AI Extracting Coordinates & Summarizing...")
                    ai_data = analyze_document_with_ai(text)
                    if ai_data["lat"] == 0.0 and ai_data["lng"] == 0.0:
                        logging.info("   ⚠️ No actionable geographic data found. Skipping.")
                        continue
                    
                    # 5. Neural Embedding
                    logging.info("   🔢 Generating Neural Vector...")
                    embedding_result = genai.embed_content(
                        model="models/text-embedding-004",
                        content=ai_data["summary"],
                        task_type="retrieval_document"
                    )
                    vector = embedding_result['embedding']
                    
                    # 6. Save to Supabase Memory Bank
                    supabase.table('geological_archives').insert({
                        'file_name': url,  # We save the URL so we know where it came from
                        'summary': ai_data['summary'],
                        'raw_text': text[:3000],
                        'embedding': vector,
                        'extracted_lat': ai_data.get('lat', 0.0),
                        'extracted_lng': ai_data.get('lng', 0.0)
                    }).execute()
                    
                    logging.info(f"   ✅ Target successfully assimilated into Global Memory!\n")
                    time.sleep(2) # Rest for 2 seconds to not overheat APIs
                    
            except Exception as e:
                logging.error(f"Search failed for query '{query}': {e}")
                
        logging.info("💤 Hunt cycle complete. Sleeping for 1 hour to prevent IP bans...")
        time.sleep(3600) # Sleep for 1 hour (3600 seconds) before repeating

if __name__ == '__main__':
    run_hunter()