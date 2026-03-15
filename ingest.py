import os
import json
import io
import logging
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseDownload
from google.oauth2 import service_account
import google.generativeai as genai
import PyPDF2
from supabase import create_client, Client

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# --- CONFIGURATION ---
FOLDER_ID = '1bfsFrIIXZZtGWapHHKdD3WQPRC4oYo02' # Your XELTIS-DATA folder
SUPABASE_URL = 'https://weabfpujnqiefcoypybf.supabase.co'
# IMPORTANT: We use the SERVICE ROLE KEY here because we are writing to the database
SUPABASE_KEY = os.getenv('SUPABASE_SERVICE_ROLE_KEY') 
GEMINI_API_KEY = os.getenv('GEMINI_API_KEY')

if not SUPABASE_KEY:
    logging.critical("❌ Missing SUPABASE_SERVICE_ROLE_KEY. Cannot save to database.")
    exit()

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
genai.configure(api_key=GEMINI_API_KEY)
# We use Gemini 1.5 Flash for the reading/translation
model = genai.GenerativeModel('gemini-1.5-flash')

# --- 1. AUTHENTICATE GOOGLE DRIVE ---
def get_drive_service():
    creds_json = json.loads(os.getenv('EE_CREDENTIALS').strip().strip('"'))
    creds = service_account.Credentials.from_service_account_info(
        creds_json, scopes=['https://www.googleapis.com/auth/drive.readonly']
    )
    return build('drive', 'v3', credentials=creds)

# --- 2. EXTRACT TEXT FROM PDF ---
def extract_text_from_pdf(file_content):
    reader = PyPDF2.PdfReader(io.BytesIO(file_content))
    text = ""
    for page in reader.pages:
        text += page.extract_text() + "\n"
    # We take the first 30,000 characters (usually enough for the abstract, exec summary, and location data)
    return text[:30000] 

# --- 3. AI TRANSLATION & GEO-EXTRACTION ---
def analyze_document_with_ai(text):
    prompt = """
    You are an expert Geological Intelligence AI. Read the following raw document extract.
    1. Translate the core findings into a highly professional English summary (under 4 sentences). Focus heavily on the specific minerals mentioned and the exact regions.
    2. Extract the primary geographical location. Provide an estimated Latitude and Longitude if exact coordinates are missing but a region, town, or mine is named.
    
    Return ONLY a valid JSON object in this exact format, nothing else:
    {"summary": "...", "lat": float, "lng": float}
    
    Document Text:
    """ + text

    try:
        response = model.generate_content(prompt)
        clean_json = response.text.replace('```json', '').replace('```', '').strip()
        return json.loads(clean_json)
    except Exception as e:
        logging.error(f"AI Analysis Failed: {e}")
        return {"summary": "Processing failed.", "lat": 0.0, "lng": 0.0}

# --- 4. MAIN PIPELINE ---
def run_ingestion_pipeline():
    logging.info("🚀 Starting Xeltis Data Lake Ingestion...")
    drive_service = get_drive_service()
    
    # Get all PDF files in the specific folder
    results = drive_service.files().list(
        q=f"'{FOLDER_ID}' in parents and mimeType='application/pdf'",
        fields="files(id, name)"
    ).execute()
    files = results.get('files', [])
    
    if not files:
        logging.warning("⚠️ No PDFs found in the XELTIS-DATA folder.")
        return

    for file in files:
        logging.info(f"📄 Processing: {file['name']}...")
        
        # Check if we already processed this exact file
        existing = supabase.table('geological_archives').select('id').eq('file_name', file['name']).execute()
        if len(existing.data) > 0:
            logging.info(f"⏭️ Skipping {file['name']}, already in Global Memory.")
            continue
            
        # Download File to memory
        logging.info("   ⬇️ Downloading from Drive...")
        request = drive_service.files().get_media(fileId=file['id'])
        fh = io.BytesIO()
        downloader = MediaIoBaseDownload(fh, request)
        done = False
        while not done:
            status, done = downloader.next_chunk()
        
        # Process Text
        raw_text = extract_text_from_pdf(fh.getvalue())
        if not raw_text.strip():
            logging.warning("   ⚠️ Could not read text from PDF (might be a scanned image).")
            continue
            
        # AI Analysis & Translation
        logging.info("   🧠 AI translating and extracting coordinates...")
        ai_data = analyze_document_with_ai(raw_text)
        
        # Generate Mathematical Vector (Embedding) for semantic search
        logging.info("   🔢 Generating Neural Vector...")
        embedding_result = genai.embed_content(
            model="models/text-embedding-004",
            content=ai_data["summary"],
            task_type="retrieval_document"
        )
        vector = embedding_result['embedding']
        
        # Save to Supabase Memory Bank
        supabase.table('geological_archives').insert({
            'file_name': file['name'],
            'summary': ai_data['summary'],
            'raw_text': raw_text[:3000], # Save a small snippet for debugging
            'embedding': vector,
            'extracted_lat': ai_data.get('lat', 0.0),
            'extracted_lng': ai_data.get('lng', 0.0)
        }).execute()
        
        logging.info(f"✅ Successfully ingested {file['name']} into Global Memory!\n")

    logging.info("🎉 INGESTION COMPLETE. All documents are now in the AI Memory Bank.")

if __name__ == '__main__':
    run_ingestion_pipeline()