import os
import psycopg2
from dotenv import load_dotenv

load_dotenv()
try:
    conn = psycopg2.connect(
        host=os.getenv('DB_HOST'),
        port=os.getenv('DB_PORT', '5432'),
        database=os.getenv('DB_NAME'),
        user=os.getenv('DB_USER'),
        password=os.getenv('DB_PASS')
    )
    cur = conn.cursor()
    
    print("\n--- 👁️ PULLING 1 FULL ROW FROM THE MATRIX ---")
    
    # Grab the row with the longest raw text so we can see what the AI is actually reading
    cur.execute("""
        SELECT title, primary_commodity, region_province, raw_text_content 
        FROM geo_document_matrix 
        WHERE raw_text_content IS NOT NULL
        ORDER BY LENGTH(raw_text_content) DESC 
        LIMIT 1;
    """)
    record = cur.fetchone()
    
    if record:
        print(f"📌 TITLE: {record[0]}")
        print(f"🪨 COMMODITY: {record[1]}")
        print(f"📍 REGION: {record[2]}")
        print("-" * 50)
        print("📄 RAW TEXT (First 1500 characters):")
        print(f"{record[3][:1500]}")
        print("-" * 50)
        print(f"Total Text Length: {len(record[3])} characters.")
        
        if len(record[3]) < 300:
            print("\n🚨 WARNING: This text is incredibly short! The AI does not have enough context.")
    else:
        print("❌ Database is completely empty.")
        
except Exception as e:
    print(f"Error: {e}")
