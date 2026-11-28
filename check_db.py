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
    
    print("\n--- 🔎 CHECKING HAUT-UELE RECORDS ---")
    cur.execute("SELECT title, primary_commodity FROM geo_document_matrix WHERE raw_text_content ILIKE '%Haut-Uele%' OR region_province ILIKE '%Haut-Uele%';")
    records = cur.fetchall()
    
    if not records:
        print("❌ ZERO records found mentioning Haut-Uele.")
    else:
        print(f"✅ Found {len(records)} records for Haut-Uele:")
        for r in records:
            print(f"   -> Title: {r[0][:50]}... | Commodity: {r[1]}")

    print("\n--- 🔎 CHECKING ALL DRC RECORDS ---")
    cur.execute("SELECT count(*), primary_commodity FROM geo_document_matrix GROUP BY primary_commodity;")
    stats = cur.fetchall()
    for s in stats:
        print(f"   -> {s[0]} reports found for commodity: {s[1]}")
        
except Exception as e:
    print(f"Error: {e}")
