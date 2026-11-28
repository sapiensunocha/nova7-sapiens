import os
import psycopg2
from dotenv import load_dotenv

load_dotenv()
conn = psycopg2.connect(
    host=os.getenv('DB_HOST'),
    port=os.getenv('DB_PORT'),
    database=os.getenv('DB_NAME'),
    user=os.getenv('DB_USER'),
    password=os.getenv('DB_PASS')
)
cur = conn.cursor()

# We are going to try a "Fuzzy" search to see what is actually retrievable
mineral = 'gold'
province = 'Haut-Uele'

query = """
    SELECT title, primary_commodity, region_province 
    FROM geo_document_matrix 
    WHERE (primary_commodity ILIKE %s) 
    AND (region_province ILIKE %s OR raw_text_content ILIKE %s);
"""

print(f"Searching for {mineral} in {province}...")
cur.execute(query, (f'%{mineral}%', f'%{province}%', f'%{province}%'))
results = cur.fetchall()

if not results:
    print("❌ NO MATCH FOUND. The query logic is too strict.")
else:
    print(f"✅ SUCCESS! Found {len(results)} matches.")
    for r in results:
        print(f" - {r[0]}")
