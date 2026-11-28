import os
import psycopg2
import psycopg2.extras
from dotenv import load_dotenv

load_dotenv()
conn = psycopg2.connect(
    host=os.getenv('DB_HOST'),
    port=os.getenv('DB_PORT'),
    database=os.getenv('DB_NAME'),
    user=os.getenv('DB_USER'),
    password=os.getenv('DB_PASS')
)
cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)

print("\n--- 🕵️ ANALYZING KIBALI DATA QUALITY ---")
cur.execute("""
    SELECT title, average_grade, estimated_ore_tonnage, rock_types_lithology, geological_formation_name, mineral_intercept_depth
    FROM geo_document_matrix 
    WHERE title ILIKE '%Kibali%' 
    LIMIT 1;
""")
r = cur.fetchone()

if r:
    for col, val in r.items():
        status = "✅ FILLED" if val and str(val).strip() != "" and val != "None" else "❌ EMPTY"
        print(f"{col.ljust(30)} | {str(val).ljust(20)} | {status}")
else:
    print("❌ Could not find the Kibali row.")
