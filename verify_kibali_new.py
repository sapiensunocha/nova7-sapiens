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

print("\n--- 🕵️ ANALYZING NEWEST KIBALI DATA ---")
cur.execute("""
    SELECT title, average_grade, estimated_ore_tonnage, rock_types_lithology, geological_formation_name, mineral_intercept_depth
    FROM geo_document_matrix 
    WHERE raw_text_content ILIKE '%Kibali%' OR title ILIKE '%Kibali%'
    ORDER BY created_at DESC 
    LIMIT 5;
""")
rows = cur.fetchall()

if rows:
    for i, r in enumerate(rows):
        print(f"\n📄 Document {i+1}: {r['title']}")
        print("-" * 50)
        for col, val in r.items():
            if col == 'title': continue
            status = "✅ FILLED" if val and str(val).strip() != "" and val != "None" and val != "[]" else "❌ EMPTY"
            print(f"{col.ljust(30)} | {str(val).ljust(20)} | {status}")
else:
    print("❌ Could not find any Kibali rows.")
