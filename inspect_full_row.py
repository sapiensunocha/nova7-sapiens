import os
import psycopg2
import psycopg2.extras
from dotenv import load_dotenv

load_dotenv()
try:
    # 1. Connect using RealDictCursor so we get column names automatically
    conn = psycopg2.connect(
        host=os.getenv('DB_HOST'),
        port=os.getenv('DB_PORT', '5432'),
        database=os.getenv('DB_NAME'),
        user=os.getenv('DB_USER'),
        password=os.getenv('DB_PASS')
    )
    cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    
    print("\n" + "="*60)
    print(" 👁️ PULLING 1 COMPLETE ROW (ALL COLUMNS) FROM THE MATRIX")
    print("="*60)
    
    # Grab the most data-rich row we have
    cur.execute("""
        SELECT * FROM geo_document_matrix 
        WHERE raw_text_content IS NOT NULL 
        ORDER BY LENGTH(raw_text_content) DESC 
        LIMIT 1;
    """)
    record = cur.fetchone()
    
    if record:
        for column_name, value in record.items():
            # Truncate the raw text just so it doesn't flood your screen, but print everything else fully
            if column_name == 'raw_text_content' and value:
                display_value = f"{str(value)[:200]}... [TEXT TRUNCATED FOR DISPLAY]"
            else:
                display_value = value
                
            print(f"{column_name.ljust(35)} | {display_value}")
            
        print("\n" + "="*60)
        print(f"Total Columns Retrieved: {len(record)}")
        print("="*60 + "\n")
    else:
        print("❌ Database is completely empty.")
        
except Exception as e:
    print(f"Error: {e}")
finally:
    if 'conn' in locals() and conn:
        conn.close()
