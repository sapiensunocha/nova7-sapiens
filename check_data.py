import os
from supabase import create_client
from dotenv import load_dotenv

load_dotenv()

url = os.getenv('SUPABASE_URL')
key = os.getenv('SUPABASE_SERVICE_ROLE_KEY')
supabase = create_client(url, key)

# Coordinates from your WhatsApp screenshot
targets = [
    {'name': 'Bondo Area (Bas-Uele)', 'lat': 3.8131, 'lng': 23.6889},
    {'name': 'Poko Area (Bas-Uele)', 'lat': 3.1578, 'lng': 26.8964}
]

print("\n" + "="*50)
print("🔎 XELTIS GCLOUD DATA AVAILABILITY CHECK")
print("="*50)

for t in targets:
    try:
        # Search radius of 0.5 degrees (~55km)
        res = supabase.table('geo_document_matrix').select('title, primary_commodity') \
            .gte('latitude', t['lat'] - 0.5) \
            .lte('latitude', t['lat'] + 0.5) \
            .gte('longitude', t['lng'] - 0.5) \
            .lte('longitude', t['lng'] + 0.5) \
            .execute()
        
        count = len(res.data)
        print(f"\n📍 AREA: {t['name']}")
        print(f"   Coords: {t['lat']}, {t['lng']}")
        print(f"📊 FOUND: {count} historical records in Database.")
        
        if count > 0:
            for i, doc in enumerate(res.data[:3]):
                commodity = doc.get('primary_commodity', 'Unknown')
                title = doc.get('title', 'No Title')[:60]
                print(f"   {i+1}. [{commodity}] {title}...")
        else:
            print("   ⚠️ WARNING: AI has NO local historical data for this area yet.")
    except Exception as e:
        print(f"   ❌ Error checking {t['name']}: {e}")

print("\n" + "="*50 + "\n")
