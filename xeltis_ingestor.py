import os
import re
import json
import time
import random
import sqlite3
import urllib.parse
from queue import Queue
from threading import Thread
from dotenv import load_dotenv

from curl_cffi import requests as cffi_requests
import requests as standard_requests

load_dotenv()
RAPIDAPI_KEY = os.getenv("RAPIDAPI_KEY", "YOUR_RAPID_API_KEY")
SCRAPERAPI_KEY = "bfb6c131cdaf35ab77300aeda06c47a5"
DB_NAME = "xeltis_national.db"

# 🛑 MASTER KILL-SWITCH: Set to True ONLY when you are ready to spend ScraperAPI credits
ALLOW_PREMIUM_CREDITS = False  

seen_ids = set()

# ======================
# DATABASE INITIALIZATION
# ======================
def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("""
    CREATE TABLE IF NOT EXISTS properties (
        id TEXT PRIMARY KEY,
        source TEXT,
        state TEXT,
        county TEXT,
        lat REAL,
        lng REAL,
        price TEXT,
        acreage REAL,
        price_per_acre REAL,
        status TEXT,
        last_seen REAL
    )
    """)
    conn.commit()
    conn.close()

def clean_number(value):
    if not value: return 0.0
    cleaned = re.sub(r'[^\d.]', '', str(value))
    return float(cleaned) if cleaned else 0.0

# ======================
# LANDWATCH EXTRACTION LOGIC (UPGRADED JSON PARSER)
# ======================
def scrape_landwatch(state_abbr, county_name):
    state_map_full = {v: k for k, v in US_STATES.items()}
    state_full = state_map_full.get(state_abbr, "").replace(" ", "-").lower()
    
    url = f"https://www.landwatch.com/{state_full}-land-for-sale/{county_name}-county"
    print(f"🌲 [LandWatch] Hunting in {county_name.title()}, {state_abbr}...")
    
    try:
        res = cffi_requests.get(url, impersonate="chrome110", timeout=15)
        if res.status_code != 200: return []

        # Bypass HTML completely and grab the raw React JSON payload
        match = re.search(r'<script id="__NEXT_DATA__" type="application/json">(.*?)</script>', res.text)
        if not match: 
            print("⚠️ [LandWatch] Could not find JSON payload. They may have served a Captcha.")
            return []

        data = json.loads(match.group(1))
        
        # Safely navigate LandWatch's JSON structure
        try:
            listings = data['props']['pageProps']['initialState']['search']['searchResults']['searchControls']['results']
        except KeyError:
            return []

        extracted = []
        for item in listings:
            try:
                acres = float(item.get('acres', 0))
                price = float(item.get('price', 0))
                price_per_acre = price / acres if acres > 0 else 0
                
                if acres < 30 or price_per_acre > 200000 or price == 0: continue
                
                lw_id = f"LW-{item.get('id', random.randint(1000,9999))}"
                if lw_id in seen_ids: continue
                seen_ids.add(lw_id)
                
                extracted.append({
                    "id": lw_id, "source": "Layer1-LandWatch", "state": state_abbr, "county": county_name.title(),
                    "lat": float(item.get('latitude', 0.0)), "lng": float(item.get('longitude', 0.0)),
                    "price": f"${int(price):,}", "acreage": round(acres, 2), "price_per_acre": round(price_per_acre, 2),
                    "status": "ACTIVE (LANDWATCH)", "last_seen": time.time()
                })
            except: continue
            
        print(f"✅ [LandWatch] Secured {len(extracted)} parcels.")
        return extracted
    except Exception as e:
        print(f"⚠️ LandWatch Scrape failed: {e}")
        return []

# ======================
# ZILLOW EXTRACTION LOGIC
# ======================
def build_zillow_url(state, county, page):
    query = {"pagination": {"currentPage": page}, "usersSearchTerm": f"{county} County, {state}", "filterState": {"isForSaleByAgent": {"value": True}}, "isListVisible": True}
    return f"https://www.zillow.com/homes/for_sale/?searchQueryState={urllib.parse.quote(json.dumps(query))}"

def parse_zillow_html(html_text, state, county, source_name):
    match = re.search(r'<script id="__NEXT_DATA__" type="application/json">(.*?)</script>', html_text)
    if not match: return []
    data = json.loads(match.group(1))
    results = data.get('props', {}).get('pageProps', {}).get('searchPageState', {}).get('cat1', {}).get('searchResults', {}).get('listResults', [])
    
    extracted = []
    for prop in (results or []):
        zpid = prop.get('zpid')
        if not zpid or zpid in seen_ids: continue
        home_info = prop.get('hdpData', {}).get('homeInfo', {}) if prop.get('hdpData') else {}
        raw_acres = clean_number(prop.get('lotAreaValue') or home_info.get('lotAreaValue'))
        unit = str(prop.get('lotAreaUnit') or home_info.get('lotAreaUnit') or '').lower()
        acres = (raw_acres / 43560.0) if 'sq' in unit else raw_acres
        price = clean_number(prop.get('price') or home_info.get('price') or 0.0)
        price_per_acre = (price / acres) if acres > 0 else 0

        if price == 0 or acres < 30 or price_per_acre > 200000: continue
        seen_ids.add(zpid)
        extracted.append({
            "id": f"ZPID-{zpid}", "source": source_name, "state": state.upper(), "county": county.title(),
            "lat": prop.get("latLong", {}).get("latitude", 0.0), "lng": prop.get("latLong", {}).get("longitude", 0.0),
            "price": f"${int(price):,}", "acreage": round(acres, 2), "price_per_acre": round(price_per_acre, 2),
            "status": "ACTIVE LISTING", "last_seen": time.time()
        })
    return extracted

# ======================
# DUAL-PLATFORM ORCHESTRATOR
# ======================
def scrape_region(state, county, page=1):
    all_found = []
    
    # 1. LANDWATCH FIRST (Free)
    if page == 1:
        all_found.extend(scrape_landwatch(state, county))
    
    # 2. ZILLOW
    print(f"📡 Zillow Target: {county.title()}, {state} | Page {page}")
    target_url = build_zillow_url(state, county, page)

    # Layer 1: Free CFFI Zillow
    try:
        res = cffi_requests.get(target_url, impersonate="chrome110", timeout=10)
        if res.status_code == 200:
            z_data = parse_zillow_html(res.text, state, county, "Layer1-Free")
            if z_data is not None:
                all_found.extend(z_data)
                print(f"✅ [Layer 1: FREE Zillow] Secured {len(z_data)} parcels.")
                return all_found 
    except: pass

    print("   ↳ Zillow Free Layer blocked.")

    # Layer 3: ScraperAPI (ONLY IF ALLOWED)
    if ALLOW_PREMIUM_CREDITS:
        print("   ↳ Spending Premium Credit (Layer 3)...")
        try:
            payload = {'api_key': SCRAPERAPI_KEY, 'url': target_url, 'premium': 'true', 'country_code': 'us'}
            res = standard_requests.get('https://api.scraperapi.com/', params=payload, timeout=60)
            if res.status_code == 200:
                z_data = parse_zillow_html(res.text, state, county, "Layer3-ScraperAPI")
                if z_data is not None:
                    all_found.extend(z_data)
                    print(f"✅ [Layer 3: ScraperAPI] Secured {len(z_data)} parcels.")
        except Exception as e: 
            print(f"❌ ScraperAPI Failed for {county}: {e}")
    else:
        print("   🔒 Premium Credits LOCKED. Skipping Zillow fallback.")
    
    return all_found

# ======================
# DB SAVER & WORKER
# ======================
def save(properties):
    if not properties: return
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    for p in properties:
        c.execute("""
        INSERT OR REPLACE INTO properties (id, source, state, county, lat, lng, price, acreage, price_per_acre, status, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (p['id'], p['source'], p['state'], p['county'], p['lat'], p['lng'], p['price'], p['acreage'], p['price_per_acre'], p['status'], p['last_seen']))
    conn.commit()
    conn.close()

def worker(queue):
    while True:
        job = queue.get()
        if job is None: break
        
        state, county, page = job
        data = scrape_region(state, county, page)
        
        if data: save(data)
            
        if not data or len(data) < 2:
            print(f"🛑 STOPPING {county.title()} (Page {page}).")
        else:
            queue.put((state, county, page + 1))
            
        time.sleep(random.uniform(1.0, 2.5))
        queue.task_done()

# ======================
# US CENSUS (SMART FILTER)
# ======================
US_STATES = {
    'Alabama': 'AL', 'Alaska': 'AK', 'Arizona': 'AZ', 'Arkansas': 'AR', 'California': 'CA',
    'Colorado': 'CO', 'Connecticut': 'CT', 'Delaware': 'DE', 'Florida': 'FL', 'Georgia': 'GA',
    'Hawaii': 'HI', 'Idaho': 'ID', 'Illinois': 'IL', 'Indiana': 'IN', 'Iowa': 'IA',
    'Kansas': 'KS', 'Kentucky': 'KY', 'Louisiana': 'LA', 'Maine': 'ME', 'Maryland': 'MD',
    'Massachusetts': 'MA', 'Michigan': 'MI', 'Minnesota': 'MN', 'Mississippi': 'MS', 'Missouri': 'MO',
    'Montana': 'MT', 'Nebraska': 'NE', 'Nevada': 'NV', 'New Hampshire': 'NH', 'New Jersey': 'NJ',
    'New Mexico': 'NM', 'New York': 'NY', 'North Carolina': 'NC', 'North Dakota': 'ND', 'Ohio': 'OH',
    'Oklahoma': 'OK', 'Oregon': 'OR', 'Pennsylvania': 'PA', 'Rhode Island': 'RI', 'South Carolina': 'SC',
    'South Dakota': 'SD', 'Tennessee': 'TN', 'Texas': 'TX', 'Utah': 'UT', 'Vermont': 'VT',
    'Virginia': 'VA', 'Washington': 'WA', 'West Virginia': 'WV', 'Wisconsin': 'WI', 'Wyoming': 'WY'
}

def get_smart_us_counties():
    print("🇺🇸 Fetching Census data to filter out dense urban areas...")
    url = "https://api.census.gov/data/2019/pep/population?get=NAME,POP&for=county:*"
    try:
        res = standard_requests.get(url, timeout=15).json()
        counties = []
        for row in res[1:]: 
            pop = int(row[1])
            if pop > 300000: continue
            
            parts = row[0].split(', ')
            if len(parts) == 2:
                state_abbr = US_STATES.get(parts[1])
                if state_abbr:
                    clean_county = re.sub(r'\s+(County|Parish|Borough|City|Census Area)$', '', parts[0], flags=re.IGNORECASE)
                    clean_county = clean_county.replace(' ', '-').replace("'", "").lower()
                    counties.append((state_abbr, clean_county))
                    
        print(f"✅ Filtered down to {len(counties)} high-probability rural counties.")
        random.shuffle(counties)
        return counties
    except:
        return [("VA", "loudoun"), ("TX", "blanco"), ("MT", "gallatin")] 

# ======================
# ORCHESTRATOR
# ======================
def print_dashboard():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("""SELECT state, count(*), max(datetime(last_seen, 'unixepoch', 'localtime')) FROM properties GROUP BY state ORDER BY count(*) DESC""")
    rows = c.fetchall()
    print("\n" + "="*50)
    print("📊 XELTIS NATIONAL FULFILLMENT")
    print("="*50)
    total = 0
    for r in rows:
        total += r[1]
        print(f"{r[0]:<5} | {r[1]:<8} parcels | Updated: {r[2]}")
    print("-" * 50)
    print(f"TOTAL HIGH-VALUE ASSETS: {total}")
    conn.close()

def run():
    print("🚀 INITIALIZING XELTIS TRIPLE-WATERFALL ENGINE...\n")
    init_db()
    queue = Queue()

    seeds = get_smart_us_counties()
    for s in seeds: queue.put((s[0], s[1], 1))

    threads = []
    # Reduced to 3 to be gentler on the free connection attempts
    for _ in range(3):
        t = Thread(target=worker, args=(queue,))
        t.start()
        threads.append(t)

    queue.join()
    for _ in threads: queue.put(None)
    for t in threads: t.join()
    
    print("\n🏁 NATIONAL INGESTION COMPLETE.")
    print_dashboard()

if __name__ == "__main__":
    run()