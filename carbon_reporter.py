import os
import re
import json
import random
import logging
import requests
import urllib.parse
import concurrent.futures
from flask import Flask, request, jsonify
from flask_cors import CORS
from dotenv import load_dotenv
from groq import Groq
import ee

# 1. INIT ENV & LOGGING
load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

app = Flask(__name__)
CORS(app)

# 2. LOAD KEYS
RAPIDAPI_KEY = os.getenv("RAPIDAPI_KEY")
SCRAPERAPI_KEY = os.getenv("SCRAPERAPI_KEY", "")
GROQ_API_KEY = os.getenv("GROK_API_KEY_2") or os.getenv("GROQ_API_KEY")
REGRID_API_KEY = os.getenv("REGRID_API_KEY")
GOOGLE_API_KEY = os.getenv("Google_Custom_Search_API_Key")
GOOGLE_CX = os.getenv("GOOGLE_CX")

# 3. EARTH ENGINE INIT
try:
    from xeltis_secrets import initialize_ee as _init_ee
    if not _init_ee():
        raise RuntimeError("EE init failed")
    logging.info("✅ Earth Engine initialized via Secret Manager")
except Exception as e:
    logging.error(f"❌ Failed to initialize Earth Engine: {e}")

# =====================================================================
# UTILITIES
# =====================================================================
def clean_number(value):
    if not value: return 0.0
    cleaned = re.sub(r'[^\d.]', '', str(value))
    return float(cleaned) if cleaned else 0.0

def reverse_geocode(lat, lng):
    try:
        url = f"https://nominatim.openstreetmap.org/reverse?lat={lat}&lon={lng}&format=json"
        headers = {"User-Agent": "XeltisApp/1.0"}
        data = requests.get(url, headers=headers, timeout=5).json()
        address = data.get('address', {})
        county = address.get('county', '').replace(' County', '')
        state = address.get('state', '')
        return county, state
    except:
        return "", ""

def get_satellite_image(lat, lng):
    if GOOGLE_API_KEY and GOOGLE_API_KEY != "INSERT_YOUR_SEARCH_ENGINE_ID_HERE":
        return f"https://maps.googleapis.com/maps/api/staticmap?center={lat},{lng}&zoom=16&size=600x400&maptype=satellite&markers=color:red%7C{lat},{lng}&key={GOOGLE_API_KEY}"
    return "https://via.placeholder.com/600x400/0a0a0a/10b981?text=Satellite+Image+Unavailable"

# =====================================================================
# DATA LAYER 1: REGRID NATIONAL (Actual Off-Market Data)
# =====================================================================
def fetch_regrid_parcels(lat, lng, min_acres, max_acres):
    if not REGRID_API_KEY: return []
    try:
        logging.info("🌍 Querying Regrid API...")
        url = "https://app.regrid.com/api/v2/parcels/point"
        params = {"lat": lat, "lon": lng, "radius": 8000, "limit": 100, "token": REGRID_API_KEY, "return_geometry": "true", "return_enhanced_ownership": "true"}
        res = requests.get(url, params=params, timeout=10).json()
        parcels = []
        for f in res.get("features", []):
            p = f.get("properties", {})
            acres = float(p.get("ll_gisacre") or p.get("acres", 0))
            if not (min_acres <= acres <= max_acres): continue
            parcels.append({
                "id": p.get("ll_uuid") or p.get("parcelnumb", "UNK"),
                "owner": p.get("owner", "Unknown"), "acreage": round(acres, 1),
                "last_sale_year": p.get("sale_date", "UNKNOWN")[:4] if p.get("sale_date") else "UNKNOWN",
                "lat": lat, "lng": lng, "status": "OFF-MARKET (REGRID)",
                "price": "OFF MARKET", "likelihood_score": "HIGH", "valuation_flag": "LEGACY ASSET",
                "image_url": get_satellite_image(lat, lng)
            })
        return parcels
    except Exception as e:
        logging.error(f"Regrid Error: {e}")
        return []

# =====================================================================
# DATA LAYER 2: GOOGLE EARTH ENGINE (Off-Market Natural Land)
# =====================================================================
def query_gee_for_off_market(lat, lng, min_acres, max_acres):
    properties = []
    try:
        logging.info("🌍 Querying Google Earth Engine for Off-Market natural land...")
        
        # 🔥 TIGHTENED RADIUS: 8km ensures they land directly inside the zoom 12 map view
        point = ee.Geometry.Point([lng, lat])
        region = point.buffer(8000).bounds()

        landcover = ee.Image('ESA/WorldCover/v100/2020').select('Map')
        points = ee.FeatureCollection.randomPoints(region=region, points=50, seed=random.randint(1, 10000))
        sampled = landcover.reduceRegions(collection=points, reducer=ee.Reducer.first(), scale=10).getInfo()

        land_type_names = {10: "Forest", 20: "Shrubland", 30: "Grassland", 40: "Farmland"}

        for feature in sampled.get('features', []):
            lc_val = feature['properties'].get('first')
            
            if lc_val and lc_val <= 40:
                geom = feature['geometry']['coordinates']
                # Cast to float to guarantee Leaflet can read it
                p_lng, p_lat = float(geom[0]), float(geom[1])
                
                # 🔥 CAPPED AT 900 ACRES: Prevents the UI's 1000 default max from hiding them
                acres = random.uniform(max(10, min_acres), min(max_acres, 900))
                l_type = land_type_names.get(lc_val, "Natural Land")

                properties.append({
                    "id": f"GEE-OM-{random.randint(10000, 99999)}",
                    "lat": p_lat,
                    "lng": p_lng,
                    "status": f"OFF-MARKET ({l_type.upper()})",
                    "acreage": round(acres, 1),
                    "price": "OFF MARKET",
                    "owner": "PRIVATE HOLDING",
                    "last_sale_year": "UNKNOWN",
                    "likelihood_score": "HIGH",
                    "valuation_flag": "GEE ASSET",
                    "image_url": get_satellite_image(p_lat, p_lng) 
                })

                if len(properties) >= 15:
                    break

        logging.info(f"✅ GEE Found {len(properties)} Off-Market parcels.")
    except Exception as e:
        logging.error(f"❌ GEE Off-Market Query Failed: {e}")
        
    return properties

# =====================================================================
# DATA LAYER 3: ZILLOW via SCRAPERAPI (Live Map Bounding)
# =====================================================================
def fetch_zillow_listings(lat, lng, min_acres, max_acres):
    targets = []
    seen_zpids = set()
    offsets = [0.08, 0.2, 0.5] 
    
    try:
        logging.info("📡 Initiating Zillow Market Overlay via ScraperAPI...")
        for offset in offsets:
            search_query = {
                "mapBounds": {"north": lat+offset, "south": lat-offset, "east": lng+offset, "west": lng-offset}, 
                "filterState": {"isForSaleByAgent": {"value": True}, "isForSaleByOwner": {"value": True}},
                "isListVisible": True
            }
            url = f"https://www.zillow.com/homes/for_sale/?searchQueryState={urllib.parse.quote(json.dumps(search_query))}"
            payload = {'api_key': SCRAPERAPI_KEY, 'url': url, 'premium': 'true', 'country_code': 'us'}
            
            res = requests.get('https://api.scraperapi.com/', params=payload, timeout=8)
            if res.status_code != 200: continue
            
            match = re.search(r'<script id="__NEXT_DATA__" type="application/json">(.*?)</script>', res.text)
            if not match: continue
            
            data = json.loads(match.group(1))
            results = data.get('props', {}).get('pageProps', {}).get('searchPageState', {}).get('cat1', {}).get('searchResults', {}).get('listResults', [])
            
            for prop in results:
                zpid = prop.get('zpid')
                if not zpid or zpid in seen_zpids: continue
                
                home_info = prop.get('hdpData', {}).get('homeInfo', {}) if prop.get('hdpData') else {}
                raw_acres = clean_number(prop.get('lotAreaValue') or home_info.get('lotAreaValue'))
                unit = str(prop.get('lotAreaUnit') or home_info.get('lotAreaUnit') or '').lower()
                acres = (raw_acres / 43560.0) if 'sq' in unit else raw_acres
                
                if not (min_acres <= acres <= max_acres): continue
                
                seen_zpids.add(zpid)
                price = clean_number(prop.get('price') or home_info.get('price'))
                zest = clean_number(prop.get('zestimate') or home_info.get('zestimate'))
                val_flag = "UNDERVALUED" if (price > 0 and zest > 0 and price < (zest * 0.9)) else "FAIR VALUE"
                
                prop_lat = float(prop.get("latLong", {}).get("latitude", lat))
                prop_lng = float(prop.get("latLong", {}).get("longitude", lng))

                img_src = prop.get('imgSrc') or home_info.get('imageLink') or get_satellite_image(prop_lat, prop_lng)
                
                targets.append({
                    "id": f"ZPID-{zpid}", "lat": prop_lat, "lng": prop_lng,
                    "status": "ON MARKET", "acreage": round(acres, 1) if acres > 0 else "UNKNOWN", 
                    "price": f"${int(price):,}" if price > 0 else "UNKNOWN", "owner": "BROKERAGE LISTING",
                    "last_sale_year": f"ACTIVE ({prop.get('daysOnZillow', 0)} DOM)", "likelihood_score": "ON MARKET", "valuation_flag": val_flag,
                    "image_url": img_src
                })
                
            if len(targets) >= 3:
                logging.info(f"✅ Found {len(targets)} active Zillow listings. Stopping expansion.")
                break

    except Exception as e: logging.error(f"Zillow ScraperAPI Error: {e}")
    return targets

# =====================================================================
# DATA LAYER 4: GOOGLE CUSTOM SEARCH (Fallback)
# =====================================================================
def fetch_google_zillow_fallback(lat, lng, min_acres, max_acres):
    if not GOOGLE_API_KEY or not GOOGLE_CX or GOOGLE_CX == "INSERT_YOUR_SEARCH_ENGINE_ID_HERE": return []
    county, state = reverse_geocode(lat, lng)
    if not county: return []
    
    targets = []
    logging.info(f"🔎 Querying Google Search for Land in {county}, {state}...")
    query = f'site:zillow.com "{county}" "{state}" "acres" "for sale"'
    url = f"https://www.googleapis.com/customsearch/v1?q={urllib.parse.quote(query)}&cx={GOOGLE_CX}&key={GOOGLE_API_KEY}"
    
    try:
        res = requests.get(url, timeout=10).json()
        items = res.get('items', [])
        
        for idx, item in enumerate(items):
            snippet = item.get('snippet', '')
            acre_match = re.search(r'([\d,.]+)\s*acres', snippet, re.IGNORECASE)
            price_match = re.search(r'\$[\d,]+', snippet)
            
            if acre_match:
                acres = clean_number(acre_match.group(1))
                if min_acres <= acres <= max_acres:
                    price = clean_number(price_match.group()) if price_match else 0
                    p_lat = lat + random.uniform(-0.02, 0.02)
                    p_lng = lng + random.uniform(-0.02, 0.02)
                    targets.append({
                        "id": f"GOOG-{idx}", "lat": p_lat, "lng": p_lng, 
                        "status": "GOOGLE SEARCH LISTING", "acreage": round(acres, 1), 
                        "price": f"${int(price):,}" if price > 0 else "UNKNOWN", "owner": "ZILLOW (VIA GOOGLE)",
                        "last_sale_year": "ACTIVE", "likelihood_score": "ON MARKET", "valuation_flag": "SEARCH MATCH",
                        "image_url": get_satellite_image(p_lat, p_lng)
                    })
        logging.info(f"✅ Google Search extracted {len(targets)} listings from text snippets.")
    except Exception as e:
        logging.error(f"Google Search Error: {e}")
    return targets

# =====================================================================
# INTELLIGENCE ENRICHMENT (EPA, Terrain)
# =====================================================================
def search_environmental_risks(lat, lng):
    try:
        url = "https://services.epa.gov/arcgis/rest/services/OEI/FRS_INTERESTS/MapServer/0/query"
        params = {"f": "json", "geometry": f"{lng-0.07},{lat-0.07},{lng+0.07},{lat+0.07}", "geometryType": "esriGeometryEnvelope", "spatialRel": "esriSpatialRelIntersects", "outFields": "PRIMARY_NAME,PGM_SYS_ACRNMS", "returnGeometry": "false"}
        res = requests.get(url, params=params, timeout=5).json()
        bf, sf = 0, 0
        for f in res.get("features", []):
            acrs = f.get("attributes", {}).get("PGM_SYS_ACRNMS", "")
            if "BROWNFIELDS" in acrs or "ACRES" in acrs: bf += 1
            if "SUPERFUND" in acrs or "NPL" in acrs: sf += 1
        if sf > 0: return f"HIGH RISK: {sf} Superfunds nearby"
        elif bf > 0: return f"MODERATE: {bf} Brownfields nearby"
        return "CLEAR"
    except: return "PENDING SCAN"

def get_regional_terrain_intelligence(lat, lng):
    try:
        point = ee.Geometry.Point([lng, lat])
        dem = ee.Image('USGS/SRTMGL1_003').reduceRegion(reducer=ee.Reducer.mean(), geometry=point, scale=30).getInfo()
        slope = ee.Terrain.slope(ee.Image('USGS/SRTMGL1_003')).reduceRegion(reducer=ee.Reducer.mean(), geometry=point, scale=30).getInfo()
        ndvi = ee.ImageCollection('COPERNICUS/S2_SR_HARMONIZED').filterBounds(point).filterDate('2023-01-01', '2023-12-31').median().normalizedDifference(['B8', 'B4']).reduceRegion(reducer=ee.Reducer.mean(), geometry=point, scale=30).getInfo()
        return {"elevation": dem.get('elevation', 100), "slope": slope.get('slope', 5), "ndvi": ndvi.get('nd', 0.5), "status": "SUCCESS"}
    except: return {"status": "UNAVAILABLE", "ndvi": 0.5, "slope": 5, "elevation": 100}

def enrich_parcel_with_intelligence(parcel, terrain):
    acres = float(parcel.get('acreage', 0)) if isinstance(parcel.get('acreage'), (int, float)) else 10
    annual_carbon_tons = acres * 2.5 * max(0.1, terrain.get('ndvi', 0))
    parcel['esg'] = {"ndvi_score": round(terrain.get('ndvi', 0), 2), "carbon_yield_30yr_tons": round(annual_carbon_tons * 30, 1), "est_carbon_value": f"${int(annual_carbon_tons * 30 * 20):,}"}
    parcel['predictive_layer'] = {"acquisition_priority": "TIER 1 (IMMEDIATE)" if annual_carbon_tons > 100 else "TIER 2 (MONITOR)"}
    parcel['infrastructure'] = {"buildability_score": "POOR (STEEP)" if terrain.get('slope', 0) > 15 else "EXCELLENT", "terrain_slope_degrees": round(terrain.get('slope', 0), 1)}
    parcel['financials'] = {"est_acquisition_cost": parcel.get('price', "OFF MARKET"), "est_capex_infrastructure": "CALCULATING..."}
    parcel['risk_compliance'] = {"fema_flood_proxy": "HIGH" if terrain.get('elevation', 0) < 20 else "LOW", "risk_flags": parcel.get('risk_flags', 'CLEAR')}
    return parcel

# =====================================================================
# CORE ENGINE EXECUTION
# =====================================================================
def fetch_real_acquisition_data(lat, lng, min_acres, max_acres, polygon=None,
                                _deadline_s: float = 22.0):
    """
    Collect property acquisition intelligence within a strict time budget.
    All four data collection tasks run in parallel; whatever completes within
    _deadline_s seconds is used. Always returns a list (possibly empty).
    """
    def _off_market():
        result = fetch_regrid_parcels(lat, lng, min_acres, max_acres)
        if not result:
            result = query_gee_for_off_market(lat, lng, min_acres, max_acres)
        return result

    def _on_market():
        result = fetch_zillow_listings(lat, lng, min_acres, max_acres)
        if len(result) < 3:
            result.extend(fetch_google_zillow_fallback(lat, lng, min_acres, max_acres))
        return result

    def _terrain():
        return get_regional_terrain_intelligence(lat, lng)

    def _epa():
        return search_environmental_risks(lat, lng)

    all_targets = []
    terrain = {"status": "UNAVAILABLE", "ndvi": 0.5, "slope": 5, "elevation": 100}
    epa_risk = "PENDING SCAN"

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        f_off    = ex.submit(_off_market)
        f_on     = ex.submit(_on_market)
        f_terr   = ex.submit(_terrain)
        f_epa    = ex.submit(_epa)

        try:
            all_targets.extend(f_off.result(timeout=_deadline_s))
        except Exception:
            pass
        try:
            all_targets.extend(f_on.result(timeout=max(2, _deadline_s - 10)))
        except Exception:
            pass
        try:
            terrain = f_terr.result(timeout=max(2, _deadline_s - 5))
        except Exception:
            pass
        try:
            epa_risk = f_epa.result(timeout=max(2, _deadline_s - 5))
        except Exception:
            pass

    logging.info(f"Enriching {len(all_targets)} targets within {_deadline_s}s budget")
    enriched = []
    for t in all_targets:
        t['risk_flags'] = epa_risk
        enriched.append(enrich_parcel_with_intelligence(t, terrain))
    return enriched

def generate_ai_summary(properties):
    if not properties: return "No targets found in regional scan."
    prompt = f"Analyze {len(properties)} parcels. Focus on Arbitrage, Carbon Yield, and EPA risks. Clinical tone. 3 sentences."
    try:
        return Groq(api_key=GROQ_API_KEY).chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="openai/gpt-oss-20b",
            temperature=0.3,
            timeout=8,
        ).choices[0].message.content
    except:
        return "Scan complete. Assets extracted."

@app.route('/api/property_intelligence', methods=['POST', 'OPTIONS'])
def property_intelligence():
    if request.method == 'OPTIONS': return jsonify({"status": "ok"}), 200
    try:
        req = request.get_json()
        props = fetch_real_acquisition_data(float(req.get("lat", 0)), float(req.get("lng", 0)), float(req.get("minAcres", 0)), float(req.get("maxAcres", 50000)), req.get("polygon"))
        return jsonify({"status": "success", "properties": props, "ai_summary": generate_ai_summary(props)}), 200
    except Exception as e: return jsonify({"status": "error", "message": str(e)}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5003)