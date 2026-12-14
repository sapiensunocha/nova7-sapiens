"""
NOVA7 Scientific Reference Database Builder — v2
Builds a 1000+ location quality-controlled reference dataset from USGS MRDS.

Outputs:
  calibration/data/reference_db_v2.json   — full reference dataset
  calibration/data/reference_db_v2_summary.txt — statistics
"""

import json
import random
import math
from pathlib import Path

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
MRDS_CSV = "/Users/sapiensndatabaye/GIF MAPS/mrds_minerals.csv"
OUT_DIR = Path("/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/calibration/data")
OUT_DIR.mkdir(parents=True, exist_ok=True)

TARGET_POSITIVES = 700
TARGET_NEGATIVES = 350
RANDOM_SEED = 42
random.seed(RANDOM_SEED)

# Metallic commodities we care about — mapped to NOVA7 canonical names
COMMODITY_MAP = {
    # Gold family
    "Gold": "gold",
    "Gold, Silver": "gold",
    "Gold, Copper": "gold",
    "Gold, Copper, Silver": "gold",
    "Silver, Gold": "gold",
    # Copper family
    "Copper": "copper",
    "Copper, Gold": "copper",
    "Copper, Molybdenum": "copper",
    "Copper, Zinc": "copper",
    "Copper, Lead, Zinc": "copper",
    "Molybdenum, Copper": "copper",
    # Iron
    "Iron": "iron",
    # Uranium
    "Uranium": "uranium",
    "Uranium, Vanadium": "uranium",
    "Thorium": "uranium",
    # REE / Critical minerals
    "REE": "ree",
    "Rare-Earth Elements": "ree",
    "Niobium": "ree",
    "Niobium, Tantalum": "ree",
    # Lithium
    "Lithium": "lithium",
    # Cobalt
    "Cobalt": "cobalt",
    "Cobalt, Copper": "cobalt",
    "Nickel, Cobalt": "cobalt",
    # Nickel
    "Nickel": "nickel",
    "Nickel, Copper": "nickel",
    "Nickel, Copper, Cobalt": "nickel",
    # Chromium / PGE
    "Chromium": "chromium",
    "Platinum-Group Elements": "pgm",
    "Platinum": "pgm",
    "Palladium": "pgm",
    # Zinc / Lead / Silver
    "Zinc": "zinc_lead",
    "Lead": "zinc_lead",
    "Lead, Zinc": "zinc_lead",
    "Zinc, Lead": "zinc_lead",
    "Silver": "silver",
    "Lead, Silver": "silver",
    "Silver, Lead": "silver",
    # Manganese
    "Manganese": "manganese",
    # Tin / Tungsten
    "Tin": "tin_tungsten",
    "Tungsten": "tin_tungsten",
    "Tin, Tungsten": "tin_tungsten",
    # Titanium / Vanadium
    "Titanium": "titanium",
    "Vanadium": "titanium",
    # Diamonds
    "Diamonds": "diamonds",
    "Diamond": "diamonds",
}

# High-quality dev_stat values (confirmed mineral deposit activity)
POSITIVE_DEV_STATS = {"Producer", "Past Producer"}

# MRDS score quality: A=excellent, B=good, C=acceptable, D=poor, E=questionable
POSITIVE_MIN_SCORE = {"A", "B", "C"}  # include C for coverage

# Countries to cap (USA dominates MRDS — cap per country for geographic diversity)
MAX_PER_COUNTRY = 40
MAX_PER_COMMODITY = 120  # prevent gold from dominating

# ---------------------------------------------------------------------------
# Hardcoded negative controls — geologically barren, diverse land-cover
# ---------------------------------------------------------------------------
NEGATIVE_CONTROLS = [
    # === DESERTS (arid, non-mineralised) ===
    {"name": "Central Sahara", "lat": 23.0, "lng": 12.5, "land_cover": "desert_sand", "country": "Libya", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Namib Sand Sea", "lat": -24.7, "lng": 15.3, "land_cover": "desert_sand", "country": "Namibia", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Rub al Khali South", "lat": 20.5, "lng": 51.0, "land_cover": "desert_sand", "country": "Saudi Arabia", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Rub al Khali North", "lat": 22.5, "lng": 50.0, "land_cover": "desert_sand", "country": "Saudi Arabia", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Simpson Desert Core", "lat": -25.0, "lng": 136.8, "land_cover": "desert_sand", "country": "Australia", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Gobi Desert Mongolia", "lat": 43.5, "lng": 103.0, "land_cover": "desert_sand", "country": "Mongolia", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Taklamakan Desert", "lat": 39.5, "lng": 83.0, "land_cover": "desert_sand", "country": "China", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Atacama Hyperarid Core", "lat": -24.0, "lng": -69.5, "land_cover": "desert_sand", "country": "Chile", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Great Sandy Desert", "lat": -21.5, "lng": 123.5, "land_cover": "desert_sand", "country": "Australia", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Saharan Erg Oriental", "lat": 29.5, "lng": 7.5, "land_cover": "desert_sand", "country": "Algeria", "label": 0, "confidence": "high", "source": "curated"},

    # === TROPICAL FOREST (non-mineralised) ===
    {"name": "Amazon Basin Central", "lat": -3.5, "lng": -62.0, "land_cover": "tropical_forest", "country": "Brazil", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Amazon Basin West", "lat": -4.0, "lng": -73.0, "land_cover": "tropical_forest", "country": "Peru", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "Congo Basin Central", "lat": -1.0, "lng": 24.0, "land_cover": "tropical_forest", "country": "DRC", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Congo Basin North", "lat": 1.5, "lng": 18.5, "land_cover": "tropical_forest", "country": "DRC", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Borneo Forest Kalimantan", "lat": 0.5, "lng": 113.5, "land_cover": "tropical_forest", "country": "Indonesia", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Sumatra Interior Forest", "lat": -1.5, "lng": 102.5, "land_cover": "tropical_forest", "country": "Indonesia", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "Cameroon Rainforest", "lat": 3.5, "lng": 12.5, "land_cover": "tropical_forest", "country": "Cameroon", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Guinea Rainforest", "lat": 8.5, "lng": -10.5, "land_cover": "tropical_forest", "country": "Guinea", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Myanmar Interior Forest", "lat": 19.5, "lng": 97.0, "land_cover": "tropical_forest", "country": "Myanmar", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "New Guinea Highland Forest", "lat": -5.5, "lng": 143.5, "land_cover": "tropical_forest", "country": "Papua New Guinea", "label": 0, "confidence": "high", "source": "curated"},

    # === AGRICULTURAL (non-mineralised) ===
    {"name": "Iowa Corn Belt", "lat": 41.8, "lng": -93.5, "land_cover": "agriculture", "country": "United States", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Loire Valley Vineyards", "lat": 47.4, "lng": 0.6, "land_cover": "agriculture", "country": "France", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Nile Delta Egypt", "lat": 30.8, "lng": 31.0, "land_cover": "agriculture", "country": "Egypt", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Paris Basin Wheat", "lat": 48.5, "lng": 2.5, "land_cover": "agriculture", "country": "France", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Mississippi Delta Louisiana", "lat": 32.0, "lng": -91.0, "land_cover": "agriculture", "country": "United States", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Ganges Plain India", "lat": 26.5, "lng": 80.5, "land_cover": "agriculture", "country": "India", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Yellow River Plain China", "lat": 35.5, "lng": 115.0, "land_cover": "agriculture", "country": "China", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Pampas Argentina", "lat": -34.5, "lng": -61.0, "land_cover": "agriculture", "country": "Argentina", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Ukraine Wheat Belt", "lat": 49.0, "lng": 32.0, "land_cover": "agriculture", "country": "Ukraine", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Mekong Delta Vietnam", "lat": 10.5, "lng": 106.0, "land_cover": "agriculture", "country": "Vietnam", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Rhine Valley Germany", "lat": 49.5, "lng": 8.3, "land_cover": "agriculture", "country": "Germany", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Po Valley Italy", "lat": 44.8, "lng": 10.5, "land_cover": "agriculture", "country": "Italy", "label": 0, "confidence": "high", "source": "curated"},

    # === URBAN (non-mineralised) ===
    {"name": "Kinshasa Urban Core", "lat": -4.32, "lng": 15.32, "land_cover": "urban", "country": "DRC", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Nairobi CBD", "lat": -1.29, "lng": 36.82, "land_cover": "urban", "country": "Kenya", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Dakar Urban", "lat": 14.72, "lng": -17.47, "land_cover": "urban", "country": "Senegal", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Lagos Urban", "lat": 6.45, "lng": 3.4, "land_cover": "urban", "country": "Nigeria", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Cairo Urban", "lat": 30.06, "lng": 31.25, "land_cover": "urban", "country": "Egypt", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Karachi Urban", "lat": 24.86, "lng": 67.01, "land_cover": "urban", "country": "Pakistan", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Dhaka Urban", "lat": 23.73, "lng": 90.4, "land_cover": "urban", "country": "Bangladesh", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Manila Urban", "lat": 14.6, "lng": 120.98, "land_cover": "urban", "country": "Philippines", "label": 0, "confidence": "high", "source": "curated"},

    # === GRASSLAND / SAVANNA (non-mineralised) ===
    {"name": "Karoo Basin Barren", "lat": -32.5, "lng": 22.0, "land_cover": "grassland", "country": "South Africa", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "Central Sahel Niger", "lat": 15.5, "lng": 7.5, "land_cover": "grassland", "country": "Niger", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "Mongolian Steppe", "lat": 47.5, "lng": 103.5, "land_cover": "grassland", "country": "Mongolia", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "Kazakh Steppe", "lat": 50.5, "lng": 68.0, "land_cover": "grassland", "country": "Kazakhstan", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "Cerrado Barren Brazil", "lat": -14.5, "lng": -49.0, "land_cover": "grassland", "country": "Brazil", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "Australian Outback Grassland", "lat": -28.5, "lng": 143.5, "land_cover": "grassland", "country": "Australia", "label": 0, "confidence": "medium", "source": "curated"},

    # === WATER BODIES (ocean/lake, should score 0) ===
    {"name": "South Atlantic Ocean", "lat": -15.0, "lng": -25.0, "land_cover": "water", "country": "International Waters", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Pacific Ocean Mid", "lat": -5.0, "lng": -145.0, "land_cover": "water", "country": "International Waters", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Lake Victoria Centre", "lat": -1.0, "lng": 33.0, "land_cover": "water", "country": "Uganda/Kenya/Tanzania", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Arctic Ocean", "lat": 82.0, "lng": 15.0, "land_cover": "water", "country": "International Waters", "label": 0, "confidence": "high", "source": "curated"},

    # === TEMPERATE FOREST (barren geology) ===
    {"name": "Siberian Taiga", "lat": 60.5, "lng": 90.0, "land_cover": "temperate_forest", "country": "Russia", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "Scandinavian Forest Barren", "lat": 62.5, "lng": 14.0, "land_cover": "temperate_forest", "country": "Sweden", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "Canadian Shield Barren", "lat": 55.5, "lng": -84.0, "land_cover": "temperate_forest", "country": "Canada", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "Appalachian Shale", "lat": 37.5, "lng": -82.0, "land_cover": "temperate_forest", "country": "United States", "label": 0, "confidence": "medium", "source": "curated"},

    # === TUNDRA / ICE ===
    {"name": "Greenland Ice Sheet", "lat": 72.5, "lng": -40.0, "land_cover": "ice_snow", "country": "Greenland", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Antarctic Ice Sheet", "lat": -78.0, "lng": -60.0, "land_cover": "ice_snow", "country": "Antarctica", "label": 0, "confidence": "high", "source": "curated"},
    {"name": "Siberian Tundra", "lat": 71.0, "lng": 95.0, "land_cover": "tundra", "country": "Russia", "label": 0, "confidence": "medium", "source": "curated"},
    {"name": "Alaska Tundra Barren", "lat": 69.5, "lng": -160.0, "land_cover": "tundra", "country": "United States", "label": 0, "confidence": "medium", "source": "curated"},
]


def classify_deposit_type(row):
    """Infer deposit type from MRDS model and commodity fields."""
    model = str(row.get("model", "")).lower()
    dep_type = str(row.get("dep_type", "")).lower()
    commod = str(row.get("commod1", "")).lower()

    if "porphyry" in model or "porphyry" in dep_type:
        return "porphyry"
    elif "orogenic" in model or "lode" in model or "vein" in dep_type:
        return "orogenic_vein"
    elif "epithermal" in model or "epithermal" in dep_type:
        return "epithermal"
    elif "placer" in model or "alluvial" in dep_type:
        return "placer"
    elif "carlin" in model:
        return "carlin"
    elif "sediment" in model or "strata" in dep_type:
        return "sediment_hosted"
    elif "bif" in model or "iron formation" in dep_type:
        return "bif_iron"
    elif "laterite" in model:
        return "laterite"
    elif "skarn" in model:
        return "skarn"
    elif "kimberlite" in model or "kimberlite" in dep_type:
        return "kimberlite"
    elif "vms" in model or "volcanogenic" in model:
        return "vms"
    elif "mss" in model or "mvt" in model:
        return "mvt"
    elif "brine" in model or "salar" in dep_type:
        return "brine_salar"
    elif "pegmatite" in model:
        return "pegmatite"
    elif "ophiolite" in model or "chromite" in dep_type:
        return "ophiolite_chromite"
    else:
        return "unknown"


def haversine_km(lat1, lng1, lat2, lng2):
    """Distance in km between two lat/lng points."""
    R = 6371
    dlat = math.radians(lat2 - lat1)
    dlng = math.radians(lng2 - lng1)
    a = math.sin(dlat/2)**2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlng/2)**2
    return 2 * R * math.asin(math.sqrt(a))


def build_positives():
    """Load MRDS, filter, deduplicate, balance, and return positive records."""
    import csv

    print("Loading MRDS CSV...")
    records = []
    with open(MRDS_CSV, encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            records.append(row)
    print(f"  Loaded {len(records):,} raw records")

    # Filter step 1: commodity must be metallic
    filtered = []
    for r in records:
        comm = r.get("commod1", "")
        if comm not in COMMODITY_MAP:
            continue
        filtered.append(r)
    print(f"  After commodity filter: {len(filtered):,}")

    # Filter step 2: dev_stat must be Producer or Past Producer
    filtered = [r for r in filtered if r.get("dev_stat", "") in POSITIVE_DEV_STATS]
    print(f"  After dev_stat filter: {len(filtered):,}")

    # Filter step 3: score quality
    filtered = [r for r in filtered if r.get("score", "") in POSITIVE_MIN_SCORE]
    print(f"  After score filter: {len(filtered):,}")

    # Filter step 4: valid coordinates
    valid = []
    for r in filtered:
        try:
            lat = float(r["latitude"])
            lng = float(r["longitude"])
            if abs(lat) < 0.1 and abs(lng) < 0.1:
                continue  # null island
            if abs(lat) > 85:
                continue  # polar
            valid.append((lat, lng, r))
        except (ValueError, KeyError):
            continue
    print(f"  After coordinate filter: {len(valid):,}")

    # Balance: cap per country and per commodity
    country_counts = {}
    commodity_counts = {}
    final = []

    # Shuffle for random selection within caps
    random.shuffle(valid)

    # Prefer score A/B over C
    def score_priority(item):
        s = item[2].get("score", "C")
        return {"A": 0, "B": 1, "C": 2}.get(s, 3)

    valid.sort(key=score_priority)

    for lat, lng, r in valid:
        country = r.get("country", "Unknown")
        comm = COMMODITY_MAP[r["commod1"]]
        cc = country_counts.get(country, 0)
        cmc = commodity_counts.get(comm, 0)
        if cc >= MAX_PER_COUNTRY:
            continue
        if cmc >= MAX_PER_COMMODITY:
            continue
        country_counts[country] = cc + 1
        commodity_counts[comm] = cmc + 1
        final.append((lat, lng, r))

    print(f"  After balance/cap: {len(final):,}")

    # Deduplicate: remove sites within 5 km of each other (same mine cluster)
    deduped = []
    taken_coords = []
    for lat, lng, r in final:
        too_close = False
        for tlat, tlng in taken_coords:
            if haversine_km(lat, lng, tlat, tlng) < 5.0:
                too_close = True
                break
        if not too_close:
            deduped.append((lat, lng, r))
            taken_coords.append((lat, lng))

    print(f"  After spatial dedup (5km): {len(deduped):,}")

    # Build output records
    positives = []
    for lat, lng, r in deduped[:TARGET_POSITIVES]:
        positives.append({
            "id": f"mrds_{r.get('dep_id', 'unknown')}",
            "name": r.get("site_name", "Unknown"),
            "lat": lat,
            "lng": lng,
            "country": r.get("country", "Unknown"),
            "commodity": COMMODITY_MAP[r["commod1"]],
            "commodity_raw": r.get("commod1", ""),
            "dev_stat": r.get("dev_stat", ""),
            "mrds_score": r.get("score", ""),
            "prod_size": r.get("prod_size", ""),
            "deposit_type": classify_deposit_type(r),
            "land_cover": "unknown",  # to be enriched by EE
            "label": 1,
            "confidence": "high" if r.get("score") in ("A", "B") else "medium",
            "source": "mrds",
            "mrds_id": r.get("mrds_id", ""),
        })

    return positives


def build_negatives():
    """Return structured negative control records."""
    negatives = []
    for i, ctrl in enumerate(NEGATIVE_CONTROLS):
        negatives.append({
            "id": f"neg_{i:04d}",
            "name": ctrl["name"],
            "lat": ctrl["lat"],
            "lng": ctrl["lng"],
            "country": ctrl.get("country", ""),
            "commodity": None,
            "commodity_raw": None,
            "dev_stat": "Non-mineralised",
            "mrds_score": None,
            "prod_size": None,
            "deposit_type": "none",
            "land_cover": ctrl["land_cover"],
            "label": 0,
            "confidence": ctrl.get("confidence", "medium"),
            "source": ctrl.get("source", "curated"),
            "mrds_id": None,
        })
    return negatives


def print_summary(records, out_path):
    positives = [r for r in records if r["label"] == 1]
    negatives = [r for r in records if r["label"] == 0]

    comm_counts = {}
    for r in positives:
        c = r["commodity"]
        comm_counts[c] = comm_counts.get(c, 0) + 1

    country_counts = {}
    for r in positives:
        c = r["country"]
        country_counts[c] = country_counts.get(c, 0) + 1

    lc_counts = {}
    for r in negatives:
        lc = r["land_cover"]
        lc_counts[lc] = lc_counts.get(lc, 0) + 1

    dep_counts = {}
    for r in positives:
        dt = r["deposit_type"]
        dep_counts[dt] = dep_counts.get(dt, 0) + 1

    lines = [
        "=" * 60,
        "NOVA7 Reference Database v2 — Summary",
        "=" * 60,
        f"Total records:     {len(records)}",
        f"Positives:         {len(positives)}",
        f"Negatives:         {len(negatives)}",
        "",
        "--- Positives by commodity ---",
    ]
    for k, v in sorted(comm_counts.items(), key=lambda x: -x[1]):
        lines.append(f"  {k:<20} {v:>4}")

    lines += ["", "--- Positives by deposit type ---"]
    for k, v in sorted(dep_counts.items(), key=lambda x: -x[1]):
        lines.append(f"  {k:<25} {v:>4}")

    lines += ["", "--- Positives by country (top 20) ---"]
    for k, v in sorted(country_counts.items(), key=lambda x: -x[1])[:20]:
        lines.append(f"  {k:<30} {v:>4}")

    lines += ["", "--- Negatives by land cover ---"]
    for k, v in sorted(lc_counts.items(), key=lambda x: -x[1]):
        lines.append(f"  {k:<25} {v:>4}")

    summary = "\n".join(lines)
    print(summary)
    out_path.write_text(summary)
    print(f"\nSummary written to {out_path}")


def main():
    positives = build_positives()
    negatives = build_negatives()

    all_records = positives + negatives
    random.shuffle(all_records)

    out_json = OUT_DIR / "reference_db_v2.json"
    with open(out_json, "w") as f:
        json.dump(all_records, f, indent=2)
    print(f"\nWrote {len(all_records)} records to {out_json}")

    print_summary(all_records, OUT_DIR / "reference_db_v2_summary.txt")


if __name__ == "__main__":
    main()
