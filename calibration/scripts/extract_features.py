"""
NOVA7 Feature Extraction — Batch EE pipeline for reference database.

Calls the local /api/analyze endpoint for every record in reference_db_v2.json
and writes a flat feature matrix to calibration/features/feature_matrix.csv.

Usage:
  python3 calibration/scripts/extract_features.py [--limit N] [--resume]

Options:
  --limit N    Process only first N records (default: all)
  --resume     Skip records already in the output CSV (resume interrupted run)
  --workers N  Parallel workers (default: 3; EE rate-limits above ~5)
"""

import json
import csv
import sys
import time
import argparse
import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import requests
except ImportError:
    print("Install requests: pip install requests")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
API_BASE      = "http://localhost:5001"
ANALYZE_URL   = f"{API_BASE}/api/analyze"
REF_DB        = Path("/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/calibration/data/reference_db_v2.json")
OUT_DIR       = Path("/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/calibration/features")
OUT_CSV       = OUT_DIR / "feature_matrix.csv"
ERR_LOG       = OUT_DIR / "extraction_errors.jsonl"
OUT_DIR.mkdir(parents=True, exist_ok=True)

TIMEOUT_S     = 90          # per-request EE timeout
RETRY_PAUSE   = 5           # seconds between retries
MAX_RETRIES   = 2

# Fields to extract from the analysis response (flat feature vector)
FEATURE_FIELDS = [
    # Primary MCDA indicators
    "Iron_Oxide_Index", "Hydroxyl_Index", "Silica_Index",
    "SAR_Structure_Index",
    # Supplementary
    "Thermal_Anomaly", "NDVI_Anomaly", "Lineament_Density",
    "TRI", "TPI_Ridge", "TPI_Valley", "Drainage_Density",
    "ASTER_Silica_TIR", "ASTER_Carbonate_TIR", "ASTER_Mafic_TIR",
    # Terrain
    "Elevation_m", "Slope_Deg",
    # Land cover fractions
    "Water_Fraction", "Dense_Vegetation_Fraction", "Arid_Bare_Fraction",
    # Mine proximity
    "Mine_Proximity_Score", "Deposit_Density_Count",
    # MCDA output scores
    "Primary_Score", "Supplementary_Score", "Spectral_Anomaly_Index",
    "Confidence",
    # Composite outputs
    "Data_Quality_Score",
]


def analyze_location(record: dict) -> dict | None:
    """Call /api/analyze for one record. Returns flat feature dict or None on failure."""
    lat      = record["lat"]
    lng      = record["lng"]
    mineral  = record.get("commodity") or "gold"  # negatives use gold as neutral reference

    payload = {
        "lat": lat,
        "lng": lng,
        "mineral": mineral,
        "email": "test@xeltis.org",   # admin bypass for quota
    }

    for attempt in range(MAX_RETRIES + 1):
        try:
            resp = requests.post(ANALYZE_URL, json=payload, timeout=TIMEOUT_S)
            if resp.status_code == 200:
                data = resp.json()
                analysis = data.get("analysis", {})
                indicators = analysis.get("Indicators", {})
                depth = analysis.get("Depth_Estimate", {})

                feat = {
                    "id":           record["id"],
                    "name":         record["name"],
                    "lat":          lat,
                    "lng":          lng,
                    "country":      record.get("country", ""),
                    "commodity":    record.get("commodity", ""),
                    "deposit_type": record.get("deposit_type", "unknown"),
                    "land_cover":   record.get("land_cover", "unknown"),
                    "label":        record["label"],
                    "source":       record.get("source", ""),
                    "mrds_score":   record.get("mrds_score", ""),
                }

                # All EE-derived fields live under analysis.Indicators (not analysis directly)
                def ind(key, default=0):
                    return indicators.get(key, default)

                feat["Iron_Oxide_Index"]          = ind("Iron")
                feat["Hydroxyl_Index"]            = ind("Hydroxyl")
                feat["Silica_Index"]              = ind("Silica")
                feat["SAR_Structure_Index"]       = ind("Structure")
                feat["Thermal_Anomaly"]           = ind("Thermal_Anomaly")
                feat["NDVI_Anomaly"]              = ind("NDVI_Anomaly")
                feat["Lineament_Density"]         = ind("Lineament_Density")
                feat["TRI"]                       = ind("TRI")
                feat["TPI_Ridge"]                 = ind("TPI")   # TPI is ridge vs valley in 1 value
                feat["TPI_Valley"]                = -ind("TPI")  # invert sign for valley proxy
                feat["Drainage_Density"]          = ind("Drainage_Density")
                feat["ASTER_Silica_TIR"]          = ind("ASTER_Silica_TIR")
                feat["ASTER_Carbonate_TIR"]       = ind("ASTER_Carbonate_TIR")
                feat["ASTER_Mafic_TIR"]           = ind("ASTER_Mafic_TIR")
                feat["Elevation_m"]               = ind("Elevation_m") or depth.get("Elevation_m", 0)
                feat["Slope_Deg"]                 = ind("Slope")
                feat["Water_Fraction"]            = ind("Water_Fraction")
                feat["Dense_Vegetation_Fraction"] = ind("Dense_Vegetation_Fraction")
                feat["Arid_Bare_Fraction"]        = ind("Arid_Bare_Fraction")
                feat["Mine_Proximity_Score"]      = ind("Mine_Proximity_Score")
                feat["Deposit_Density_Count"]     = ind("Deposit_Density_Count")
                feat["Primary_Score"]             = ind("Primary_Score")
                feat["Supplementary_Score"]       = ind("Supplementary_Score")
                feat["Spectral_Anomaly_Index"]    = ind("Spectral_Anomaly_Index")
                feat["Confidence"]                = analysis.get("Confidence", 0)
                feat["Data_Quality_Score"]        = ind("Data_Quality_Score", 100)
                feat["Land_Cover_Class"]          = ind("Land_Cover_Class", "unknown")
                feat["error"]                = ""
                return feat

            else:
                err = f"HTTP {resp.status_code}: {resp.text[:200]}"

        except requests.exceptions.Timeout:
            err = f"Timeout after {TIMEOUT_S}s"
        except Exception as e:
            err = str(e)

        if attempt < MAX_RETRIES:
            time.sleep(RETRY_PAUSE)

    return {
        "id": record["id"], "name": record["name"],
        "lat": lat, "lng": lng,
        "country": record.get("country", ""),
        "commodity": record.get("commodity", ""),
        "deposit_type": record.get("deposit_type", ""),
        "land_cover": record.get("land_cover", ""),
        "label": record["label"],
        "source": record.get("source", ""),
        "mrds_score": record.get("mrds_score", ""),
        "error": err,
    }


def load_already_done():
    done = set()
    if OUT_CSV.exists():
        with open(OUT_CSV) as f:
            for row in csv.DictReader(f):
                done.add(row["id"])
    return done


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit",   type=int, default=None)
    parser.add_argument("--resume",  action="store_true")
    parser.add_argument("--workers", type=int, default=3)
    args = parser.parse_args()

    with open(REF_DB) as f:
        records = json.load(f)

    if args.resume:
        done = load_already_done()
        records = [r for r in records if r["id"] not in done]
        print(f"Resuming: {len(done)} already done, {len(records)} remaining")

    if args.limit:
        records = records[:args.limit]

    print(f"Extracting features for {len(records)} locations with {args.workers} workers...")

    # Determine CSV columns from first successful result
    all_rows      = []
    all_errors    = []
    done_count    = 0
    error_count   = 0
    start         = time.time()

    write_header  = not OUT_CSV.exists() or not args.resume

    with open(OUT_CSV, "a", newline="") as csv_f, \
         open(ERR_LOG, "a") as err_f:

        writer = None

        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = {pool.submit(analyze_location, r): r for r in records}

            for fut in as_completed(futures):
                rec    = futures[fut]
                result = fut.result()
                elapsed = time.time() - start
                total   = done_count + error_count + 1

                if result and not result.get("error"):
                    done_count += 1
                    if writer is None:
                        fieldnames = list(result.keys())
                        writer = csv.DictWriter(csv_f, fieldnames=fieldnames)
                        if write_header:
                            writer.writeheader()
                            write_header = False
                    writer.writerow(result)
                    csv_f.flush()
                    label = "+" if result["label"] == 1 else "-"
                    conf  = result.get("Confidence", "?")
                    print(f"[{total:>4}/{len(records)}] {label} {result['name'][:30]:<30} Conf={conf:>3}  ({elapsed:.0f}s)")
                else:
                    error_count += 1
                    err_msg = result.get("error", "unknown") if result else "none"
                    err_f.write(json.dumps({"id": rec["id"], "name": rec["name"], "error": err_msg}) + "\n")
                    err_f.flush()
                    print(f"[{total:>4}/{len(records)}] ERR {rec['name'][:30]:<30} {err_msg[:60]}")

    elapsed = time.time() - start
    print(f"\nDone. {done_count} extracted, {error_count} errors in {elapsed:.0f}s")
    print(f"Output: {OUT_CSV}")
    if error_count:
        print(f"Errors: {ERR_LOG}")


if __name__ == "__main__":
    main()
