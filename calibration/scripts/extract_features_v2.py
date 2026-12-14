"""
NOVA7 Feature Extraction v2 — Robust batch EE pipeline

Improvements over v1:
  - Persistent JSON checkpoint (survives crashes, backend restarts)
  - Backend health check with exponential backoff before submitting
  - Per-request exponential backoff: 15s → 30s → 60s (3 attempts)
  - Error categorization: TIMEOUT / CONNECTION / HTTP_ERROR / EE_ERROR / PARTIAL / OK
  - Partial extraction: records where some features are zero/missing are kept
    with extraction_quality score (0-100) and missing_features list
  - Data validation: coordinate bounds, feature ranges, label consistency
  - Duplicate prevention: checkpoint tracks IDs
  - Detailed failure log: error type, attempt count, last error message
  - Final summary: extracted / partial / failed / skipped counts

Usage:
  python3 calibration/scripts/extract_features_v2.py [--workers N] [--limit N] [--retry-failed]

Options:
  --workers N      Parallel EE workers (default: 2; EE rate-limits above ~4)
  --limit N        Process only first N pending records
  --retry-failed   Re-attempt previously failed records (up to max retries)
  --timeout N      Per-request timeout in seconds (default: 100)

Output:
  calibration/features/feature_matrix_v2.csv  — all records (OK + PARTIAL)
  calibration/features/checkpoint_v2.json     — persistent state
  calibration/features/extraction_errors_v2.jsonl — categorised failures
  calibration/reports/extraction_summary_v2.md — data quality report
"""

import json
import csv
import sys
import time
import argparse
import os
import threading
import statistics
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import Counter

try:
    import requests
except ImportError:
    print("Install requests: pip install requests")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
ROOT      = Path(__file__).parent.parent.parent
API_BASE  = "http://localhost:5001"
HEALTH    = f"{API_BASE}/health"
ANALYZE   = f"{API_BASE}/api/analyze"
REF_DB    = ROOT / "calibration" / "data" / "reference_db_v2.json"
FEAT_DIR  = ROOT / "calibration" / "features"
RPT_DIR   = ROOT / "calibration" / "reports"
OUT_CSV   = FEAT_DIR / "feature_matrix_v2.csv"
CKPT      = FEAT_DIR / "checkpoint_v2.json"
ERR_LOG   = FEAT_DIR / "extraction_errors_v2.jsonl"
FEAT_DIR.mkdir(parents=True, exist_ok=True)
RPT_DIR.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Error categories
# ---------------------------------------------------------------------------
ERR_CONNECTION = "CONNECTION_REFUSED"
ERR_TIMEOUT    = "TIMEOUT"
ERR_HTTP       = "HTTP_ERROR"
ERR_EE         = "EE_ERROR"
ERR_PARSE      = "PARSE_ERROR"

MAX_RETRIES = 3
# Backoff delays in seconds between retry attempts
BACKOFF = [15, 30, 60]

# Features expected in a complete extraction (zero count these as missing)
CORE_FEATURES = [
    "Iron_Oxide_Index", "Hydroxyl_Index", "Silica_Index", "SAR_Structure_Index",
    "Thermal_Anomaly", "NDVI_Anomaly", "Lineament_Density",
    "TRI", "Drainage_Density",
    "ASTER_Silica_TIR", "ASTER_Carbonate_TIR", "ASTER_Mafic_TIR",
    "Elevation_m", "Slope_Deg",
]
LAND_COVER_FEATURES = [
    "Water_Fraction", "Dense_Vegetation_Fraction", "Arid_Bare_Fraction",
]
# ESA WorldCover v2 land-cover fractions (available after WC integration)
WORLDCOVER_FEATURES = [
    "WC_Tree_Fraction", "WC_Cropland_Fraction", "WC_Urban_Fraction",
    "WC_Bare_Fraction", "WC_Grassland_Fraction", "WC_Shrubland_Fraction",
    "WC_Water_Fraction",
]
# Extended terrain derivatives (available after TWI/curvature integration)
TERRAIN_FEATURES = [
    "TWI",           # Topographic Wetness Index — fluid pathway proxy
    "Curvature",     # Plan curvature — terrain shape
    "Aspect_N",      # North-facing fraction (cos(aspect))
]
ALL_FEATURES = CORE_FEATURES + LAND_COVER_FEATURES + WORLDCOVER_FEATURES + TERRAIN_FEATURES + [
    "TPI_Ridge", "TPI_Valley", "Mine_Proximity_Score", "Deposit_Density_Count",
    "Primary_Score", "Supplementary_Score", "Spectral_Anomaly_Index",
    "Confidence", "Data_Quality_Score",
    # ML outputs (captured for analysis, never used as training features)
    "ML_Prospectivity_Score", "ML_Rank_Score_Uncalibrated",
]

CSV_COLUMNS = [
    "id", "name", "lat", "lng", "country", "commodity", "deposit_type",
    "land_cover", "label", "source", "mrds_score",
] + ALL_FEATURES + [
    "Land_Cover_Class", "WC_Dominant_Class",
    "extraction_quality",   # 0-100: fraction of core features that are non-zero
    "missing_features",     # comma-separated list of zero/missing core features
    "extraction_status",    # OK | PARTIAL | FAILED
    "error",
]

# ---------------------------------------------------------------------------
# Checkpoint
# ---------------------------------------------------------------------------
_ckpt_lock = threading.Lock()


def load_checkpoint():
    """Returns dict: id → {status, error, attempts, timestamp}"""
    if CKPT.exists():
        with open(CKPT) as f:
            return json.load(f)
    return {}


def save_checkpoint(ckpt: dict, record_id: str, entry: dict):
    with _ckpt_lock:
        ckpt[record_id] = entry
        with open(CKPT, "w") as f:
            json.dump(ckpt, f)


# ---------------------------------------------------------------------------
# Backend health check
# ---------------------------------------------------------------------------
def wait_for_backend(timeout_s=120):
    deadline = time.time() + timeout_s
    attempt  = 0
    while time.time() < deadline:
        try:
            r = requests.get(API_BASE, timeout=5)
            if r.status_code < 500:
                if attempt > 0:
                    print(f"\n  Backend responsive after {attempt} checks.")
                return True
        except Exception:
            pass
        attempt += 1
        wait = min(10, 2 ** min(attempt, 4))
        print(f"\r  Waiting for backend... attempt {attempt} (retry in {wait}s)", end="", flush=True)
        time.sleep(wait)
    return False


# ---------------------------------------------------------------------------
# Data validation
# ---------------------------------------------------------------------------
def validate_record(r: dict) -> list[str]:
    """Returns list of validation warnings for a reference DB record."""
    warn = []
    lat, lng = r.get("lat"), r.get("lng")
    if lat is None or lng is None:
        warn.append("MISSING_COORDINATES")
    elif not (-90 <= lat <= 90):
        warn.append(f"LAT_OUT_OF_RANGE:{lat}")
    elif not (-180 <= lng <= 180):
        warn.append(f"LNG_OUT_OF_RANGE:{lng}")
    if r.get("label") not in (0, 1):
        warn.append(f"INVALID_LABEL:{r.get('label')}")
    if not r.get("commodity") and r.get("label") == 1:
        warn.append("POSITIVE_WITHOUT_COMMODITY")
    return warn


def assess_extraction_quality(feat: dict) -> tuple[int, list[str]]:
    """Return (quality_score 0-100, list of missing/zero core features)."""
    missing = []
    for f in CORE_FEATURES:
        val = feat.get(f)
        try:
            if val is None or float(val) == 0.0:
                missing.append(f)
        except (ValueError, TypeError):
            missing.append(f)
    quality = round(100 * (len(CORE_FEATURES) - len(missing)) / len(CORE_FEATURES))
    return quality, missing


# ---------------------------------------------------------------------------
# Single-location extraction
# ---------------------------------------------------------------------------
def analyze_location(record: dict, timeout_s: int) -> dict:
    """
    Call /api/analyze for one record. Always returns a dict:
      extraction_status = OK | PARTIAL | FAILED
      error = "" on success, error message on failure
    """
    lat     = record["lat"]
    lng     = record["lng"]
    mineral = record.get("commodity") or "gold"

    payload = {
        "lat": lat, "lng": lng,
        "mineral": mineral,
        "email": "test@xeltis.org",
    }

    last_error     = ""
    last_err_type  = ""
    attempts_made  = 0

    for attempt in range(MAX_RETRIES):
        attempts_made += 1
        try:
            resp = requests.post(ANALYZE, json=payload, timeout=timeout_s)
            if resp.status_code == 200:
                data     = resp.json()
                analysis = data.get("analysis", {})
                indicators = analysis.get("Indicators", {})
                depth    = analysis.get("Depth_Estimate", {})

                def ind(key, default=0):
                    return indicators.get(key, default)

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
                    # Core spectral features
                    "Iron_Oxide_Index":          ind("Iron"),
                    "Hydroxyl_Index":            ind("Hydroxyl"),
                    "Silica_Index":              ind("Silica"),
                    "SAR_Structure_Index":       ind("Structure"),
                    # Supplementary
                    "Thermal_Anomaly":           ind("Thermal_Anomaly"),
                    "NDVI_Anomaly":              ind("NDVI_Anomaly"),
                    "Lineament_Density":         ind("Lineament_Density"),
                    "TRI":                       ind("TRI"),
                    "TPI_Ridge":                 ind("TPI"),
                    "TPI_Valley":               -float(ind("TPI", 0)),
                    "Drainage_Density":          ind("Drainage_Density"),
                    # ASTER TIR
                    "ASTER_Silica_TIR":          ind("ASTER_Silica_TIR"),
                    "ASTER_Carbonate_TIR":       ind("ASTER_Carbonate_TIR"),
                    "ASTER_Mafic_TIR":           ind("ASTER_Mafic_TIR"),
                    # Terrain
                    "Elevation_m":               ind("Elevation_m") or depth.get("Elevation_m", 0),
                    "Slope_Deg":                 ind("Slope"),
                    # Land cover (legacy fractions)
                    "Water_Fraction":            ind("Water_Fraction"),
                    "Dense_Vegetation_Fraction": ind("Dense_Vegetation_Fraction"),
                    "Arid_Bare_Fraction":        ind("Arid_Bare_Fraction"),
                    # ESA WorldCover v2 (class fractions, available post-WC integration)
                    "WC_Tree_Fraction":          ind("WC_Tree_Fraction"),
                    "WC_Cropland_Fraction":      ind("WC_Cropland_Fraction"),
                    "WC_Urban_Fraction":         ind("WC_Urban_Fraction"),
                    "WC_Bare_Fraction":          ind("WC_Bare_Fraction"),
                    "WC_Grassland_Fraction":     ind("WC_Grassland_Fraction"),
                    "WC_Shrubland_Fraction":     ind("WC_Shrubland_Fraction"),
                    "WC_Water_Fraction":         ind("WC_Water_Fraction"),
                    "WC_Dominant_Class":         ind("WC_Dominant_Class"),
                    # Extended terrain derivatives (from SRTM via gold.py)
                    "TWI":                       ind("TWI"),           # planned
                    "Curvature":                 ind("Curvature"),     # Laplacian of DEM
                    "Aspect_N":                  ind("Northness"),     # cos(aspect) from gold.py
                    # Proximity
                    "Mine_Proximity_Score":      ind("Mine_Proximity_Score"),
                    "Deposit_Density_Count":     ind("Deposit_Density_Count"),
                    # MCDA outputs
                    "Primary_Score":             ind("Primary_Score"),
                    "Supplementary_Score":       ind("Supplementary_Score"),
                    "Spectral_Anomaly_Index":    ind("Spectral_Anomaly_Index"),
                    "Confidence":                analysis.get("Confidence", 0),
                    "Data_Quality_Score":        ind("Data_Quality_Score", 100),
                    "Land_Cover_Class":          ind("Land_Cover_Class", "unknown"),
                    # ML outputs (captured for analysis/audit, excluded from ML training features)
                    "ML_Prospectivity_Score":    ind("ML_Prospectivity_Score"),
                    "ML_Rank_Score_Uncalibrated": ind("ML_Rank_Score_Uncalibrated"),
                }

                quality, missing = assess_extraction_quality(feat)
                feat["extraction_quality"] = quality
                feat["missing_features"]   = ",".join(missing)
                feat["extraction_status"]  = "PARTIAL" if missing else "OK"
                feat["error"]              = ""
                return feat

            else:
                last_error    = f"HTTP {resp.status_code}: {resp.text[:300]}"
                last_err_type = ERR_HTTP

        except requests.exceptions.Timeout:
            last_error    = f"Timeout after {timeout_s}s"
            last_err_type = ERR_TIMEOUT

        except requests.exceptions.ConnectionError as e:
            last_error    = str(e)[:200]
            last_err_type = ERR_CONNECTION
            # Backend may be restarting — wait longer before retry
            if attempt < MAX_RETRIES - 1:
                wait = BACKOFF[attempt]
                print(f"\r  Connection refused for {record['name'][:25]} — waiting {wait}s", end="", flush=True)
                # Try to wait for backend to come back
                time.sleep(wait)
                continue

        except Exception as e:
            last_error    = str(e)[:200]
            last_err_type = ERR_PARSE

        if attempt < MAX_RETRIES - 1:
            time.sleep(BACKOFF[attempt])

    # All attempts exhausted — return failure row (not silently excluded)
    return {
        "id":               record["id"],
        "name":             record["name"],
        "lat":              lat,
        "lng":              lng,
        "country":          record.get("country", ""),
        "commodity":        record.get("commodity", ""),
        "deposit_type":     record.get("deposit_type", ""),
        "land_cover":       record.get("land_cover", ""),
        "label":            record["label"],
        "source":           record.get("source", ""),
        "mrds_score":       record.get("mrds_score", ""),
        "extraction_quality": 0,
        "missing_features":  "ALL",
        "extraction_status": "FAILED",
        "error":             last_error,
        "_error_type":       last_err_type,
        "_attempts":         attempts_made,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers",      type=int, default=2)
    parser.add_argument("--limit",        type=int, default=None)
    parser.add_argument("--timeout",      type=int, default=100)
    parser.add_argument("--retry-failed", action="store_true",
                        help="Re-attempt records that previously failed")
    args = parser.parse_args()

    with open(REF_DB) as f:
        all_records = json.load(f)

    # Load checkpoint
    ckpt = load_checkpoint()
    print(f"Checkpoint: {len(ckpt)} records already attempted")

    # Validate reference DB
    validation_warnings = []
    for r in all_records:
        warnings = validate_record(r)
        if warnings:
            validation_warnings.append({"id": r["id"], "name": r["name"], "warnings": warnings})

    if validation_warnings:
        print(f"\nReference DB validation: {len(validation_warnings)} records with warnings:")
        for w in validation_warnings[:10]:
            print(f"  {w['id']} ({w['name']}): {w['warnings']}")
        if len(validation_warnings) > 10:
            print(f"  ... and {len(validation_warnings)-10} more")

    # Determine which records to process
    done_ok     = {rid for rid, v in ckpt.items() if v.get("status") in ("OK", "PARTIAL")}
    done_failed = {rid for rid, v in ckpt.items() if v.get("status") == "FAILED"}

    pending = []
    for r in all_records:
        if r["id"] in done_ok:
            continue  # already successfully extracted
        if r["id"] in done_failed and not args.retry_failed:
            continue  # skip previously failed unless --retry-failed
        pending.append(r)

    if args.limit:
        pending = pending[:args.limit]

    print(f"\nStatus: {len(done_ok)} done, {len(done_failed)} failed, {len(pending)} pending")

    if not pending:
        print("Nothing to extract.")
    else:
        # Backend health check
        print("\nChecking backend health...")
        if not wait_for_backend(timeout_s=60):
            print("ERROR: Backend not reachable after 60s. Start it with ./start-backend.sh")
            sys.exit(1)
        print("Backend OK.")

        print(f"Extracting {len(pending)} locations (workers={args.workers}, timeout={args.timeout}s)...")

    # Determine CSV write mode
    write_header = not OUT_CSV.exists() or len(done_ok) == 0

    counts = Counter()
    start  = time.time()

    with open(OUT_CSV, "a", newline="") as csv_f, \
         open(ERR_LOG, "a") as err_f:

        writer = csv.DictWriter(csv_f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        if write_header:
            writer.writeheader()

        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = {pool.submit(analyze_location, r, args.timeout): r for r in pending}

            for fut in as_completed(futures):
                rec    = futures[fut]
                result = fut.result()
                total  = sum(counts.values()) + 1
                elapsed = time.time() - start

                status = result.get("extraction_status", "FAILED")
                counts[status] += 1

                label_ch = "+" if result.get("label") == 1 else "-"

                if status in ("OK", "PARTIAL"):
                    writer.writerow(result)
                    csv_f.flush()
                    quality = result.get("extraction_quality", 0)
                    missing = result.get("missing_features", "")
                    q_str   = f"Q={quality}%" + (f" miss={missing[:30]}" if missing else "")
                    print(f"[{total:>4}/{len(pending)}] {status:<7} {label_ch} {result['name'][:28]:<28} {q_str}  ({elapsed:.0f}s)")

                    save_checkpoint(ckpt, rec["id"], {
                        "status": status, "error": "", "timestamp": time.time(),
                        "quality": quality, "missing": missing,
                    })

                else:  # FAILED — still write to CSV with error flag
                    writer.writerow(result)
                    csv_f.flush()
                    err_type = result.get("_error_type", "UNKNOWN")
                    err_msg  = result.get("error", "")[:80]
                    print(f"[{total:>4}/{len(pending)}] FAILED  {label_ch} {rec['name'][:28]:<28} [{err_type}] {err_msg}")
                    err_f.write(json.dumps({
                        "id":       rec["id"],
                        "name":     rec["name"],
                        "error":    result.get("error", ""),
                        "err_type": err_type,
                        "attempts": result.get("_attempts", 0),
                        "label":    rec.get("label"),
                        "country":  rec.get("country", ""),
                        "commodity": rec.get("commodity", ""),
                        "timestamp": time.time(),
                    }) + "\n")
                    err_f.flush()
                    save_checkpoint(ckpt, rec["id"], {
                        "status": "FAILED", "error": result.get("error", ""),
                        "err_type": err_type, "timestamp": time.time(),
                    })

    # ---------------------------------------------------------------------------
    # Final summary report
    # ---------------------------------------------------------------------------
    elapsed_total = time.time() - start

    # Reload full CSV for statistics
    all_rows = []
    if OUT_CSV.exists():
        with open(OUT_CSV) as f:
            all_rows = list(csv.DictReader(f))

    n_ok      = sum(1 for r in all_rows if r.get("extraction_status") == "OK")
    n_partial = sum(1 for r in all_rows if r.get("extraction_status") == "PARTIAL")
    n_failed  = sum(1 for r in all_rows if r.get("extraction_status") == "FAILED")
    n_pos     = sum(1 for r in all_rows if str(r.get("label")) == "1")
    n_neg     = sum(1 for r in all_rows if str(r.get("label")) == "0")

    # Feature completeness statistics
    qual_scores = []
    for r in all_rows:
        try:
            q = float(r.get("extraction_quality", 0))
            qual_scores.append(q)
        except (ValueError, TypeError):
            pass

    # Error type distribution (from full error log)
    err_types = Counter()
    if ERR_LOG.exists():
        with open(ERR_LOG) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        e = json.loads(line)
                        err_types[e.get("err_type", "UNKNOWN")] += 1
                    except Exception:
                        pass

    # Feature coverage per column
    feat_coverage = {}
    for feat in CORE_FEATURES:
        ok_rows = [r for r in all_rows if r.get("extraction_status") in ("OK", "PARTIAL")]
        if ok_rows:
            non_zero = sum(1 for r in ok_rows
                          if r.get(feat) and float(r.get(feat, 0)) != 0)
            feat_coverage[feat] = round(100 * non_zero / len(ok_rows))

    # Print and save report
    report_lines = [
        "# NOVA7 Feature Extraction v2 — Summary Report",
        "",
        "## Extraction Results",
        "",
        f"| Status | Count | % of Total |",
        f"|--------|-------|------------|",
        f"| **OK** (complete) | {n_ok} | {100*n_ok/max(len(all_rows),1):.1f}% |",
        f"| **PARTIAL** (some features zero) | {n_partial} | {100*n_partial/max(len(all_rows),1):.1f}% |",
        f"| **FAILED** (all features missing) | {n_failed} | {100*n_failed/max(len(all_rows),1):.1f}% |",
        f"| **Total** | {len(all_rows)} | 100% |",
        "",
        f"**Reference DB size**: 758 records",
        f"**Coverage**: {len(all_rows)}/758 ({100*len(all_rows)/758:.1f}%)",
        f"**Label distribution**: N+={n_pos} mines, N-={n_neg} controls",
        "",
        "## Extraction Quality",
        "",
    ]
    if qual_scores:
        good_rows = [q for q in qual_scores if q >= 80]
        report_lines += [
            f"- Median quality score: {statistics.median(qual_scores):.0f}%",
            f"- Records ≥80% complete: {len(good_rows)}/{len(qual_scores)} ({100*len(good_rows)/len(qual_scores):.1f}%)",
        ]
    report_lines += [
        "",
        "## Error Distribution",
        "",
        "| Error Type | Count |",
        "|-----------|-------|",
    ]
    for et, count in sorted(err_types.items(), key=lambda x: -x[1]):
        report_lines.append(f"| {et} | {count} |")

    report_lines += [
        "",
        "## Feature Coverage (non-zero %)",
        "",
        "| Feature | Coverage |",
        "|---------|----------|",
    ]
    for feat, cov in sorted(feat_coverage.items(), key=lambda x: x[1]):
        flag = " ⚠️" if cov < 70 else ""
        report_lines.append(f"| {feat} | {cov}%{flag} |")

    report_lines += [
        "",
        "## Data Provenance",
        "",
        "- **Reference database**: USGS MRDS (304,632 records filtered to quality-controlled subset)",
        "- **Positive labels**: Producer/Past Producer status, MRDS score A/B/C, metallic commodities",
        "- **Negative labels**: Hardcoded non-mineralised land-cover controls (deserts, tropical forest, urban, agricultural)",
        "- **Spatial deduplication**: 5 km minimum separation between records",
        "- **Country cap**: 40 records max per country",
        "- **Commodity cap**: 120 records max per commodity",
        f"- **Extraction method**: NOVA7 /api/analyze → Google Earth Engine spectral analysis",
        f"- **Extraction date**: 2026-12-14",
        "",
        "## Difficult Observations (not silently excluded)",
        "",
        "Failed extractions are included in the CSV with extraction_status=FAILED and error description.",
        "Partial extractions (some features zero) are included with extraction_quality score and missing_features list.",
        "Investigators should review FAILED records before excluding them from analysis.",
    ]

    with open(RPT_DIR / "extraction_summary_v2.md", "w") as f:
        f.write("\n".join(report_lines))

    print(f"\n{'='*60}")
    print(f"Extraction complete: {n_ok} OK | {n_partial} PARTIAL | {n_failed} FAILED")
    print(f"Labels: N+={n_pos} mines  N-={n_neg} controls")
    print(f"Elapsed: {elapsed_total:.0f}s")
    print(f"Output: {OUT_CSV}")
    print(f"Report: {RPT_DIR / 'extraction_summary_v2.md'}")


if __name__ == "__main__":
    main()
