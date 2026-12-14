"""
NOVA7 Feature Matrix Validation — Quality, Provenance and Completeness

Reads the feature matrix CSV and produces:
  - Coordinate accuracy check
  - Feature range validation (flag physically impossible values)
  - Commodity classification review
  - Spatial duplication detection (< 1km apart)
  - Label reliability assessment
  - Missing value analysis
  - Per-stratum statistics
  - Data provenance summary

Usage:
  python3 calibration/scripts/validate_features.py [--csv PATH]
"""

import csv
import json
import math
import sys
import argparse
from pathlib import Path
from collections import Counter, defaultdict

ROOT    = Path(__file__).parent.parent.parent
DATA_DIR = ROOT / "calibration" / "data"
FEAT_DIR = ROOT / "calibration" / "features"
RPT_DIR  = ROOT / "calibration" / "reports"
RPT_DIR.mkdir(parents=True, exist_ok=True)

HOLDOUT_FILE = DATA_DIR / "holdout_ids.json"

# Physical plausibility bounds for each feature
FEATURE_BOUNDS = {
    # Core spectral
    "Iron_Oxide_Index":          (0.0, 5.0),
    "Hydroxyl_Index":            (0.0, 5.0),
    "Silica_Index":              (0.0, 3.0),
    "SAR_Structure_Index":       (0.0, 100.0),
    "Thermal_Anomaly":           (-1.0, 1.0),
    "NDVI_Anomaly":              (-1.0, 1.0),
    "Lineament_Density":         (0.0, 5.0),
    # Terrain (SRTM)
    "TRI":                       (0.0, 5.0),
    "TPI_Ridge":                 (-10.0, 10.0),
    "TPI_Valley":                (-10.0, 10.0),
    "Drainage_Density":          (0.0, 2.0),
    "TWI":                       (-5.0, 25.0),     # typical range: 0-20 for natural terrain
    "Curvature":                 (-500.0, 500.0),  # Laplacian of DEM, unitless
    "Aspect_N":                  (-1.0, 1.0),      # cos(aspect), range [-1, 1]
    # ASTER TIR
    "ASTER_Silica_TIR":          (0.0, 2.0),
    "ASTER_Carbonate_TIR":       (0.0, 2.0),
    "ASTER_Mafic_TIR":           (0.0, 2.0),
    # Terrain scalars
    "Elevation_m":               (-500.0, 8900.0),
    "Slope_Deg":                 (0.0, 90.0),
    # Legacy land cover fractions
    "Water_Fraction":            (0.0, 1.0),
    "Dense_Vegetation_Fraction": (0.0, 1.0),
    "Arid_Bare_Fraction":        (0.0, 1.0),
    # ESA WorldCover v2 fractions
    "WC_Tree_Fraction":          (0.0, 1.0),
    "WC_Cropland_Fraction":      (0.0, 1.0),
    "WC_Urban_Fraction":         (0.0, 1.0),
    "WC_Bare_Fraction":          (0.0, 1.0),
    "WC_Grassland_Fraction":     (0.0, 1.0),
    "WC_Shrubland_Fraction":     (0.0, 1.0),
    "WC_Water_Fraction":         (0.0, 1.0),
    # MCDA outputs
    "Confidence":                (0.0, 100.0),
    "Data_Quality_Score":        (0.0, 100.0),
}

CORE_FEATURES = [
    "Iron_Oxide_Index", "Hydroxyl_Index", "Silica_Index", "SAR_Structure_Index",
    "Thermal_Anomaly", "NDVI_Anomaly", "Lineament_Density",
    "TRI", "Drainage_Density",
    "ASTER_Silica_TIR", "ASTER_Carbonate_TIR", "ASTER_Mafic_TIR",
    "Elevation_m", "Slope_Deg",
    "Dense_Vegetation_Fraction", "Arid_Bare_Fraction",
]


def haversine_km(lat1, lng1, lat2, lng2) -> float:
    R = 6371.0
    dlat = math.radians(lat2 - lat1)
    dlng = math.radians(lng2 - lng1)
    a = math.sin(dlat/2)**2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlng/2)**2
    return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))


def fv(val, default=0.0):
    try:
        return float(val) if val not in (None, "", "nan", "NaN") else default
    except (ValueError, TypeError):
        return default


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", type=Path,
                        default=FEAT_DIR / "feature_matrix_v2.csv",
                        help="Feature matrix CSV to validate")
    args = parser.parse_args()

    if not args.csv.exists():
        # Fall back to v1 if v2 not yet complete
        fallback = FEAT_DIR / "feature_matrix_65.csv"
        if fallback.exists():
            print(f"Note: {args.csv} not found — using {fallback}")
            args.csv = fallback
        else:
            print(f"Error: {args.csv} not found. Run extract_features_v2.py first.")
            sys.exit(1)

    with open(args.csv) as f:
        rows = list(csv.DictReader(f))

    print(f"Loaded {len(rows)} records from {args.csv}")

    # Load holdout IDs
    holdout_ids = set()
    if HOLDOUT_FILE.exists():
        with open(HOLDOUT_FILE) as f:
            hp = json.load(f)
        holdout_ids = set(hp.get("holdout_ids", []))
        print(f"Holdout IDs loaded: {len(holdout_ids)}")

    issues = []
    warnings = []

    # ── 1. Coordinate accuracy ────────────────────────────────────────────────
    coord_issues = []
    for r in rows:
        try:
            lat = fv(r.get("lat"))
            lng = fv(r.get("lng"))
            if not (-90 <= lat <= 90):
                coord_issues.append(f"{r['id']}: lat={lat} out of range")
            if not (-180 <= lng <= 180):
                coord_issues.append(f"{r['id']}: lng={lng} out of range")
            if lat == 0 and lng == 0:
                coord_issues.append(f"{r['id']}: null island coordinates (0,0)")
        except Exception:
            coord_issues.append(f"{r['id']}: coordinate parse error")

    print(f"\n[1] Coordinate accuracy: {len(coord_issues)} issues")
    for c in coord_issues[:5]:
        print(f"    {c}")

    # ── 2. Feature range validation ───────────────────────────────────────────
    range_issues = defaultdict(list)
    for r in rows:
        for feat, (lo, hi) in FEATURE_BOUNDS.items():
            val = fv(r.get(feat), None)
            if val is not None and not (lo <= val <= hi):
                range_issues[feat].append(f"{r['id']} ({r.get('name','?')}): {feat}={val:.4f} outside [{lo},{hi}]")

    total_range = sum(len(v) for v in range_issues.values())
    print(f"\n[2] Feature range violations: {total_range}")
    for feat, problems in sorted(range_issues.items(), key=lambda x: -len(x[1]))[:5]:
        print(f"    {feat}: {len(problems)} violations (e.g. {problems[0]})")

    # ── 3. Missing value analysis ─────────────────────────────────────────────
    missing_counts = Counter()
    zero_counts    = Counter()
    ok_rows = [r for r in rows
               if r.get("extraction_status", "OK") in ("OK", "PARTIAL", "")]
    for r in ok_rows:
        for feat in CORE_FEATURES:
            val = r.get(feat)
            if val in (None, "", "nan", "NaN"):
                missing_counts[feat] += 1
            elif fv(val) == 0.0:
                zero_counts[feat] += 1

    print(f"\n[3] Missing values in {len(ok_rows)} successfully extracted records:")
    all_null = {f for f in CORE_FEATURES if missing_counts[f] + zero_counts[f] == len(ok_rows)}
    if all_null:
        print(f"    ALWAYS ZERO/NULL (broken features): {all_null}")
    for feat in CORE_FEATURES:
        pct_missing = 100 * missing_counts[feat] / max(len(ok_rows), 1)
        pct_zero    = 100 * zero_counts[feat]    / max(len(ok_rows), 1)
        if pct_missing > 10 or pct_zero > 50:
            print(f"    {feat:<35}: missing={pct_missing:.0f}% zero={pct_zero:.0f}%")

    # ── 4. Spatial duplication (<1 km) ────────────────────────────────────────
    print(f"\n[4] Spatial duplication check (<1 km threshold)...")
    duplicates = []
    for i, r1 in enumerate(rows):
        for r2 in rows[i+1:]:
            try:
                d = haversine_km(fv(r1["lat"]), fv(r1["lng"]),
                                 fv(r2["lat"]), fv(r2["lng"]))
                if d < 1.0:
                    duplicates.append((r1["id"], r2["id"], round(d, 3)))
            except Exception:
                pass
    if duplicates:
        print(f"    {len(duplicates)} pairs within 1km:")
        for id1, id2, d in duplicates[:5]:
            print(f"    {id1} ↔ {id2}: {d}km")
    else:
        print(f"    No spatial duplicates found.")

    # ── 5. Label reliability ──────────────────────────────────────────────────
    label_counts = Counter(r.get("label") for r in rows)
    source_counts = Counter(r.get("source") for r in rows)
    print(f"\n[5] Label distribution: {dict(label_counts)}")
    print(f"    Sources: {dict(source_counts)}")

    # Check for suspicious patterns
    pos_zero_iron = sum(1 for r in ok_rows
                        if str(r.get("label")) == "1" and fv(r.get("Iron_Oxide_Index")) == 0)
    if pos_zero_iron:
        print(f"    WARNING: {pos_zero_iron} positive records with Iron_Oxide_Index=0 (possible EE failure)")

    # ── 6. Commodity classification ───────────────────────────────────────────
    comm_counts = Counter(r.get("commodity") for r in rows if str(r.get("label")) == "1")
    none_comm   = sum(1 for r in rows if str(r.get("label")) == "1" and not r.get("commodity"))
    print(f"\n[6] Commodity classification ({len(comm_counts)} unique commodities):")
    for comm, cnt in sorted(comm_counts.items(), key=lambda x: -x[1])[:10]:
        print(f"    {comm or 'MISSING':<20}: {cnt}")
    if none_comm:
        print(f"    WARNING: {none_comm} positive records missing commodity classification")

    # ── 7. Holdout contamination check ───────────────────────────────────────
    if holdout_ids:
        holdout_in_csv = {r["id"] for r in rows if r["id"] in holdout_ids}
        print(f"\n[7] Holdout IDs in CSV: {len(holdout_in_csv)} of {len(holdout_ids)}")
        print(f"    (These are OK to have extracted — just must not appear in training splits)")

    # ── 8. Per-stratum statistics ─────────────────────────────────────────────
    print(f"\n[8] Feature statistics by label:")
    print(f"    {'Feature':<35} {'POS_med':>8} {'NEG_med':>8} {'Discrimin.':>10}")
    print("    " + "-"*65)
    for feat in CORE_FEATURES:
        pos_vals = [fv(r.get(feat)) for r in ok_rows if str(r.get("label")) == "1"]
        neg_vals = [fv(r.get(feat)) for r in ok_rows if str(r.get("label")) == "0"]
        if pos_vals and neg_vals:
            pos_med = sorted(pos_vals)[len(pos_vals)//2]
            neg_med = sorted(neg_vals)[len(neg_vals)//2]
            # Simple discrimination metric: |pos_med - neg_med| / (global_std + eps)
            all_vals = pos_vals + neg_vals
            if len(all_vals) > 1:
                mean = sum(all_vals) / len(all_vals)
                var  = sum((v - mean)**2 for v in all_vals) / len(all_vals)
                std  = var**0.5
                disc = abs(pos_med - neg_med) / (std + 1e-6)
                direction = "▲POS" if pos_med > neg_med else "▼POS"
                print(f"    {feat:<35} {pos_med:>8.3f} {neg_med:>8.3f} {disc:>8.3f} {direction}")

    # ── 9. Extraction status summary ─────────────────────────────────────────
    statuses = Counter(r.get("extraction_status", "LEGACY") for r in rows)
    print(f"\n[9] Extraction status: {dict(statuses)}")

    fail_rows = [r for r in rows if r.get("extraction_status") == "FAILED"]
    if fail_rows:
        print(f"    Failed records (not silently excluded, included in CSV):")
        err_types = Counter()
        for r in fail_rows:
            err = r.get("error", "")
            if "Connection" in err: err_types["CONNECTION"] += 1
            elif "Timeout"  in err: err_types["TIMEOUT"]    += 1
            else:                    err_types["OTHER"]       += 1
        for et, cnt in sorted(err_types.items(), key=lambda x: -x[1]):
            print(f"      {et}: {cnt}")

    # ── Write validation report ───────────────────────────────────────────────
    summary = {
        "csv": str(args.csv),
        "n_total": len(rows),
        "n_ok": statuses.get("OK", 0) + statuses.get("LEGACY", 0),
        "n_partial": statuses.get("PARTIAL", 0),
        "n_failed": statuses.get("FAILED", 0),
        "n_pos": label_counts.get("1", 0) + label_counts.get(1, 0),
        "n_neg": label_counts.get("0", 0) + label_counts.get(0, 0),
        "n_spatial_duplicates": len(duplicates),
        "n_coord_issues": len(coord_issues),
        "n_range_violations": total_range,
        "commodities": dict(comm_counts.most_common(15)),
    }

    with open(RPT_DIR / "validation_report.json", "w") as f:
        json.dump(summary, f, indent=2)

    rpt_md = [
        "# NOVA7 Feature Matrix Validation Report",
        "",
        f"**Source**: `{args.csv}`  ",
        f"**Records**: {len(rows)} total ({statuses.get('OK',0)+statuses.get('LEGACY',0)} OK, "
        f"{statuses.get('PARTIAL',0)} partial, {statuses.get('FAILED',0)} failed)",
        f"**Labels**: N+={summary['n_pos']} mines, N-={summary['n_neg']} controls",
        "",
        "## Quality Summary",
        "",
        f"| Check | Result |",
        f"|-------|--------|",
        f"| Coordinate issues | {len(coord_issues)} |",
        f"| Feature range violations | {total_range} |",
        f"| Spatial duplicates (<1km) | {len(duplicates)} |",
        f"| Positives missing commodity | {none_comm} |",
        f"| Positives with Iron_Oxide=0 | {pos_zero_iron} |",
        "",
        "## Feature Discrimination",
        "",
        "Features ranked by median absolute difference between positive and negative classes (standardised).",
        "",
        "| Feature | POS median | NEG median | Direction | Discriminability |",
        "|---------|-----------|-----------|-----------|-----------------|",
    ]

    disc_rows = []
    for feat in CORE_FEATURES:
        pos_vals = [fv(r.get(feat)) for r in ok_rows if str(r.get("label")) == "1"]
        neg_vals = [fv(r.get(feat)) for r in ok_rows if str(r.get("label")) == "0"]
        if pos_vals and neg_vals:
            pos_med = sorted(pos_vals)[len(pos_vals)//2]
            neg_med = sorted(neg_vals)[len(neg_vals)//2]
            all_vals = pos_vals + neg_vals
            mean = sum(all_vals) / len(all_vals)
            var  = sum((v - mean)**2 for v in all_vals) / len(all_vals)
            std  = var**0.5
            disc = abs(pos_med - neg_med) / (std + 1e-6)
            disc_rows.append((feat, pos_med, neg_med, disc))

    for feat, pm, nm, disc in sorted(disc_rows, key=lambda x: -x[3]):
        direction = "POS>NEG" if pm > nm else "NEG>POS"
        rpt_md.append(f"| {feat} | {pm:.3f} | {nm:.3f} | {direction} | {disc:.3f} |")

    rpt_md += [
        "",
        "## Data Provenance",
        "",
        "- **Source**: USGS MRDS, filtered to Producer/Past Producer, score A/B/C, metallic commodities",
        "- **Spatial dedup**: 5 km minimum separation in source DB",
        "- **Labels**: 1=confirmed mine, 0=hardcoded non-mineralised control",
        "- **Features**: NOVA7 /api/analyze → Google Earth Engine Sentinel-2/ASTER/Sentinel-1",
        "- **Failed extractions**: included in CSV with extraction_status=FAILED (not silently excluded)",
        "- **Partial extractions**: included with extraction_quality score and missing_features list",
        "",
        "## Notes for Investigators",
        "",
        "1. `Confidence` and `Primary_Score` are **MCDA outputs**, not raw spectral features.",
        "   Include them for MCDA evaluation but exclude from ML feature sets to prevent leakage.",
        "2. `Mine_Proximity_Score` and `Deposit_Density_Count` may encode proximity to known mines.",
        "   These are **data leakage risks** for greenfield exploration evaluation.",
        "3. Failed records should be investigated before final exclusion decisions.",
    ]

    with open(RPT_DIR / "validation_report.md", "w") as f:
        f.write("\n".join(rpt_md))

    print(f"\nValidation complete. Report: {RPT_DIR / 'validation_report.md'}")
    return summary


if __name__ == "__main__":
    main()
