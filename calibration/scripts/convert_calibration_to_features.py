"""
Convert existing calibration_report.json → feature_matrix.csv format.
This avoids re-running 65 EE queries — reuses the already-extracted indicator values.

Usage:
  python3 calibration/scripts/convert_calibration_to_features.py
"""

import json
import csv
from pathlib import Path

CAL_REPORT   = Path("/tmp/acceptance_reports/calibration_report.json")
OUT_CSV      = Path("/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/calibration/features/feature_matrix_65.csv")
OUT_CSV.parent.mkdir(parents=True, exist_ok=True)

# Map calibration report indicator keys → feature matrix column names
INDICATOR_MAP = {
    "Iron":                    "Iron_Oxide_Index",
    "Hydroxyl":                "Hydroxyl_Index",
    "Silica":                  "Silica_Index",
    "Structure":               "SAR_Structure_Index",
    "Thermal_Anomaly":         "Thermal_Anomaly",
    "NDVI_Anomaly":            "NDVI_Anomaly",
    "Lineament_Density":       "Lineament_Density",
    "TRI":                     "TRI",
    "TPI":                     "TPI_Ridge",
    "Drainage_Density":        "Drainage_Density",
    "ASTER_Silica_TIR":        "ASTER_Silica_TIR",
    "ASTER_Carbonate_TIR":     "ASTER_Carbonate_TIR",
    "ASTER_Mafic_TIR":         "ASTER_Mafic_TIR",
    "Elevation_m":             "Elevation_m",
    "Slope":                   "Slope_Deg",
    "Water_Fraction":          "Water_Fraction",
    "Dense_Vegetation_Fraction": "Dense_Vegetation_Fraction",
    "Arid_Bare_Fraction":      "Arid_Bare_Fraction",
    "Mine_Proximity_Score":    "Mine_Proximity_Score",
    "Deposit_Density_Count":   "Deposit_Density_Count",
    "Primary_Score":           "Primary_Score",
    "Supplementary_Score":     "Supplementary_Score",
    "Spectral_Anomaly_Index":  "Spectral_Anomaly_Index",
    "Data_Quality_Score":      "Data_Quality_Score",
    "Land_Cover_Class":        "Land_Cover_Class",
}

FEATURE_COLS = [
    "id", "name", "lat", "lng", "country", "commodity", "deposit_type",
    "land_cover", "label", "source", "mrds_score",
    "Iron_Oxide_Index", "Hydroxyl_Index", "Silica_Index", "SAR_Structure_Index",
    "Thermal_Anomaly", "NDVI_Anomaly", "Lineament_Density",
    "TRI", "TPI_Ridge", "TPI_Valley", "Drainage_Density",
    "ASTER_Silica_TIR", "ASTER_Carbonate_TIR", "ASTER_Mafic_TIR",
    "Elevation_m", "Slope_Deg",
    "Water_Fraction", "Dense_Vegetation_Fraction", "Arid_Bare_Fraction",
    "Mine_Proximity_Score", "Deposit_Density_Count",
    "Primary_Score", "Supplementary_Score", "Spectral_Anomaly_Index",
    "Confidence", "Data_Quality_Score", "Land_Cover_Class", "error",
]


def convert():
    with open(CAL_REPORT) as f:
        cal = json.load(f)

    results = cal.get("per_location_results", [])
    print(f"Found {len(results)} results in calibration report")

    rows = []
    for r in results:
        if r.get("error"):
            print(f"  Skip (error): {r.get('name')}")
            continue

        label_str = r.get("label", "POSITIVE")
        label = 1 if label_str == "POSITIVE" else 0

        ind = r.get("indicators", {})

        row = {
            "id":       f"cal_{r.get('id', 0)}",
            "name":     r.get("name", ""),
            "lat":      r.get("lat", 0),
            "lng":      r.get("lng", 0),
            "country":  r.get("country", ""),
            "commodity": r.get("commodity", ""),
            "deposit_type": r.get("deposit_type", "unknown"),
            "land_cover": r.get("land_cover", "unknown"),
            "label":    label,
            "source":   r.get("source", "calibration"),
            "mrds_score": "",
            "error":    "",
        }

        # Map indicator values
        for ind_key, feat_key in INDICATOR_MAP.items():
            row[feat_key] = ind.get(ind_key, 0)

        # TPI_Valley = negative TPI (ridge vs valley sign convention)
        row["TPI_Valley"] = -float(row.get("TPI_Ridge", 0))

        # Confidence from top-level result
        row["Confidence"] = r.get("confidence", 0)

        rows.append(row)

    print(f"Converting {len(rows)} valid results...")
    with open(OUT_CSV, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FEATURE_COLS)
        writer.writeheader()
        writer.writerows(rows)

    pos = sum(1 for r in rows if r["label"] == 1)
    neg = sum(1 for r in rows if r["label"] == 0)
    print(f"Written {len(rows)} rows (N+={pos}, N-={neg}) to {OUT_CSV}")

    # Quick feature stats
    import statistics
    for feat in ["Iron_Oxide_Index", "Hydroxyl_Index", "Dense_Vegetation_Fraction", "Confidence"]:
        vals = [float(r.get(feat, 0)) for r in rows]
        pos_vals = [float(rows[i].get(feat, 0)) for i in range(len(rows)) if rows[i]["label"] == 1]
        neg_vals = [float(rows[i].get(feat, 0)) for i in range(len(rows)) if rows[i]["label"] == 0]
        if pos_vals and neg_vals:
            print(f"  {feat:<30}  POS median={statistics.median(pos_vals):.3f}  NEG median={statistics.median(neg_vals):.3f}")


if __name__ == "__main__":
    convert()
