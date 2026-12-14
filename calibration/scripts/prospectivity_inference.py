"""
NOVA7 ML Prospectivity Inference — integrates trained model with EE output.

Usage (standalone):
  python3 prospectivity_inference.py --lat -4.05 --lng 137.12 --mineral copper

Integration (import):
  from calibration.scripts.prospectivity_inference import score_location_ml
  result = score_location_ml(analysis_dict)
"""

import json
import pickle
import sys
from pathlib import Path

MODEL_PATH = Path("/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/calibration/models/best_model.pkl")

FEATURE_COLS = [
    "Iron_Oxide_Index", "Hydroxyl_Index", "Silica_Index", "SAR_Structure_Index",
    "Thermal_Anomaly", "NDVI_Anomaly", "Lineament_Density",
    "TRI", "TPI_Ridge", "TPI_Valley", "Drainage_Density",
    "ASTER_Silica_TIR", "ASTER_Carbonate_TIR", "ASTER_Mafic_TIR",
    "Elevation_m", "Slope_Deg",
    "Dense_Vegetation_Fraction", "Arid_Bare_Fraction", "Water_Fraction",
]

_model_cache = None


def _load_model():
    global _model_cache
    if _model_cache is None:
        if not MODEL_PATH.exists():
            return None
        with open(MODEL_PATH, "rb") as f:
            _model_cache = pickle.load(f)
    return _model_cache


def score_location_ml(analysis: dict) -> dict:
    """
    Given an analysis dict from /api/analyze, return ML prospectivity scores.
    Returns the MCDA Confidence if no model is available (graceful degradation).
    """
    pkg = _load_model()
    if pkg is None:
        return {
            "ML_Prospectivity_Probability": None,
            "ML_Prospectivity_Score": None,
            "ML_Model_Name": "none",
            "ML_Available": False,
        }

    model       = pkg["model"]
    feat_cols   = pkg.get("feature_cols", FEATURE_COLS)
    model_name  = pkg["metrics"].get("model", "unknown")

    # Build feature vector from analysis response (handle nested structure)
    indicators = analysis.get("Indicators", {})

    def get_feat(key):
        # Try direct, then Indicators dict
        v = analysis.get(key, indicators.get(key))
        if v is None:
            # Alias mapping for field name differences
            aliases = {
                "Iron_Oxide_Index":    ["Iron", "iron_oxide"],
                "Hydroxyl_Index":      ["Hydroxyl", "hydroxyl"],
                "Silica_Index":        ["Silica", "silica"],
                "SAR_Structure_Index": ["Structure", "structure", "SAR_Structure"],
                "Elevation_m":         ["Elevation_m", "elevation"],
            }
            for alias in aliases.get(key, []):
                v = analysis.get(alias, indicators.get(alias))
                if v is not None:
                    break
        return float(v) if v is not None else 0.0

    X = [[get_feat(col) for col in feat_cols]]

    prob  = float(model.predict_proba(X)[0][1])
    score = int(round(prob * 100))

    # Map probability to prospectivity class (matches MCDA class labels)
    if score >= 75:
        ml_class = "Priority Target"
    elif score >= 60:
        ml_class = "Strong Anomaly"
    elif score >= 45:
        ml_class = "Moderate Anomaly"
    elif score >= 30:
        ml_class = "Weak Anomaly"
    else:
        ml_class = "Not Prospective"

    return {
        "ML_Prospectivity_Probability": round(prob, 4),
        "ML_Prospectivity_Score":       score,
        "ML_Prospectivity_Class":       ml_class,
        "ML_Model_Name":                model_name,
        "ML_Available":                 True,
    }


def main():
    import argparse
    import requests

    parser = argparse.ArgumentParser()
    parser.add_argument("--lat",     type=float, required=True)
    parser.add_argument("--lng",     type=float, required=True)
    parser.add_argument("--mineral", default="gold")
    parser.add_argument("--backend", default="http://localhost:5001")
    args = parser.parse_args()

    print(f"Scanning lat={args.lat} lng={args.lng} mineral={args.mineral}...")
    resp = requests.post(f"{args.backend}/api/analyze", json={
        "lat": args.lat, "lng": args.lng, "mineral": args.mineral,
        "email": "test@xeltis.org",
    }, timeout=90)

    if resp.status_code != 200:
        print(f"API error {resp.status_code}: {resp.text[:200]}")
        sys.exit(1)

    analysis = resp.json().get("analysis", {})
    ml = score_location_ml(analysis)

    print(f"\n--- MCDA E0 Score ---")
    print(f"  Confidence:        {analysis.get('Confidence')}")
    print(f"  Prospectivity:     {analysis.get('Prospectivity_Class')}")
    print(f"  Spectral Anomaly:  {analysis.get('Spectral_Anomaly_Index')}")

    print(f"\n--- ML Score (spatial block CV) ---")
    if ml["ML_Available"]:
        print(f"  Model:             {ml['ML_Model_Name']}")
        print(f"  Probability:       {ml['ML_Prospectivity_Probability']:.1%}")
        print(f"  Score:             {ml['ML_Prospectivity_Score']}")
        print(f"  Class:             {ml['ML_Prospectivity_Class']}")
    else:
        print("  No trained model available. Run train_models.py first.")


if __name__ == "__main__":
    main()
