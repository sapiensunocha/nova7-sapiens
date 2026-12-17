"""
NOVA7 ML Prospectivity Inference — production inference module.
Loaded lazily at first call; returns None gracefully if model not trained yet.
"""
import logging
import pickle
from pathlib import Path

logger = logging.getLogger("PROSPECTIVITY_ML")

_MODEL_PATHS = [
    Path(__file__).parent / "calibration/models/best_model_v2.pkl",   # v2 (GradientBoosting, 11-model comparison)
    Path(__file__).parent / "calibration/models/best_model.pkl",       # v1 fallback (LR_L2, ROC-AUC=0.633)
]

_cache = None


def _load():
    global _cache
    if _cache is not None:
        return _cache
    for p in _MODEL_PATHS:
        if p.exists():
            try:
                with open(p, "rb") as f:
                    _cache = pickle.load(f)
                logger.info(f"ML prospectivity model loaded from {p} — {_cache['metrics'].get('model','?')} ROC-AUC={_cache['metrics'].get('roc_auc','?')}")
                return _cache
            except Exception as e:
                logger.warning(f"Could not load ML model from {p}: {e}")
    return None


def score(analysis_indicators: dict, confidence: float) -> dict:
    """
    Given the Indicators dict from /api/analyze and the MCDA confidence,
    return ML prospectivity fields to merge into the response.
    Gracefully returns None values if no model is available.
    """
    pkg = _load()
    if pkg is None:
        return {
            "ML_Prospectivity_Score": None,
            "ML_Prospectivity_Class": None,
            "ML_Prospectivity_Probability": None,
            "ML_Model": "none",
        }

    model      = pkg["model"]
    feat_cols  = pkg.get("feature_cols", [])
    model_name = pkg["metrics"].get("model", "unknown")

    ind = analysis_indicators

    def g(key, default=0.0):
        v = ind.get(key)
        if v is None:
            return float(default)
        try:
            return float(v)
        except (TypeError, ValueError):
            return float(default)

    # Map training column names → values from the live Indicators dict.
    # IMPORTANT: column names here must exactly match extract_features_v2.py training convention.
    # Verified 2026-12-17: TPI_Ridge = raw TPI; TPI_Valley = -TPI (training extraction lines 256-257).
    # Verified 2026-12-17: Aspect_N = g("Northness") — training used ind("Northness") for Aspect_N.
    tpi_val = g("TPI")
    col_map = {
        # Core spectral (Indicators keys differ from training column names)
        "Iron_Oxide_Index":          g("Iron"),
        "Hydroxyl_Index":            g("Hydroxyl"),
        "Silica_Index":              g("Silica"),
        "SAR_Structure_Index":       g("Structure"),
        # Supplementary spectral
        "Thermal_Anomaly":           g("Thermal_Anomaly"),
        "NDVI_Anomaly":              g("NDVI_Anomaly"),
        "Lineament_Density":         g("Lineament_Density"),
        # Terrain (SRTM) — training convention: TPI_Ridge = raw TPI; TPI_Valley = -TPI
        "TRI":                       g("TRI"),
        "TPI_Ridge":                 tpi_val,
        "TPI_Valley":                -tpi_val,
        "Drainage_Density":          g("Drainage_Density"),
        "TWI":                       g("TWI"),
        "Curvature":                 g("Curvature"),
        # Fixed: training column is "Aspect_N"; Indicators stores it under "Northness"
        "Aspect_N":                  g("Northness"),
        # ASTER TIR
        "ASTER_Silica_TIR":          g("ASTER_Silica_TIR"),
        "ASTER_Carbonate_TIR":       g("ASTER_Carbonate_TIR"),
        "ASTER_Mafic_TIR":           g("ASTER_Mafic_TIR"),
        # Terrain scalar
        "Elevation_m":               g("Elevation_m"),
        "Slope_Deg":                 g("Slope"),
        # Legacy land cover
        "Dense_Vegetation_Fraction": g("Dense_Vegetation_Fraction"),
        "Arid_Bare_Fraction":        g("Arid_Bare_Fraction"),
        "Water_Fraction":            g("Water_Fraction"),
        # ESA WorldCover v2
        "WC_Tree_Fraction":          g("WC_Tree_Fraction"),
        "WC_Cropland_Fraction":      g("WC_Cropland_Fraction"),
        "WC_Urban_Fraction":         g("WC_Urban_Fraction"),
        "WC_Bare_Fraction":          g("WC_Bare_Fraction"),
        "WC_Grassland_Fraction":     g("WC_Grassland_Fraction"),
    }

    X = [[col_map.get(c, 0.0) for c in feat_cols]]

    try:
        prob  = float(model.predict_proba(X)[0][1])
        score_int = int(round(prob * 100))

        if score_int >= 75:
            ml_class = "Priority Target"
        elif score_int >= 60:
            ml_class = "Strong Anomaly"
        elif score_int >= 45:
            ml_class = "Moderate Anomaly"
        elif score_int >= 30:
            ml_class = "Weak Anomaly"
        else:
            ml_class = "Not Prospective"

        metrics    = pkg.get("metrics", {})
        pilot_flag = pkg.get("pilot", True)
        n_train    = pkg.get("n_train", 0)
        cv_auc     = metrics.get("roc_auc", None)

        return {
            # Scores and classification
            "ML_Prospectivity_Score":        score_int,
            "ML_Prospectivity_Class":        ml_class,

            # Uncalibrated rank score — clearly labelled, not an absolute probability
            "ML_Rank_Score_Uncalibrated":    round(prob, 4),

            # Model provenance
            "ML_Model":                      model_name,
            "ML_Model_CV_AUC":               cv_auc,
            "ML_Training_N":                 n_train,

            # Evidence quality and limitations
            "ML_Calibration_Status":         "UNCALIBRATED",
            "ML_Evidence_Class":             "PILOT_E0" if pilot_flag else "E0",
            "ML_Scientific_Limitations": (
                "Satellite-only E0 screening. "
                "Rank score is uncalibrated — do not interpret as absolute probability. "
                "Agricultural and urban false positives remain at E0. "
                f"Trained on N={n_train} records (pilot); "
                "re-train after full 758-location extraction."
            ) if pilot_flag else (
                "Satellite-only E0 screening. "
                "Rank score is uncalibrated — do not interpret as absolute probability. "
                "Agricultural and urban false positives remain at E0."
            ),

            # Legacy field preserved for API backwards compatibility — clearly marked
            "ML_Prospectivity_Probability":  round(prob, 4),  # DEPRECATED: use ML_Rank_Score_Uncalibrated
        }
    except Exception as e:
        logger.warning(f"ML inference failed: {e}")
        return {
            "ML_Prospectivity_Score":       None,
            "ML_Prospectivity_Class":       None,
            "ML_Rank_Score_Uncalibrated":   None,
            "ML_Prospectivity_Probability": None,
            "ML_Model":                     "error",
            "ML_Calibration_Status":        "UNAVAILABLE",
            "ML_Evidence_Class":            "NONE",
            "ML_Scientific_Limitations":    "ML model unavailable.",
        }
