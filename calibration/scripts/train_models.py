"""
NOVA7 Mineral Prospectivity — Model Training & Validation Pipeline

Reads: calibration/features/feature_matrix.csv
Writes:
  calibration/models/model_comparison.json  — full metrics for all models
  calibration/models/best_model.pkl          — best-performing serialized model
  calibration/reports/model_cards.md         — human-readable model cards
  calibration/reports/confusion_matrices.txt — per-model confusion matrices

Models trained:
  1. MCDA baseline (from Confidence column — no retraining, just re-evaluate)
  2. Logistic Regression (L2)
  3. Random Forest (100 trees)
  4. XGBoost gradient boosting
  5. Ensemble (soft-vote of RF + XGB)

Cross-validation: Spatial block CV (5 continental blocks) to prevent geographic leakage.
"""

import json
import pickle
import sys
import argparse
from pathlib import Path

import numpy as np

try:
    import pandas as pd
    from sklearn.linear_model import LogisticRegression
    from sklearn.ensemble import RandomForestClassifier, VotingClassifier
    from sklearn.preprocessing import StandardScaler
    from sklearn.pipeline import Pipeline
    from sklearn.metrics import (
        roc_auc_score, f1_score, precision_recall_curve, average_precision_score,
        confusion_matrix
    )
    from sklearn.model_selection import cross_val_predict
except ImportError as e:
    print(f"Missing dependency: {e}\nRun: pip install scikit-learn pandas numpy")
    sys.exit(1)

try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except ImportError:
    HAS_XGB = False
    print("Warning: xgboost not available — skipping XGB model")

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
FEAT_CSV  = Path("/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/calibration/features/feature_matrix.csv")
OUT_DIR   = Path("/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/calibration/models")
RPT_DIR   = Path("/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/calibration/reports")
OUT_DIR.mkdir(parents=True, exist_ok=True)
RPT_DIR.mkdir(parents=True, exist_ok=True)

# Feature columns to use in ML models (all numeric, pre-extracted by EE)
FEATURE_COLS = [
    "Iron_Oxide_Index", "Hydroxyl_Index", "Silica_Index", "SAR_Structure_Index",
    "Thermal_Anomaly", "NDVI_Anomaly", "Lineament_Density",
    "TRI", "TPI_Ridge", "TPI_Valley", "Drainage_Density",
    "ASTER_Silica_TIR", "ASTER_Carbonate_TIR", "ASTER_Mafic_TIR",
    "Elevation_m", "Slope_Deg",
    "Dense_Vegetation_Fraction", "Arid_Bare_Fraction", "Water_Fraction",
]

# Continental block assignments for spatial CV (prevents geographic leakage)
def assign_block(country: str) -> int:
    """Assign each record to one of 5 continental blocks."""
    africa = {
        "South Africa", "Zimbabwe", "Zambia", "DRC", "Kenya", "Tanzania",
        "Ghana", "Mali", "Burkina Faso", "Guinea", "Sierra Leone",
        "Côte d'Ivoire", "Ivory Coast", "Nigeria", "Niger", "Morocco",
        "Algeria", "Libya", "Egypt", "Ethiopia", "Cameroon", "Senegal",
        "Uganda", "Rwanda", "Burundi", "Mozambique", "Botswana",
        "Namibia", "Angola", "Congo", "Republic of Congo", "Gabon",
        "Liberia", "Guinea-Bissau", "Togo", "Benin", "Somalia",
        "Uganda/Kenya/Tanzania", "International Waters",
    }
    americas = {
        "United States", "Canada", "Mexico", "Peru", "Chile", "Argentina",
        "Bolivia", "Brazil", "Venezuela", "Colombia", "Ecuador", "Guyana",
        "Suriname", "Paraguay", "Uruguay", "Cuba", "Honduras", "Guatemala",
        "Nicaragua", "Costa Rica", "Panama", "Dominican Republic", "Haiti",
    }
    europe_russia = {
        "Russia", "Sweden", "Finland", "Norway", "Spain", "Portugal",
        "France", "Germany", "Italy", "Greece", "Bulgaria", "Romania",
        "Poland", "Czech Republic", "Slovakia", "Serbia", "Bosnia",
        "Turkey", "Ukraine", "Kazakhstan", "Uzbekistan", "Kyrgyzstan",
        "Georgia", "Armenia", "Azerbaijan", "Ireland", "United Kingdom",
        "Greenland", "Antarctica",
    }
    asia_oceania = {
        "China", "India", "Japan", "South Korea", "Vietnam", "Thailand",
        "Myanmar", "Indonesia", "Philippines", "Malaysia", "Papua New Guinea",
        "Australia", "New Zealand", "Mongolia", "Pakistan", "Afghanistan",
        "Bangladesh", "Sri Lanka", "Nepal", "Bhutan", "Cambodia", "Laos",
        "Singapore", "Timor-Leste",
    }
    if country in africa:
        return 0
    elif country in americas:
        return 1
    elif country in europe_russia:
        return 2
    elif country in asia_oceania:
        return 3
    else:
        return 4  # Middle East, Central Asia, unknown


def evaluate_model(name, y_true, y_prob, y_pred):
    """Return metrics dict for a model."""
    roc = roc_auc_score(y_true, y_prob) if len(set(y_true)) > 1 else 0.5
    pr_auc = average_precision_score(y_true, y_prob)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel() if cm.size == 4 else (0, 0, 0, 0)
    sensitivity = tp / (tp + fn) if (tp + fn) > 0 else 0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0
    return {
        "model": name,
        "roc_auc": round(roc, 4),
        "pr_auc": round(pr_auc, 4),
        "f1": round(f1, 4),
        "sensitivity": round(sensitivity, 4),
        "specificity": round(specificity, 4),
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        "n_pos": int(y_true.sum()),
        "n_neg": int((1 - y_true).sum()),
    }


def print_model_card(metrics: dict) -> str:
    m = metrics
    return (
        f"## {m['model']}\n"
        f"- ROC-AUC: **{m['roc_auc']}**\n"
        f"- PR-AUC:  {m['pr_auc']}\n"
        f"- F1:      {m['f1']}\n"
        f"- Sensitivity (TPR): {m['sensitivity']:.1%} ({m['tp']}/{m['tp']+m['fn']} mines)\n"
        f"- Specificity (TNR): {m['specificity']:.1%} ({m['tn']}/{m['tn']+m['fp']} negatives)\n"
        f"- N+={m['n_pos']} N-={m['n_neg']}\n"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--min-records", type=int, default=100,
                        help="Minimum records required to train (default 100)")
    parser.add_argument("--feature-csv", type=Path, default=FEAT_CSV,
                        help="Path to feature matrix CSV (default: calibration/features/feature_matrix.csv)")
    args = parser.parse_args()
    feat_csv = args.feature_csv

    if not feat_csv.exists():
        print(f"Feature matrix not found: {feat_csv}")
        print("Run extract_features.py first.")
        sys.exit(1)

    df = pd.read_csv(feat_csv)
    print(f"Loaded {len(df)} records from {feat_csv}")
    print(f"Labels: {df['label'].value_counts().to_dict()}")
    print(f"Errors (skipped): {df['error'].ne('').sum()}")

    # Drop records with extraction errors
    df = df[df["error"].eq("") | df["error"].isna()].copy()

    if len(df) < args.min_records:
        print(f"Too few records ({len(df)}) — need at least {args.min_records}. Exiting.")
        sys.exit(1)

    # Fill missing feature values with column median
    for col in FEATURE_COLS:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(df[col].median())
        else:
            df[col] = 0.0

    # Assign spatial blocks
    df["block"] = df["country"].apply(assign_block)
    print(f"Spatial blocks: {df['block'].value_counts().sort_index().to_dict()}")

    X = df[FEATURE_COLS].values
    y = df["label"].values.astype(int)
    blocks = df["block"].values

    # ---------------------------------------------------------------------------
    # 1. MCDA baseline (Confidence score from EE, no ML)
    # ---------------------------------------------------------------------------
    mcda_probs = df["Confidence"].fillna(0).values / 100.0
    mcda_pred  = (mcda_probs >= 0.50).astype(int)
    mcda_m = evaluate_model("MCDA_v2026 (E0 baseline)", y, mcda_probs, mcda_pred)
    print(f"\nMCDA baseline — ROC-AUC: {mcda_m['roc_auc']} (target was 0.319 before fixes)")

    all_metrics = [mcda_m]

    # ---------------------------------------------------------------------------
    # Spatial block cross-validation for ML models
    # ---------------------------------------------------------------------------
    from sklearn.model_selection import LeaveOneGroupOut
    logo = LeaveOneGroupOut()

    def spatial_cv_predict(clf, X, y, groups):
        y_prob = np.zeros(len(y))
        for train_idx, test_idx in logo.split(X, y, groups):
            if len(set(y[train_idx])) < 2:
                y_prob[test_idx] = 0.5
                continue
            clf.fit(X[train_idx], y[train_idx])
            y_prob[test_idx] = clf.predict_proba(X[test_idx])[:, 1]
        return y_prob

    # ---------------------------------------------------------------------------
    # 2. Logistic Regression
    # ---------------------------------------------------------------------------
    print("\nTraining Logistic Regression (spatial block CV)...")
    lr_pipe = Pipeline([("scale", StandardScaler()), ("clf", LogisticRegression(C=0.1, max_iter=500))])
    lr_prob = spatial_cv_predict(lr_pipe, X, y, blocks)
    lr_pred = (lr_prob >= 0.5).astype(int)
    lr_m = evaluate_model("LogisticRegression_L2", y, lr_prob, lr_pred)
    all_metrics.append(lr_m)
    print(f"  ROC-AUC: {lr_m['roc_auc']}")

    # ---------------------------------------------------------------------------
    # 3. Random Forest
    # ---------------------------------------------------------------------------
    print("Training Random Forest (spatial block CV)...")
    rf = RandomForestClassifier(n_estimators=200, max_depth=8, min_samples_leaf=5,
                                class_weight="balanced", random_state=42, n_jobs=-1)
    rf_prob = spatial_cv_predict(rf, X, y, blocks)
    rf_pred = (rf_prob >= 0.5).astype(int)
    rf_m = evaluate_model("RandomForest_200", y, rf_prob, rf_pred)
    all_metrics.append(rf_m)
    print(f"  ROC-AUC: {rf_m['roc_auc']}")

    # ---------------------------------------------------------------------------
    # 4. XGBoost
    # ---------------------------------------------------------------------------
    if HAS_XGB:
        print("Training XGBoost (spatial block CV)...")
        pos_weight = (y == 0).sum() / max((y == 1).sum(), 1)
        xgb = XGBClassifier(n_estimators=200, max_depth=5, learning_rate=0.05,
                             subsample=0.8, colsample_bytree=0.8,
                             scale_pos_weight=pos_weight, eval_metric="logloss",
                             verbosity=0, random_state=42, n_jobs=-1)
        xgb_prob = spatial_cv_predict(xgb, X, y, blocks)
        xgb_pred = (xgb_prob >= 0.5).astype(int)
        xgb_m = evaluate_model("XGBoost_200", y, xgb_prob, xgb_pred)
        all_metrics.append(xgb_m)
        print(f"  ROC-AUC: {xgb_m['roc_auc']}")
    else:
        xgb_prob = None
        xgb_m    = None

    # ---------------------------------------------------------------------------
    # 5. Ensemble (RF + XGB soft-vote OOF probabilities)
    # ---------------------------------------------------------------------------
    if xgb_prob is not None:
        ens_prob = (rf_prob + xgb_prob) / 2
        ens_pred = (ens_prob >= 0.5).astype(int)
        ens_m = evaluate_model("Ensemble_RF+XGB", y, ens_prob, ens_pred)
        all_metrics.append(ens_m)
        print(f"  Ensemble ROC-AUC: {ens_m['roc_auc']}")

    # ---------------------------------------------------------------------------
    # Save best model (highest ROC-AUC among ML models)
    # ---------------------------------------------------------------------------
    ml_metrics = [m for m in all_metrics if m["model"] != "MCDA_v2026 (E0 baseline)"]
    best_m = max(ml_metrics, key=lambda m: m["roc_auc"]) if ml_metrics else mcda_m
    print(f"\nBest model: {best_m['model']} — ROC-AUC {best_m['roc_auc']}")

    # Retrain best model on full dataset for saving (supports LR, RF, XGB)
    best_fitted = None
    if "Logistic" in best_m["model"]:
        lr_pipe.fit(X, y)
        best_fitted = lr_pipe
    elif "RandomForest" in best_m["model"]:
        rf.fit(X, y)
        best_fitted = rf
    elif "XGBoost" in best_m["model"] and HAS_XGB:
        xgb.fit(X, y)
        best_fitted = xgb
    if best_fitted is not None:
        with open(OUT_DIR / "best_model.pkl", "wb") as f:
            pickle.dump({"model": best_fitted, "feature_cols": FEATURE_COLS, "metrics": best_m}, f)
        print(f"Model saved to {OUT_DIR / 'best_model.pkl'}")

    # ---------------------------------------------------------------------------
    # Save results
    # ---------------------------------------------------------------------------
    out_json = OUT_DIR / "model_comparison.json"
    with open(out_json, "w") as f:
        json.dump({"models": all_metrics, "feature_cols": FEATURE_COLS,
                   "n_total": len(df), "n_pos": int(y.sum()), "n_neg": int((1-y).sum())}, f, indent=2)
    print(f"\nResults saved to {out_json}")

    # Model cards
    cards_path = RPT_DIR / "model_cards.md"
    with open(cards_path, "w") as f:
        f.write("# NOVA7 Prospectivity Model Cards\n\n")
        f.write(f"Training set: N={len(df)}, N+={int(y.sum())}, N-={int((1-y).sum())}\n")
        f.write("Cross-validation: Leave-One-Continental-Block-Out (5 blocks)\n\n")
        f.write("---\n\n")
        for m in all_metrics:
            f.write(print_model_card(m) + "\n")
    print(f"Model cards saved to {cards_path}")

    # Feature importance (from RF)
    if "RandomForest" in best_m["model"]:
        rf.fit(X, y)
        importances = sorted(zip(FEATURE_COLS, rf.feature_importances_), key=lambda x: -x[1])
        print("\nTop 10 feature importances (Random Forest):")
        for feat, imp in importances[:10]:
            print(f"  {feat:<35} {imp:.4f}")

    # Summary comparison table
    print("\n--- Model Comparison ---")
    print(f"{'Model':<35} {'ROC-AUC':>8} {'PR-AUC':>8} {'Sens':>6} {'Spec':>6}")
    print("-" * 70)
    for m in sorted(all_metrics, key=lambda x: -x["roc_auc"]):
        print(f"{m['model']:<35} {m['roc_auc']:>8.4f} {m['pr_auc']:>8.4f} "
              f"{m['sensitivity']:>6.1%} {m['specificity']:>6.1%}")


if __name__ == "__main__":
    main()
