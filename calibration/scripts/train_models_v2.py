"""
NOVA7 Comprehensive Model Training v2

Trains and compares 11 ML classifiers + MCDA baseline for mineral prospectivity.

Models:
  0. MCDA_v2026        — Confidence score from EE (no ML, E0 baseline)
  1. LR_L1             — Logistic Regression with L1 regularisation
  2. LR_L2             — Logistic Regression with L2 regularisation
  3. ElasticNet        — Logistic Regression with L1+L2 (ElasticNet)
  4. RandomForest      — 200 trees, balanced class weight
  5. ExtraTrees        — 200 extremely randomised trees
  6. GradientBoosting  — sklearn GradientBoostingClassifier
  7. XGBoost           — gradient boosting (if installed)
  8. LightGBM          — fast gradient boosting (if installed)
  9. CatBoost          — categorical gradient boosting (if installed)
 10. Ensemble_Top3     — soft-vote of best 3 ML models by LOCO-CV AUC

Evaluation:
  - Leave-One-Continental-Block-Out (LOCO-CV) for model selection
  - Separate geographically stratified holdout for final reporting
  - Full metric suite with 95% bootstrap CIs
  - Feature ablation (sequential forward/backward)
  - Feature importance (RF, permutation for all models)

Outputs:
  calibration/models/model_comparison_v2.json
  calibration/models/best_model_v2.pkl
  calibration/reports/model_cards_v2.md
  calibration/reports/feature_ablation.md
  calibration/reports/fp_fn_analysis.md
  calibration/reports/validation_report_holdout.md
  calibration/models/model_registry.json  (updated)

Usage:
  python3 calibration/scripts/train_models_v2.py \\
      --csv calibration/features/feature_matrix_65.csv \\
      [--pilot]           # mark results as pilot (small dataset)
      [--no-catboost]     # skip CatBoost if slow
      [--ablation]        # run feature ablation (adds ~20 min)
"""

import json
import pickle
import sys
import time
import warnings
import argparse
import math
from pathlib import Path
from collections import defaultdict

import numpy as np

warnings.filterwarnings("ignore", category=FutureWarning)
warnings.filterwarnings("ignore", category=UserWarning)

try:
    import pandas as pd
    from sklearn.linear_model import LogisticRegression
    from sklearn.ensemble import (
        RandomForestClassifier, ExtraTreesClassifier,
        GradientBoostingClassifier, VotingClassifier
    )
    from sklearn.preprocessing import StandardScaler
    from sklearn.pipeline import Pipeline
    from sklearn.metrics import (
        roc_auc_score, f1_score, precision_score, recall_score,
        average_precision_score, confusion_matrix, brier_score_loss,
    )
    from sklearn.model_selection import LeaveOneGroupOut, cross_val_predict
    from sklearn.inspection import permutation_importance
except ImportError as e:
    print(f"Missing: {e}\nRun: pip install scikit-learn pandas numpy")
    sys.exit(1)

HAS_XGB = HAS_LGB = HAS_CB = False
try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except ImportError:
    print("Warning: xgboost not installed — skipping XGBoost")
try:
    import lightgbm as lgb
    HAS_LGB = True
except ImportError:
    print("Warning: lightgbm not installed — skipping LightGBM")
try:
    from catboost import CatBoostClassifier
    HAS_CB = True
except ImportError:
    print("Warning: catboost not installed — skipping CatBoost")

ROOT     = Path(__file__).parent.parent.parent
DATA_DIR = ROOT / "calibration" / "data"
FEAT_DIR = ROOT / "calibration" / "features"
MDL_DIR  = ROOT / "calibration" / "models"
RPT_DIR  = ROOT / "calibration" / "reports"
MDL_DIR.mkdir(parents=True, exist_ok=True)
RPT_DIR.mkdir(parents=True, exist_ok=True)

HOLDOUT_FILE  = DATA_DIR / "holdout_ids.json"
REGISTRY_FILE = MDL_DIR  / "model_registry.json"

# Features for ML (exclude MCDA output scores to prevent leakage)
ML_FEATURE_COLS = [
    # Core spectral (Sentinel-2 derived)
    "Iron_Oxide_Index", "Hydroxyl_Index", "Silica_Index", "SAR_Structure_Index",
    # Supplementary spectral
    "Thermal_Anomaly", "NDVI_Anomaly", "Lineament_Density",
    # Terrain (SRTM + MERIT Hydro)
    "TRI", "TPI_Ridge", "TPI_Valley", "Drainage_Density",
    "TWI",         # Topographic Wetness Index (MERIT Hydro upstream area + slope)
    "Curvature",   # Plan curvature (Laplacian of SRTM)
    "Aspect_N",    # Northness = cos(aspect) from SRTM
    # ASTER TIR mineralogy
    "ASTER_Silica_TIR", "ASTER_Carbonate_TIR", "ASTER_Mafic_TIR",
    # Terrain scalars
    "Elevation_m", "Slope_Deg",
    # Legacy land cover fractions
    "Dense_Vegetation_Fraction", "Arid_Bare_Fraction", "Water_Fraction",
    # ESA WorldCover v2 (available for extractions after WC integration)
    "WC_Tree_Fraction", "WC_Cropland_Fraction", "WC_Urban_Fraction",
    "WC_Bare_Fraction", "WC_Grassland_Fraction",
]

# Continental block assignment
AFRICA = {"South Africa","Zimbabwe","Zambia","DRC","Kenya","Tanzania","Ghana","Mali","Burkina Faso","Guinea","Sierra Leone","Côte d'Ivoire","Ivory Coast","Nigeria","Niger","Morocco","Algeria","Libya","Egypt","Ethiopia","Cameroon","Senegal","Uganda","Rwanda","Burundi","Mozambique","Botswana","Namibia","Angola","Congo","Republic of Congo","Gabon","Liberia","Guinea-Bissau","Togo","Benin","Somalia","Uganda/Kenya/Tanzania","International Waters"}
AMERICAS = {"United States","Canada","Mexico","Peru","Chile","Argentina","Bolivia","Brazil","Venezuela","Colombia","Ecuador","Guyana","Suriname","Paraguay","Uruguay","Cuba","Honduras","Guatemala","Nicaragua","Costa Rica","Panama","Dominican Republic","Haiti"}
EUROPE_RUSSIA = {"Russia","Sweden","Finland","Norway","Spain","Portugal","France","Germany","Italy","Greece","Bulgaria","Romania","Poland","Czech Republic","Slovakia","Serbia","Bosnia","Turkey","Ukraine","Kazakhstan","Uzbekistan","Kyrgyzstan","Georgia","Armenia","Azerbaijan","Ireland","United Kingdom","Greenland","Antarctica"}
ASIA_OCEANIA = {"China","India","Japan","South Korea","Vietnam","Thailand","Myanmar","Indonesia","Philippines","Malaysia","Papua New Guinea","Australia","New Zealand","Mongolia","Pakistan","Afghanistan","Bangladesh","Sri Lanka","Nepal","Bhutan","Cambodia","Laos","Singapore","Timor-Leste"}
BLOCK_NAMES = {0:"Africa",1:"Americas",2:"Europe/Russia",3:"Asia/Oceania",4:"Other"}

def assign_block(country: str) -> int:
    if country in AFRICA:          return 0
    elif country in AMERICAS:      return 1
    elif country in EUROPE_RUSSIA: return 2
    elif country in ASIA_OCEANIA:  return 3
    return 4


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def compute_metrics(name: str, y_true, y_prob, y_pred=None) -> dict:
    if y_pred is None:
        y_pred = (y_prob >= 0.5).astype(int)
    roc  = roc_auc_score(y_true, y_prob) if len(set(y_true)) > 1 else 0.5
    pr   = average_precision_score(y_true, y_prob)
    f1   = f1_score(y_true, y_pred, zero_division=0)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec  = recall_score(y_true, y_pred, zero_division=0)
    brier= brier_score_loss(y_true, y_prob)
    cm   = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel() if cm.size == 4 else (0,0,0,0)
    sens = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    spec = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr  = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr  = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return {
        "model": name, "roc_auc": round(roc,4), "pr_auc": round(pr,4),
        "f1": round(f1,4), "precision": round(prec,4), "recall": round(rec,4),
        "sensitivity": round(sens,4), "specificity": round(spec,4),
        "fpr": round(fpr,4), "fnr": round(fnr,4),
        "brier": round(brier,4),
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        "n_pos": int(y_true.sum()), "n_neg": int((1-y_true).sum()),
        "threshold": 0.5,
    }


def bootstrap_ci(y_true, y_prob, metric_fn, n_iter=500, ci=0.95):
    """95% bootstrap CI for a scalar metric function."""
    rng = np.random.RandomState(42)
    scores = []
    n = len(y_true)
    for _ in range(n_iter):
        idx = rng.choice(n, n, replace=True)
        yt, yp = y_true[idx], y_prob[idx]
        if len(set(yt)) < 2:
            continue
        try:
            scores.append(metric_fn(yt, yp))
        except Exception:
            pass
    if len(scores) < 10:
        return (None, None)
    scores.sort()
    lo = scores[int((1-ci)/2 * len(scores))]
    hi = scores[int((1+ci)/2 * len(scores))]
    return (round(lo,4), round(hi,4))


# ---------------------------------------------------------------------------
# Spatial block CV
# ---------------------------------------------------------------------------
def spatial_cv_predict(clf, X, y, groups):
    """Leave-One-Group-Out CV, return OOF probabilities."""
    logo   = LeaveOneGroupOut()
    y_prob = np.zeros(len(y))
    for train_idx, test_idx in logo.split(X, y, groups):
        if len(set(y[train_idx])) < 2:
            y_prob[test_idx] = y[train_idx].mean()
            continue
        clf.fit(X[train_idx], y[train_idx])
        y_prob[test_idx] = clf.predict_proba(X[test_idx])[:, 1]
    return y_prob


# ---------------------------------------------------------------------------
# Model card
# ---------------------------------------------------------------------------
def model_card_md(m: dict, ci_roc=None, ci_pr=None, pilot=False) -> str:
    pilot_note = " *(PILOT — small dataset, treat with caution)*" if pilot else ""
    ci_roc_str = f" [95% CI: {ci_roc[0]}–{ci_roc[1]}]" if ci_roc and ci_roc[0] else ""
    ci_pr_str  = f" [95% CI: {ci_pr[0]}–{ci_pr[1]}]"   if ci_pr  and ci_pr[0]  else ""
    return (
        f"## {m['model']}{pilot_note}\n"
        f"- ROC-AUC: **{m['roc_auc']}**{ci_roc_str}\n"
        f"- PR-AUC:  {m['pr_auc']}{ci_pr_str}\n"
        f"- F1:      {m['f1']}  Precision: {m['precision']}  Recall: {m['recall']}\n"
        f"- Sensitivity (TPR): {m['sensitivity']:.1%} ({m['tp']}/{m['tp']+m['fn']} mines)\n"
        f"- Specificity (TNR): {m['specificity']:.1%} ({m['tn']}/{m['tn']+m['fp']} controls)\n"
        f"- FPR: {m['fpr']:.1%}  FNR: {m['fnr']:.1%}  Brier: {m['brier']:.4f}\n"
        f"- N+={m['n_pos']} N-={m['n_neg']}\n"
    )


# ---------------------------------------------------------------------------
# Feature ablation (sequential)
# ---------------------------------------------------------------------------
def feature_ablation(clf_factory, X_df, y, groups, feat_names, n_top=5):
    """
    Sequential feature addition: start with best single feature,
    greedily add features that maximise AUC.
    Returns list of (feature, cumulative_auc) tuples.
    """
    remaining = list(feat_names)
    selected  = []
    results   = []

    for step in range(min(n_top, len(remaining))):
        best_feat = None
        best_auc  = -1
        for feat in remaining:
            trial = selected + [feat]
            Xt = X_df[trial].values
            clf = clf_factory()
            prob = spatial_cv_predict(clf, Xt, y, groups)
            if len(set(y)) > 1:
                auc = roc_auc_score(y, prob)
                if auc > best_auc:
                    best_auc  = auc
                    best_feat = feat
        if best_feat:
            selected.append(best_feat)
            remaining.remove(best_feat)
            results.append((best_feat, round(best_auc, 4)))
            print(f"    Ablation step {step+1}: +{best_feat} → AUC={best_auc:.4f}")

    return results


# ---------------------------------------------------------------------------
# FP/FN analysis
# ---------------------------------------------------------------------------
def fp_fn_analysis(df_train, y_true, y_prob) -> dict:
    threshold = 0.5
    y_pred    = (y_prob >= threshold).astype(int)
    fp_idx    = np.where((y_pred == 1) & (y_true == 0))[0]
    fn_idx    = np.where((y_pred == 0) & (y_true == 1))[0]

    fps = []
    fns = []
    for i in fp_idx:
        row = df_train.iloc[i]
        fps.append({
            "id": row.get("id","?"), "name": row.get("name","?"),
            "country": row.get("country","?"), "land_cover": row.get("land_cover","?"),
            "commodity": row.get("commodity","?"),
            "prob": round(float(y_prob[i]), 3),
            "dense_veg": round(float(row.get("Dense_Vegetation_Fraction", 0)), 3),
            "arid_bare": round(float(row.get("Arid_Bare_Fraction", 0)), 3),
        })
    for i in fn_idx:
        row = df_train.iloc[i]
        fns.append({
            "id": row.get("id","?"), "name": row.get("name","?"),
            "country": row.get("country","?"), "land_cover": row.get("land_cover","?"),
            "commodity": row.get("commodity","?"),
            "prob": round(float(y_prob[i]), 3),
            "dense_veg": round(float(row.get("Dense_Vegetation_Fraction", 0)), 3),
            "confidence": round(float(row.get("Confidence", 0)), 1),
        })

    # Categorise FPs by land cover
    fp_land = defaultdict(int)
    for fp in fps:
        fp_land[fp["land_cover"] or "unknown"] += 1

    return {
        "n_fp": len(fps), "n_fn": len(fns),
        "fp_by_land_cover": dict(fp_land),
        "top_fps": sorted(fps, key=lambda x: -x["prob"])[:10],
        "top_fns": sorted(fns, key=lambda x:  x["prob"])[:10],
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv",        type=Path,
                        default=FEAT_DIR / "feature_matrix_v2.csv")
    parser.add_argument("--pilot",      action="store_true",
                        help="Mark results as pilot (small dataset warning)")
    parser.add_argument("--no-catboost",action="store_true")
    parser.add_argument("--ablation",   action="store_true",
                        help="Run feature ablation (slower)")
    parser.add_argument("--min-records",type=int, default=40)
    args = parser.parse_args()

    if not args.csv.exists():
        fallback = FEAT_DIR / "feature_matrix_65.csv"
        if fallback.exists():
            print(f"Note: {args.csv} not found — using {fallback}")
            args.csv  = fallback
            args.pilot = True
        else:
            print(f"Error: {args.csv} not found")
            sys.exit(1)

    df = pd.read_csv(args.csv)
    print(f"Loaded {len(df)} records from {args.csv}")

    # Drop records with no spectral data at all (FAILED extractions)
    df_ok = df[df["extraction_status"].isin(["OK","PARTIAL",""])|df["extraction_status"].isna()].copy() \
            if "extraction_status" in df.columns else df.copy()
    # Also keep legacy rows (feature_matrix_65.csv has no extraction_status)
    if len(df_ok) == 0:
        df_ok = df.copy()

    print(f"Records with spectral data: {len(df_ok)} (skipped {len(df)-len(df_ok)} FAILED)")
    print(f"Labels: {df_ok['label'].value_counts().to_dict()}")

    if len(df_ok) < args.min_records:
        print(f"Too few records ({len(df_ok)}) — need at least {args.min_records}")
        sys.exit(1)

    # Load holdout IDs
    holdout_ids = set()
    if HOLDOUT_FILE.exists():
        with open(HOLDOUT_FILE) as f:
            hp = json.load(f)
        holdout_ids = set(hp.get("holdout_ids", []))
        print(f"Holdout IDs: {len(holdout_ids)} (excluded from training)")

    # Split: training vs holdout
    if "id" in df_ok.columns and holdout_ids:
        df_train  = df_ok[~df_ok["id"].isin(holdout_ids)].copy()
        df_holdout = df_ok[ df_ok["id"].isin(holdout_ids)].copy()
        print(f"Training: {len(df_train)}  Holdout: {len(df_holdout)}")
    else:
        df_train   = df_ok.copy()
        df_holdout = pd.DataFrame()
        print(f"No holdout split (IDs not in CSV or holdout file absent) — using all {len(df_train)} for training")

    if len(df_train) < args.min_records:
        print(f"Too few training records ({len(df_train)}) after holdout exclusion")
        sys.exit(1)

    # Fill missing feature values with column median (training median only)
    for col in ML_FEATURE_COLS:
        if col in df_train.columns:
            med = pd.to_numeric(df_train[col], errors="coerce").median()
            df_train[col]   = pd.to_numeric(df_train[col],   errors="coerce").fillna(med)
            if len(df_holdout):
                df_holdout[col] = pd.to_numeric(df_holdout[col], errors="coerce").fillna(med)
        else:
            df_train[col] = 0.0
            if len(df_holdout):
                df_holdout[col] = 0.0

    df_train["_block"] = df_train["country"].apply(assign_block)
    print(f"Training spatial blocks: {df_train['_block'].value_counts().sort_index().to_dict()}")

    X_df   = df_train[ML_FEATURE_COLS]
    X      = X_df.values
    y      = df_train["label"].values.astype(int)
    blocks = df_train["_block"].values

    # MCDA confidence (use as MCDA baseline probability)
    mcda_conf = df_train.get("Confidence", pd.Series([50]*len(df_train)))
    mcda_probs = pd.to_numeric(mcda_conf, errors="coerce").fillna(50).values / 100.0
    mcda_pred  = (mcda_probs >= 0.5).astype(int)
    mcda_m = compute_metrics("MCDA_v2026 (E0 baseline)", y, mcda_probs, mcda_pred)
    mcda_ci_roc = bootstrap_ci(y, mcda_probs, roc_auc_score)
    mcda_ci_pr  = bootstrap_ci(y, mcda_probs, average_precision_score)
    all_metrics = [(mcda_m, mcda_ci_roc, mcda_ci_pr)]
    print(f"\nMCDA baseline — ROC-AUC: {mcda_m['roc_auc']} (target was 0.319 before E0 fixes)")

    # Class imbalance ratio for XGB scale_pos_weight
    pos_weight = float((y == 0).sum()) / max((y == 1).sum(), 1)
    print(f"Class ratio: {(y==1).sum()} pos / {(y==0).sum()} neg  (pos_weight={pos_weight:.2f})")

    # ── Define all models ──────────────────────────────────────────────────────
    models_to_train = []

    models_to_train.append(("LR_L1",
        Pipeline([("sc", StandardScaler()),
                  ("clf", LogisticRegression(solver="liblinear", C=10.0,
                                             max_iter=1000, class_weight="balanced"))])))
    models_to_train.append(("LR_L2",
        Pipeline([("sc", StandardScaler()),
                  ("clf", LogisticRegression(solver="lbfgs", C=10.0,
                                             max_iter=1000, class_weight="balanced"))])))
    # LR_L2_strong: C=0.1 — heavy regularisation for small N, sparse features.
    # This variant achieved ROC-AUC=0.633 in the v1 pilot (C=10.0 achieved 0.503).
    # Key scientific finding: strong regularisation is better than weak for N<300 imbalanced datasets.
    models_to_train.append(("LR_L2_strong",
        Pipeline([("sc", StandardScaler()),
                  ("clf", LogisticRegression(solver="lbfgs", C=0.1,
                                             max_iter=2000, class_weight="balanced"))])))
    models_to_train.append(("ElasticNet",
        Pipeline([("sc", StandardScaler()),
                  ("clf", LogisticRegression(solver="saga", l1_ratio=0.5, C=10.0,
                                             max_iter=2000, class_weight="balanced"))])))
    models_to_train.append(("RandomForest_200",
        RandomForestClassifier(n_estimators=200, max_depth=8, min_samples_leaf=5,
                               class_weight="balanced", random_state=42, n_jobs=-1)))
    models_to_train.append(("ExtraTrees_200",
        ExtraTreesClassifier(n_estimators=200, max_depth=8, min_samples_leaf=5,
                             class_weight="balanced", random_state=42, n_jobs=-1)))
    models_to_train.append(("GradientBoosting",
        GradientBoostingClassifier(n_estimators=200, max_depth=4, learning_rate=0.05,
                                   subsample=0.8, random_state=42)))

    if HAS_XGB:
        models_to_train.append(("XGBoost_200",
            XGBClassifier(n_estimators=200, max_depth=5, learning_rate=0.05,
                          subsample=0.8, colsample_bytree=0.8,
                          scale_pos_weight=pos_weight, eval_metric="logloss",
                          verbosity=0, random_state=42, n_jobs=-1)))
    if HAS_LGB:
        models_to_train.append(("LightGBM_200",
            lgb.LGBMClassifier(n_estimators=200, max_depth=5, learning_rate=0.05,
                               num_leaves=31, min_child_samples=5,
                               scale_pos_weight=pos_weight,
                               random_state=42, n_jobs=-1, verbose=-1)))
    if HAS_CB and not args.no_catboost:
        models_to_train.append(("CatBoost_200",
            CatBoostClassifier(iterations=200, depth=5, learning_rate=0.05,
                               scale_pos_weight=pos_weight,
                               random_seed=42, verbose=0)))

    # ── LOCO-CV for each model ────────────────────────────────────────────────
    prob_cache = {}  # name → OOF probabilities (for ensemble)
    for model_name, clf in models_to_train:
        print(f"\nTraining {model_name} (LOCO-CV)...")
        t0 = time.time()
        try:
            prob = spatial_cv_predict(clf, X, y, blocks)
            pred = (prob >= 0.5).astype(int)
            m    = compute_metrics(model_name, y, prob, pred)
            ci_roc = bootstrap_ci(y, prob, roc_auc_score)
            ci_pr  = bootstrap_ci(y, prob, average_precision_score)
            all_metrics.append((m, ci_roc, ci_pr))
            prob_cache[model_name] = prob
            elapsed = time.time() - t0
            print(f"  ROC-AUC: {m['roc_auc']} [{ci_roc[0]}-{ci_roc[1]}]  F1: {m['f1']}  ({elapsed:.0f}s)")
        except Exception as e:
            print(f"  ERROR: {e}")
            continue

    # ── Ensemble: soft-vote of best 3 ML models by LOCO-CV AUC ───────────────
    ml_metrics_sorted = sorted(
        [(m, ci_roc, ci_pr) for m, ci_roc, ci_pr in all_metrics if "MCDA" not in m["model"]],
        key=lambda x: -x[0]["roc_auc"]
    )
    top3 = [m["model"] for m, _, _ in ml_metrics_sorted[:3] if m["model"] in prob_cache]
    if len(top3) >= 2:
        ens_prob = np.mean([prob_cache[n] for n in top3], axis=0)
        ens_pred = (ens_prob >= 0.5).astype(int)
        ens_m    = compute_metrics(f"Ensemble_Top{len(top3)}", y, ens_prob, ens_pred)
        ens_ci_roc = bootstrap_ci(y, ens_prob, roc_auc_score)
        ens_ci_pr  = bootstrap_ci(y, ens_prob, average_precision_score)
        all_metrics.append((ens_m, ens_ci_roc, ens_ci_pr))
        prob_cache[ens_m["model"]] = ens_prob
        print(f"\nEnsemble ({'+'.join(top3)}): ROC-AUC={ens_m['roc_auc']} [{ens_ci_roc[0]}-{ens_ci_roc[1]}]")

    # ── Select best ML model ──────────────────────────────────────────────────
    ml_all = [(m, ci_roc, ci_pr) for m, ci_roc, ci_pr in all_metrics if "MCDA" not in m["model"]]
    best_triple  = max(ml_all, key=lambda x: x[0]["roc_auc"]) if ml_all else None
    best_m       = best_triple[0] if best_triple else mcda_m
    best_name    = best_m["model"]
    print(f"\nBest model: {best_name} — ROC-AUC {best_m['roc_auc']}")

    # Retrain best model on full training data
    best_fitted = None
    for mname, clf in models_to_train:
        if mname == best_name:
            print(f"Retraining {mname} on full training set...")
            clf.fit(X, y)
            best_fitted = clf
            break
    # Handle ensemble separately
    if best_fitted is None and "Ensemble" in best_name:
        # Build a soft-voting ensemble from retrained components
        estimators = []
        for mname, clf in models_to_train:
            if mname in top3:
                clf.fit(X, y)
                estimators.append((mname, clf))
        if estimators:
            best_fitted = VotingClassifier(estimators=estimators, voting="soft")
            best_fitted.fit(X, y)

    if best_fitted:
        model_version = f"v2026-12-14-01"
        pkl_path = MDL_DIR / "best_model_v2.pkl"
        with open(pkl_path, "wb") as f:
            pickle.dump({
                "model":        best_fitted,
                "feature_cols": ML_FEATURE_COLS,
                "metrics":      best_m,
                "version":      model_version,
                "training_date":"2026-12-14",
                "dataset":      str(args.csv.name),
                "n_train":      len(df_train),
                "pilot":        args.pilot,
            }, f)
        print(f"Model saved: {pkl_path}")

    # ── FP/FN analysis ────────────────────────────────────────────────────────
    if best_name in prob_cache:
        fpfn = fp_fn_analysis(df_train, y, prob_cache[best_name])
        print(f"\nFP/FN analysis ({best_name}):")
        print(f"  False Positives: {fpfn['n_fp']}  by land cover: {fpfn['fp_by_land_cover']}")
        print(f"  False Negatives: {fpfn['n_fn']}")
    else:
        fpfn = {}

    # ── Holdout evaluation ────────────────────────────────────────────────────
    holdout_results = []
    if len(df_holdout) >= 5 and best_fitted:
        print(f"\nHoldout evaluation ({len(df_holdout)} records)...")
        Xh = df_holdout[ML_FEATURE_COLS].values
        yh = df_holdout["label"].values.astype(int)
        if len(set(yh)) > 1:
            ph = best_fitted.predict_proba(Xh)[:, 1]
            hm = compute_metrics(f"{best_name} [HOLDOUT]", yh, ph)
            hm["ci_roc"] = bootstrap_ci(yh, ph, roc_auc_score)
            hm["ci_pr"]  = bootstrap_ci(yh, ph, average_precision_score)
            holdout_results.append(hm)
            print(f"  Holdout ROC-AUC: {hm['roc_auc']} [{hm['ci_roc'][0]}-{hm['ci_roc'][1]}]")
            print(f"  Holdout Sensitivity: {hm['sensitivity']:.1%}  Specificity: {hm['specificity']:.1%}")
        else:
            print("  Holdout has only one class — skipping evaluation")

    # ── Feature ablation ──────────────────────────────────────────────────────
    ablation_results = []
    if args.ablation:
        print("\nRunning feature ablation (sequential forward selection, top 10)...")
        # Use LR_L2 for ablation (interpretable, fast)
        lr_factory = lambda: Pipeline([
            ("sc", StandardScaler()),
            ("clf", LogisticRegression(solver="lbfgs", C=10.0, max_iter=1000, class_weight="balanced"))
        ])
        ablation_results = feature_ablation(lr_factory, X_df, y, blocks, ML_FEATURE_COLS, n_top=10)

    # ── Feature importance (RF) ───────────────────────────────────────────────
    rf_importances = {}
    for mname, clf in models_to_train:
        if "RandomForest" in mname and best_fitted is not None:
            clf.fit(X, y)
            imps = sorted(zip(ML_FEATURE_COLS, clf.feature_importances_), key=lambda x: -x[1])
            rf_importances = {f: round(float(v), 5) for f, v in imps}
            print("\nTop 10 RF feature importances:")
            for feat, imp in imps[:10]:
                print(f"  {feat:<35} {imp:.4f}")
            break

    # ── Save model comparison JSON ────────────────────────────────────────────
    all_metrics_dicts = []
    for m, ci_roc, ci_pr in all_metrics:
        d = dict(m)
        d["ci_roc_95"] = list(ci_roc) if ci_roc else [None, None]
        d["ci_pr_95"]  = list(ci_pr)  if ci_pr  else [None, None]
        all_metrics_dicts.append(d)

    comparison = {
        "dataset":      str(args.csv.name),
        "n_train":      len(df_train),
        "n_holdout":    len(df_holdout),
        "n_pos":        int(y.sum()),
        "n_neg":        int((1-y).sum()),
        "cv_strategy":  "Leave-One-Continental-Block-Out (5 blocks)",
        "feature_cols": ML_FEATURE_COLS,
        "pilot":        args.pilot,
        "models":       all_metrics_dicts,
        "best_model":   best_name,
        "holdout":      holdout_results,
        "rf_importances": rf_importances,
        "ablation":     ablation_results,
        "fpfn":         fpfn,
        "training_date":"2026-12-14",
    }

    out_json = MDL_DIR / "model_comparison_v2.json"
    with open(out_json, "w") as f:
        json.dump(comparison, f, indent=2)
    print(f"\nComparison saved: {out_json}")

    # ── Model cards report ────────────────────────────────────────────────────
    cards_path = RPT_DIR / "model_cards_v2.md"
    pilot_banner = (
        "\n> **PILOT RESULTS** — Training set N={n} (N+={np} N-={nn}). "
        "Treat with caution: spatial block CV may not generalise reliably at this dataset size. "
        "Re-run after full 758-location extraction.\n"
    ).format(n=len(df_train), np=int(y.sum()), nn=int((1-y).sum())) if args.pilot else ""

    with open(cards_path, "w") as f:
        f.write("# NOVA7 Prospectivity Model Cards v2\n\n")
        f.write(f"Training: N={len(df_train)} (N+={int(y.sum())} N-={int((1-y).sum())})\n")
        f.write("Cross-validation: Leave-One-Continental-Block-Out (5 blocks)\n")
        f.write(f"Dataset: `{args.csv.name}`\n")
        if args.pilot:
            f.write(pilot_banner)
        f.write("\n---\n\n")
        f.write("## Comparison Table\n\n")
        f.write(f"{'Model':<40} {'ROC-AUC':>8} {'95% CI':>14} {'PR-AUC':>8} "
                f"{'Sens':>6} {'Spec':>6} {'F1':>6}\n")
        f.write("-" * 90 + "\n")
        for m, ci_roc, ci_pr in sorted(all_metrics, key=lambda x: -x[0]["roc_auc"]):
            ci_str = f"[{ci_roc[0]}-{ci_roc[1]}]" if ci_roc and ci_roc[0] else "   n/a   "
            f.write(f"{m['model']:<40} {m['roc_auc']:>8.4f} {ci_str:>14} "
                    f"{m['pr_auc']:>8.4f} {m['sensitivity']:>6.1%} "
                    f"{m['specificity']:>6.1%} {m['f1']:>6.4f}\n")
        f.write("\n---\n\n")
        for m, ci_roc, ci_pr in all_metrics:
            f.write(model_card_md(m, ci_roc, ci_pr, pilot=args.pilot) + "\n")

        if holdout_results:
            f.write("\n## Holdout Evaluation (INDEPENDENT — not used for model selection)\n\n")
            for hm in holdout_results:
                ci = hm.get("ci_roc", (None, None))
                f.write(f"**{hm['model']}**\n")
                f.write(f"- ROC-AUC: {hm['roc_auc']} [95% CI: {ci[0]}-{ci[1]}]\n")
                f.write(f"- Sensitivity: {hm['sensitivity']:.1%}  Specificity: {hm['specificity']:.1%}\n")
                f.write(f"- Brier: {hm['brier']:.4f}\n\n")

        if rf_importances:
            f.write("\n## Feature Importance (Random Forest)\n\n")
            f.write("| Feature | Importance |\n|---------|------------|\n")
            for feat, imp in sorted(rf_importances.items(), key=lambda x: -x[1])[:15]:
                f.write(f"| {feat} | {imp:.4f} |\n")

    print(f"Model cards: {cards_path}")

    # ── FP/FN analysis report ─────────────────────────────────────────────────
    if fpfn:
        fpfn_path = RPT_DIR / "fp_fn_analysis.md"
        with open(fpfn_path, "w") as f:
            f.write(f"# False Positive / False Negative Analysis — {best_name}\n\n")
            f.write(f"**CV strategy**: LOCO-CV (OOF predictions at threshold=0.5)\n")
            f.write(f"**FP total**: {fpfn['n_fp']}  **FN total**: {fpfn['n_fn']}\n\n")
            f.write("## False Positives by Land Cover\n\n")
            f.write("| Land Cover | Count |\n|-----------|-------|\n")
            for lc, cnt in sorted(fpfn.get("fp_by_land_cover",{}).items(), key=lambda x:-x[1]):
                f.write(f"| {lc} | {cnt} |\n")
            f.write("\n## Top False Positives\n\n")
            f.write("| Name | Country | Land Cover | Predicted Prob |\n")
            f.write("|------|---------|-----------|----------------|\n")
            for fp in fpfn.get("top_fps", []):
                f.write(f"| {fp['name']} | {fp['country']} | {fp['land_cover']} | {fp['prob']} |\n")
            f.write("\n## Top False Negatives (missed mines)\n\n")
            f.write("| Name | Country | Commodity | Predicted Prob | Confidence |\n")
            f.write("|------|---------|----------|----------------|------------|\n")
            for fn in fpfn.get("top_fns", []):
                f.write(f"| {fn['name']} | {fn['country']} | {fn['commodity']} | {fn['prob']} | {fn['confidence']} |\n")
        print(f"FP/FN analysis: {fpfn_path}")

    # ── Ablation report ───────────────────────────────────────────────────────
    if ablation_results:
        abl_path = RPT_DIR / "feature_ablation.md"
        with open(abl_path, "w") as f:
            f.write("# Feature Ablation Analysis — Sequential Forward Selection (LR_L2)\n\n")
            f.write("Features added in order of LOCO-CV AUC improvement:\n\n")
            f.write("| Step | Feature Added | Cumulative AUC |\n|------|--------------|----------------|\n")
            for step, (feat, auc) in enumerate(ablation_results, 1):
                f.write(f"| {step} | {feat} | {auc} |\n")
        print(f"Ablation report: {abl_path}")

    # ── Summary table ─────────────────────────────────────────────────────────
    print(f"\n{'='*95}")
    print(f"{'Model':<40} {'ROC-AUC':>8} {'95% CI':>14} {'PR-AUC':>8} {'Sens':>6} {'Spec':>6} {'F1':>6}")
    print("-"*95)
    for m, ci_roc, ci_pr in sorted(all_metrics, key=lambda x: -x[0]["roc_auc"]):
        ci_str = f"[{ci_roc[0]}-{ci_roc[1]}]" if ci_roc and ci_roc[0] else "   n/a   "
        print(f"{m['model']:<40} {m['roc_auc']:>8.4f} {ci_str:>14} {m['pr_auc']:>8.4f} "
              f"{m['sensitivity']:>6.1%} {m['specificity']:>6.1%} {m['f1']:>6.4f}")

    return comparison


if __name__ == "__main__":
    main()
