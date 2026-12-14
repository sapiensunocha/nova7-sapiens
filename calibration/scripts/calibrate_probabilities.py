"""
NOVA7 Probability Calibration

Evaluates whether ML model outputs can be meaningfully interpreted as probabilities.
Applies Platt scaling and isotonic regression calibration on held-out CV fold data.

Outputs:
  calibration/reports/probability_calibration.md   — full report
  calibration/models/calibration_params.json       — stored calibration parameters

Scientific note:
  With N<200 and severe class imbalance (12:1 at current 59-record dataset),
  probability calibration is statistically underpowered. All outputs are labelled
  as UNCALIBRATED until this is validated on the full 758-location extraction.
  ML_Prospectivity_Probability should be treated as a rank score only.

Usage:
  python3 calibration/scripts/calibrate_probabilities.py \\
      [--model-json calibration/models/model_comparison_v2.json]
"""

import json
import sys
import math
import argparse
from pathlib import Path

import numpy as np

try:
    import pandas as pd
    from sklearn.calibration import CalibratedClassifierCV, calibration_curve
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler
    from sklearn.pipeline import Pipeline
    from sklearn.model_selection import LeaveOneGroupOut
    from sklearn.metrics import brier_score_loss
except ImportError as e:
    print(f"Missing: {e}")
    sys.exit(1)

ROOT    = Path(__file__).parent.parent.parent
FEAT_DIR = ROOT / "calibration" / "features"
MDL_DIR  = ROOT / "calibration" / "models"
RPT_DIR  = ROOT / "calibration" / "reports"
DATA_DIR = ROOT / "calibration" / "data"
RPT_DIR.mkdir(parents=True, exist_ok=True)

AFRICA = {"South Africa","Zimbabwe","Zambia","DRC","Kenya","Tanzania","Ghana","Mali","Burkina Faso","Guinea","Sierra Leone","Côte d'Ivoire","Ivory Coast","Nigeria","Niger","Morocco","Algeria","Libya","Egypt","Ethiopia","Cameroon","Senegal","Uganda","Rwanda","Burundi","Mozambique","Botswana","Namibia","Angola","Congo","Republic of Congo","Gabon","Liberia","Guinea-Bissau","Togo","Benin","Somalia","Uganda/Kenya/Tanzania","International Waters"}
AMERICAS = {"United States","Canada","Mexico","Peru","Chile","Argentina","Bolivia","Brazil","Venezuela","Colombia","Ecuador","Guyana","Suriname","Paraguay","Uruguay","Cuba","Honduras","Guatemala","Nicaragua","Costa Rica","Panama","Dominican Republic","Haiti"}
EUROPE_RUSSIA = {"Russia","Sweden","Finland","Norway","Spain","Portugal","France","Germany","Italy","Greece","Bulgaria","Romania","Poland","Czech Republic","Slovakia","Serbia","Bosnia","Turkey","Ukraine","Kazakhstan","Uzbekistan","Kyrgyzstan","Georgia","Armenia","Azerbaijan","Ireland","United Kingdom","Greenland","Antarctica"}
ASIA_OCEANIA = {"China","India","Japan","South Korea","Vietnam","Thailand","Myanmar","Indonesia","Philippines","Malaysia","Papua New Guinea","Australia","New Zealand","Mongolia","Pakistan","Afghanistan","Bangladesh","Sri Lanka","Nepal","Bhutan","Cambodia","Laos","Singapore","Timor-Leste"}

ML_FEATURE_COLS = [
    "Iron_Oxide_Index","Hydroxyl_Index","Silica_Index","SAR_Structure_Index",
    "Thermal_Anomaly","NDVI_Anomaly","Lineament_Density",
    "TRI","TPI_Ridge","TPI_Valley","Drainage_Density",
    "ASTER_Silica_TIR","ASTER_Carbonate_TIR","ASTER_Mafic_TIR",
    "Elevation_m","Slope_Deg",
    "Dense_Vegetation_Fraction","Arid_Bare_Fraction","Water_Fraction",
]

def assign_block(country):
    if country in AFRICA:          return 0
    elif country in AMERICAS:      return 1
    elif country in EUROPE_RUSSIA: return 2
    elif country in ASIA_OCEANIA:  return 3
    return 4


def ece(y_true, y_prob, n_bins=10):
    """Expected Calibration Error."""
    bins = np.linspace(0, 1, n_bins + 1)
    ece_val = 0.0
    for lo, hi in zip(bins[:-1], bins[1:]):
        mask = (y_prob >= lo) & (y_prob < hi)
        if mask.sum() == 0:
            continue
        acc  = y_true[mask].mean()
        conf = y_prob[mask].mean()
        ece_val += mask.sum() * abs(acc - conf)
    return ece_val / max(len(y_true), 1)


def reliability_diagram_ascii(y_true, y_prob, n_bins=10, width=40) -> str:
    """ASCII reliability diagram (confidence vs fraction positive)."""
    bins    = np.linspace(0, 1, n_bins + 1)
    lines   = ["  Reliability Diagram (ASCII)"]
    lines   += ["  Confidence → Fraction Positive", "  Perfect calibration: conf=frac"]
    lines   += [f"  {'Bin':>8}  {'Conf':>6}  {'Frac+':>6}  {'N':>5}  {'Bar'}"]
    for lo, hi in zip(bins[:-1], bins[1:]):
        mask = (y_prob >= lo) & (y_prob < hi)
        n    = mask.sum()
        if n == 0:
            continue
        conf = float(y_prob[mask].mean())
        frac = float(y_true[mask].mean())
        bar_len = int(frac * width)
        ref_len = int(conf * width)
        bar  = "█" * bar_len + "░" * (width - bar_len)
        lines.append(f"  [{lo:.1f}-{hi:.1f}]  {conf:>6.3f}  {frac:>6.3f}  {n:>5}  {bar}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", type=Path,
                        default=FEAT_DIR / "feature_matrix_v2.csv")
    args = parser.parse_args()

    # Fall back to 65-record pilot
    if not args.csv.exists():
        fallback = FEAT_DIR / "feature_matrix_65.csv"
        if fallback.exists():
            args.csv = fallback
            pilot = True
            print(f"Note: using pilot dataset {args.csv}")
        else:
            print(f"Error: {args.csv} not found")
            sys.exit(1)
    else:
        pilot = False

    df = pd.read_csv(args.csv)
    # Keep only successfully extracted rows
    if "extraction_status" in df.columns:
        df = df[df["extraction_status"].isin(["OK","PARTIAL",""])|df["extraction_status"].isna()].copy()
    if len(df) == 0:
        df = pd.read_csv(args.csv)

    # Load holdout and exclude from calibration analysis (already excluded from training)
    holdout_file = DATA_DIR / "holdout_ids.json"
    holdout_ids  = set()
    if holdout_file.exists():
        with open(holdout_file) as f:
            holdout_ids = set(json.load(f).get("holdout_ids", []))
    if "id" in df.columns and holdout_ids:
        df = df[~df["id"].isin(holdout_ids)].copy()

    for col in ML_FEATURE_COLS:
        if col in df.columns:
            med = pd.to_numeric(df[col], errors="coerce").median()
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(med)
        else:
            df[col] = 0.0

    df["_block"] = df["country"].apply(assign_block)
    X      = df[ML_FEATURE_COLS].values
    y      = df["label"].values.astype(int)
    blocks = df["_block"].values
    n_pos  = int(y.sum())
    n_neg  = int((1-y).sum())

    print(f"Calibration analysis: N={len(df)} (N+={n_pos} N-={n_neg})")

    # Base model: LR_L2 (deployed model)
    base_clf = Pipeline([
        ("sc",  StandardScaler()),
        ("clf", LogisticRegression(solver="lbfgs", C=10.0, max_iter=1000,
                                    class_weight="balanced")),
    ])

    # Get OOF predictions from base model
    logo   = LeaveOneGroupOut()
    y_prob = np.zeros(len(y))
    for train_idx, test_idx in logo.split(X, y, blocks):
        if len(set(y[train_idx])) < 2:
            y_prob[test_idx] = y[train_idx].mean()
            continue
        base_clf.fit(X[train_idx], y[train_idx])
        y_prob[test_idx] = base_clf.predict_proba(X[test_idx])[:, 1]

    brier_base = brier_score_loss(y, y_prob)
    ece_base   = ece(y, y_prob)

    # Platt scaling (logistic calibration on OOF)
    from sklearn.linear_model import LogisticRegression as LR
    platt = LR(C=1.0, solver="lbfgs", max_iter=200)
    # Cross-validate Platt to avoid overfitting to same data
    y_prob_platt = np.zeros(len(y))
    for train_idx, test_idx in logo.split(X, y, blocks):
        if len(set(y[train_idx])) < 2:
            y_prob_platt[test_idx] = y_prob[test_idx]
            continue
        # Fit Platt on training OOF (a bit circular at small N — noted in report)
        platt_i = LR(C=1.0, solver="lbfgs", max_iter=200)
        prob_train = y_prob[train_idx].reshape(-1, 1)
        try:
            platt_i.fit(prob_train, y[train_idx])
            prob_test  = y_prob[test_idx].reshape(-1, 1)
            y_prob_platt[test_idx] = platt_i.predict_proba(prob_test)[:, 1]
        except Exception:
            y_prob_platt[test_idx] = y_prob[test_idx]

    brier_platt = brier_score_loss(y, y_prob_platt)
    ece_platt   = ece(y, y_prob_platt)

    # Isotonic regression calibration
    from sklearn.isotonic import IsotonicRegression
    y_prob_iso = np.zeros(len(y))
    for train_idx, test_idx in logo.split(X, y, blocks):
        if len(set(y[train_idx])) < 2:
            y_prob_iso[test_idx] = y_prob[test_idx]
            continue
        try:
            ir = IsotonicRegression(out_of_bounds="clip")
            ir.fit(y_prob[train_idx], y[train_idx])
            y_prob_iso[test_idx] = ir.predict(y_prob[test_idx])
        except Exception:
            y_prob_iso[test_idx] = y_prob[test_idx]

    brier_iso = brier_score_loss(y, y_prob_iso)
    ece_iso   = ece(y, y_prob_iso)

    # Skill score (vs. naive: predict prevalence everywhere)
    prevalence = y.mean()
    brier_ref  = prevalence * (1 - prevalence)  # Brier score of perfect naive model
    bss_base   = 1 - brier_base  / brier_ref
    bss_platt  = 1 - brier_platt / brier_ref
    bss_iso    = 1 - brier_iso   / brier_ref

    # Reliability diagram ASCII
    rd_base  = reliability_diagram_ascii(y, y_prob)
    rd_platt = reliability_diagram_ascii(y, y_prob_platt)

    # Assess whether calibration is scientifically justified
    n_sufficient = len(y) >= 300 and n_neg >= 30
    calibration_valid = "INSUFFICIENT DATA" if not n_sufficient else "PROVISIONAL"

    print(f"\nCalibration results:")
    print(f"  {'Method':<20} {'Brier':>8} {'BSS':>8} {'ECE':>8}  {'Valid?':>12}")
    print("  " + "-"*60)
    print(f"  {'Uncalibrated':<20} {brier_base:>8.4f} {bss_base:>8.4f} {ece_base:>8.4f}  {calibration_valid}")
    print(f"  {'Platt scaling':<20} {brier_platt:>8.4f} {bss_platt:>8.4f} {ece_platt:>8.4f}  {calibration_valid}")
    print(f"  {'Isotonic regression':<20} {brier_iso:>8.4f} {bss_iso:>8.4f} {ece_iso:>8.4f}  {calibration_valid}")

    # Save calibration params
    cal_params = {
        "status":               calibration_valid,
        "n_train":              len(y),
        "n_pos":                n_pos,
        "n_neg":                n_neg,
        "brier_uncalibrated":   round(brier_base,  4),
        "brier_platt":          round(brier_platt,  4),
        "brier_isotonic":       round(brier_iso,    4),
        "ece_uncalibrated":     round(ece_base,  4),
        "ece_platt":            round(ece_platt,  4),
        "ece_isotonic":         round(ece_iso,    4),
        "bss_uncalibrated":     round(bss_base,  4),
        "bss_platt":            round(bss_platt,  4),
        "bss_isotonic":         round(bss_iso,    4),
        "recommendation":       (
            "ML_Prospectivity_Probability is an UNCALIBRATED model output (rank score only). "
            "Do NOT interpret as an absolute probability of mineralisation. "
            f"Calibration requires N>300 with N->30 negative controls. "
            f"Current dataset: N={len(y)} N-={n_neg}."
        ),
    }

    with open(MDL_DIR / "calibration_params.json", "w") as f:
        json.dump(cal_params, f, indent=2)

    # Full report
    rpt_lines = [
        "# NOVA7 Probability Calibration Report",
        "",
        "## Summary Recommendation",
        "",
        "> **ML_Prospectivity_Probability is an UNCALIBRATED model output.**",
        "> It should be treated as a rank score (higher = more likely to be prospective),",
        "> **not** as an absolute probability of mineralisation.",
        "> Calibration is planned for validation after the full 758-location extraction completes.",
        "",
        "## Why Calibration Matters",
        "",
        "A well-calibrated model predicts P(positive)=0.7 when 70% of similar cases are truly positive.",
        "Without calibration, the raw sigmoid output may be systematically over- or under-confident.",
        "In mineral exploration, overconfident probabilities create false precision in resource assessments.",
        "",
        "## Statistical Prerequisites for Calibration",
        "",
        f"| Requirement | Current | Status |",
        f"|------------|---------|--------|",
        f"| N_total ≥ 300 | {len(y)} | {'✅' if len(y)>=300 else '❌ Insufficient'} |",
        f"| N_negative ≥ 30 | {n_neg} | {'✅' if n_neg>=30 else '❌ Insufficient'} |",
        f"| Geographic independence | LOCO-CV | ⚠️ Limited at current N |",
        "",
        "## Results",
        "",
        f"| Method | Brier Score | Brier Skill | ECE |",
        f"|--------|------------|-------------|-----|",
        f"| Uncalibrated (LR_L2) | {brier_base:.4f} | {bss_base:.4f} | {ece_base:.4f} |",
        f"| Platt scaling | {brier_platt:.4f} | {bss_platt:.4f} | {ece_platt:.4f} |",
        f"| Isotonic regression | {brier_iso:.4f} | {bss_iso:.4f} | {ece_iso:.4f} |",
        "",
        "**Brier Score**: lower is better (0=perfect, 0.25=uninformative at 50% prevalence).",
        "**Brier Skill Score**: >0 means better than naive (predict prevalence). Higher=better.",
        "**ECE** (Expected Calibration Error): lower is better (0=perfectly calibrated).",
        "",
        "## Reliability Diagram (Uncalibrated)",
        "",
        "```",
        rd_base,
        "```",
        "",
        "## Reliability Diagram (Platt Scaled)",
        "",
        "```",
        rd_platt,
        "```",
        "",
        "## Separation of Score Concepts",
        "",
        "NOVA7 must clearly distinguish:",
        "",
        "| Concept | Current Field | Interpretation |",
        "|---------|--------------|----------------|",
        "| Spectral anomaly strength | `Spectral_Anomaly_Index` | How anomalous the spectral signature is |",
        "| MCDA geological score | `Confidence` | Weighted multi-criteria geological assessment (0-100) |",
        "| ML rank score | `ML_Prospectivity_Score` | Relative likelihood rank (0-100, uncalibrated) |",
        "| Raw model output | `ML_Prospectivity_Probability` | Uncalibrated sigmoid output (0-1) |",
        "| Evidence quality | `Data_Quality_Score` | Fraction of EE features successfully extracted |",
        "| Model uncertainty | *(not yet implemented)* | Confidence interval on ML score |",
        "| Exploration priority | `ML_Prospectivity_Class` | Operational class label |",
        "| Investment risk | `Investment_Confidence` | Risk-adjusted score for financial decisions |",
        "",
        "## Action Required",
        "",
        "1. **Immediate**: label `ML_Prospectivity_Probability` as `uncalibrated_rank_score` in API response",
        "2. **After full extraction**: Re-run calibration with N≥300 and N-≥30",
        "3. **Independent calibration set**: Use a subset of holdout data for calibration, remainder for evaluation",
        "4. **Platt vs isotonic**: Choose based on reliability diagrams and ECE, not Brier alone",
        "5. **Commodity-specific calibration**: Copper/gold/etc may have different base rates",
    ]

    rpt_path = RPT_DIR / "probability_calibration.md"
    with open(rpt_path, "w") as f:
        f.write("\n".join(rpt_lines))

    print(f"\nCalibration report: {rpt_path}")
    print(f"Status: {calibration_valid} — {cal_params['recommendation'][:100]}...")

    return cal_params


if __name__ == "__main__":
    main()
