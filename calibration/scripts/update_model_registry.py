"""
NOVA7 Scientific Model Registry

Maintains a versioned registry of all trained prospectivity models.
Records training metadata, performance, limitations and deployment status.

Usage:
  # Register a new model after training
  python3 calibration/scripts/update_model_registry.py --register \\
      --model-id v2026-12-14-01 \\
      --comparison calibration/models/model_comparison_v2.json

  # List all models
  python3 calibration/scripts/update_model_registry.py --list

  # Promote a model to production
  python3 calibration/scripts/update_model_registry.py --promote v2026-12-14-01

  # Rollback to previous model
  python3 calibration/scripts/update_model_registry.py --rollback
"""

import json
import sys
import argparse
from pathlib import Path
from datetime import date

ROOT    = Path(__file__).parent.parent.parent
MDL_DIR = ROOT / "calibration" / "models"
RPT_DIR = ROOT / "calibration" / "reports"
MDL_DIR.mkdir(parents=True, exist_ok=True)

REGISTRY_FILE = MDL_DIR / "model_registry.json"


def load_registry() -> dict:
    if REGISTRY_FILE.exists():
        with open(REGISTRY_FILE) as f:
            return json.load(f)
    return {"version": "1.0", "models": [], "current_production": None, "previous_production": None}


def save_registry(reg: dict):
    with open(REGISTRY_FILE, "w") as f:
        json.dump(reg, f, indent=2)


def build_entry_from_comparison(model_id: str, cmp: dict, deployed_pkl: str) -> dict:
    """Build a registry entry from a model_comparison_v2.json output."""
    best_name = cmp.get("best_model", "")
    best_m    = next((m for m in cmp.get("models",[]) if m["model"] == best_name), {})
    holdout   = cmp.get("holdout", [])
    holdout_m = holdout[0] if holdout else {}

    return {
        "model_id":           model_id,
        "training_date":      cmp.get("training_date", str(date.today())),
        "dataset_version":    cmp.get("dataset", "unknown"),
        "n_train":            cmp.get("n_train", 0),
        "n_holdout":          cmp.get("n_holdout", 0),
        "n_pos":              cmp.get("n_pos", 0),
        "n_neg":              cmp.get("n_neg", 0),
        "feature_schema":     cmp.get("feature_cols", []),
        "algorithm":          best_name,
        "supported_commodities": ["gold","copper","silver","zinc_lead","iron","manganese",
                                   "chromium","nickel","tin_tungsten","cobalt"],
        "supported_conditions": ["open_pit","hard_rock","all_land_cover"],
        "geographic_coverage":  "global (5 continental blocks)",
        "not_recommended_for":  ["submarine","evaporite","coal","oil_gas"],
        "cv_strategy":          cmp.get("cv_strategy", "LOCO-CV"),
        "pilot":                cmp.get("pilot", False),
        "hyperparameters": {
            "LR_L2": {"penalty":"l2","C":10.0,"max_iter":1000,"class_weight":"balanced"},
        },
        "cv_performance": {
            "roc_auc":     best_m.get("roc_auc"),
            "pr_auc":      best_m.get("pr_auc"),
            "f1":          best_m.get("f1"),
            "sensitivity": best_m.get("sensitivity"),
            "specificity": best_m.get("specificity"),
            "brier":       best_m.get("brier"),
            "ci_roc_95":   best_m.get("ci_roc_95", [None, None]),
        },
        "holdout_performance": {
            "roc_auc":     holdout_m.get("roc_auc"),
            "sensitivity": holdout_m.get("sensitivity"),
            "specificity": holdout_m.get("specificity"),
            "ci_roc_95":   holdout_m.get("ci_roc", [None, None]),
        } if holdout_m else None,
        "calibration_status": "UNCALIBRATED",
        "calibration_note":   (
            "ML_Prospectivity_Probability is an uncalibrated rank score. "
            "Do not interpret as an absolute probability. "
            "Calibration requires N>=300 and N->=30."
        ),
        "scientific_limitations": [
            "E0 satellite-only: does not use geological maps, geochemistry or field data",
            "Agricultural FPs: weathered iron-rich soils produce false positives",
            "Urban FPs: SAR structural index responds to building geometry",
            "Tropical forest: hydroxyl attenuated by canopy; sub-canopy mineralisation cannot be excluded",
            "Class imbalance: 12:1 positive-negative ratio limits specificity",
            "Small N: 59-record pilot; re-train after full 758-location extraction",
            "Commodity mixing: single global model for all commodities",
            "No depth: scores surface spectral anomaly only",
        ],
        "deployment_status":    "PENDING_REVIEW",
        "deployed_pkl":         deployed_pkl,
        "previous_model_id":    None,
        "promoted_to_production_date": None,
        "notes":                "Pilot model — awaiting full extraction and re-training",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--register",    action="store_true")
    parser.add_argument("--list",        action="store_true")
    parser.add_argument("--promote",     type=str, metavar="MODEL_ID")
    parser.add_argument("--rollback",    action="store_true")
    parser.add_argument("--model-id",    type=str, default="")
    parser.add_argument("--comparison",  type=Path,
                        default=MDL_DIR / "model_comparison_v2.json")
    args = parser.parse_args()

    reg = load_registry()

    if args.list:
        print(f"Model Registry — {len(reg['models'])} models")
        print(f"Current production: {reg.get('current_production')}")
        print(f"Previous production: {reg.get('previous_production')}")
        print()
        for m in reg["models"]:
            status = m.get("deployment_status","?")
            cv_auc = m.get("cv_performance",{}).get("roc_auc","?")
            pilot  = " [PILOT]" if m.get("pilot") else ""
            print(f"  {m['model_id']:<25} {status:<20} CV-AUC={cv_auc}{pilot}")
        return

    if args.register:
        if not args.comparison.exists():
            print(f"Comparison file not found: {args.comparison}")
            sys.exit(1)
        with open(args.comparison) as f:
            cmp = json.load(f)
        model_id  = args.model_id or f"v{date.today().strftime('%Y-%m-%d')}-01"
        pkl_name  = f"best_model_{model_id}.pkl"
        entry     = build_entry_from_comparison(model_id, cmp, pkl_name)
        # Remove existing entry with same ID
        reg["models"] = [m for m in reg["models"] if m["model_id"] != model_id]
        reg["models"].append(entry)
        save_registry(reg)
        print(f"Registered model: {model_id}")
        print(f"  Algorithm:  {entry['algorithm']}")
        print(f"  CV ROC-AUC: {entry['cv_performance'].get('roc_auc')}")
        print(f"  Holdout:    {entry.get('holdout_performance')}")
        print(f"  Status:     {entry['deployment_status']}")
        _write_registry_md(reg)
        return

    if args.promote:
        target = next((m for m in reg["models"] if m["model_id"] == args.promote), None)
        if not target:
            print(f"Model not found: {args.promote}")
            sys.exit(1)
        reg["previous_production"] = reg["current_production"]
        reg["current_production"]  = args.promote
        target["deployment_status"] = "PRODUCTION"
        target["promoted_to_production_date"] = str(date.today())
        for m in reg["models"]:
            if m["model_id"] != args.promote and m["deployment_status"] == "PRODUCTION":
                m["deployment_status"] = "ARCHIVED"
        save_registry(reg)
        print(f"Promoted {args.promote} to PRODUCTION")
        print(f"  Previous: {reg['previous_production']}")
        _write_registry_md(reg)
        return

    if args.rollback:
        prev = reg.get("previous_production")
        if not prev:
            print("No previous model to roll back to")
            sys.exit(1)
        reg["current_production"]  = prev
        reg["previous_production"] = None
        for m in reg["models"]:
            if m["model_id"] == prev:
                m["deployment_status"] = "PRODUCTION"
            elif m["deployment_status"] == "PRODUCTION":
                m["deployment_status"] = "ARCHIVED"
        save_registry(reg)
        print(f"Rolled back to: {prev}")
        return

    # Default: initialise registry from current best_model if it exists
    if not reg["models"]:
        print("Registry empty. Run with --register to add a model.")
    else:
        args.list = True
        main()


def _write_registry_md(reg: dict):
    lines = [
        "# NOVA7 Scientific Model Registry",
        "",
        f"**Current production model**: `{reg.get('current_production') or 'None'}`",
        f"**Previous production model**: `{reg.get('previous_production') or 'None'}`",
        "",
        "## All Models",
        "",
        "| Model ID | Algorithm | Date | CV AUC | Holdout AUC | Status | Pilot? |",
        "|---------|-----------|------|--------|-------------|--------|-------|",
    ]
    for m in sorted(reg["models"], key=lambda x: x.get("training_date",""), reverse=True):
        cv_auc  = m.get("cv_performance",{}).get("roc_auc","—")
        h_perf  = m.get("holdout_performance") or {}
        h_auc   = h_perf.get("roc_auc","—") if h_perf else "—"
        pilot   = "✓" if m.get("pilot") else ""
        status  = m.get("deployment_status","?")
        lines.append(
            f"| {m['model_id']} | {m['algorithm'][:30]} | {m['training_date']} "
            f"| {cv_auc} | {h_auc} | {status} | {pilot} |"
        )

    lines += [
        "",
        "## Scientific Limitations (All Models)",
        "",
        "- E0 satellite-only — no geological maps, geochemistry or field data",
        "- Probabilities are **uncalibrated rank scores** — not absolute mineralisation probabilities",
        "- Agricultural, urban and tropical forest FPs remain at E0",
        "- Single global model (not commodity-specific) — planned for future versions",
        "",
        "## Promotion Protocol",
        "",
        "A model may be promoted to PRODUCTION only after:",
        "1. Spatial block CV ROC-AUC > current production model",
        "2. Independent holdout ROC-AUC computed (not used during tuning)",
        "3. FP/FN analysis reviewed by scientific lead",
        "4. API regression tests passing",
        "5. Performance benchmarks within P95 targets",
        "6. User approval (never auto-promoted)",
    ]

    rpt_path = RPT_DIR / "model_registry.md"
    RPT_DIR.mkdir(parents=True, exist_ok=True)
    with open(rpt_path, "w") as f:
        f.write("\n".join(lines))
    print(f"Registry report: {rpt_path}")


if __name__ == "__main__":
    main()
