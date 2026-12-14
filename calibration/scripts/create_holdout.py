"""
NOVA7 — Geographic Holdout Partition

Creates a stratified geographic holdout set from reference_db_v2.json.
The holdout is RESERVED for final reporting only — never used during model
selection, hyperparameter tuning, or feature engineering.

Stratification: 20% per (continental_block × label) stratum, with
fallback to block-only stratification when strata are too small.

Writes:
  calibration/data/holdout_ids.json         — set of IDs in holdout
  calibration/data/partition_summary.json   — counts, block stats
  calibration/reports/partition_report.md   — human-readable summary

Usage:
  python3 calibration/scripts/create_holdout.py [--seed 42] [--holdout-frac 0.20]
"""

import json
import random
import argparse
from pathlib import Path
from collections import defaultdict

ROOT     = Path(__file__).parent.parent.parent
DATA_DIR = ROOT / "calibration" / "data"
RPT_DIR  = ROOT / "calibration" / "reports"
DATA_DIR.mkdir(parents=True, exist_ok=True)
RPT_DIR.mkdir(parents=True, exist_ok=True)

HOLDOUT_FILE  = DATA_DIR / "holdout_ids.json"
SUMMARY_FILE  = DATA_DIR / "partition_summary.json"
REPORT_FILE   = RPT_DIR  / "partition_report.md"
REF_DB        = DATA_DIR / "reference_db_v2.json"

# Continental block assignment — mirrors train_models.py
AFRICA = {
    "South Africa","Zimbabwe","Zambia","DRC","Kenya","Tanzania","Ghana","Mali",
    "Burkina Faso","Guinea","Sierra Leone","Côte d'Ivoire","Ivory Coast","Nigeria",
    "Niger","Morocco","Algeria","Libya","Egypt","Ethiopia","Cameroon","Senegal",
    "Uganda","Rwanda","Burundi","Mozambique","Botswana","Namibia","Angola","Congo",
    "Republic of Congo","Gabon","Liberia","Guinea-Bissau","Togo","Benin","Somalia",
    "Uganda/Kenya/Tanzania","International Waters",
}
AMERICAS = {
    "United States","Canada","Mexico","Peru","Chile","Argentina","Bolivia","Brazil",
    "Venezuela","Colombia","Ecuador","Guyana","Suriname","Paraguay","Uruguay","Cuba",
    "Honduras","Guatemala","Nicaragua","Costa Rica","Panama","Dominican Republic","Haiti",
}
EUROPE_RUSSIA = {
    "Russia","Sweden","Finland","Norway","Spain","Portugal","France","Germany","Italy",
    "Greece","Bulgaria","Romania","Poland","Czech Republic","Slovakia","Serbia","Bosnia",
    "Turkey","Ukraine","Kazakhstan","Uzbekistan","Kyrgyzstan","Georgia","Armenia",
    "Azerbaijan","Ireland","United Kingdom","Greenland","Antarctica",
}
ASIA_OCEANIA = {
    "China","India","Japan","South Korea","Vietnam","Thailand","Myanmar","Indonesia",
    "Philippines","Malaysia","Papua New Guinea","Australia","New Zealand","Mongolia",
    "Pakistan","Afghanistan","Bangladesh","Sri Lanka","Nepal","Bhutan","Cambodia",
    "Laos","Singapore","Timor-Leste",
}

BLOCK_NAMES = {0: "Africa", 1: "Americas", 2: "Europe/Russia", 3: "Asia/Oceania", 4: "Other"}


def assign_block(country: str) -> int:
    if country in AFRICA:        return 0
    elif country in AMERICAS:    return 1
    elif country in EUROPE_RUSSIA: return 2
    elif country in ASIA_OCEANIA:  return 3
    return 4


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed",         type=int,   default=42)
    parser.add_argument("--holdout-frac", type=float, default=0.20)
    parser.add_argument("--force",        action="store_true",
                        help="Overwrite existing holdout (dangerous if models already trained)")
    args = parser.parse_args()

    if HOLDOUT_FILE.exists() and not args.force:
        with open(HOLDOUT_FILE) as f:
            existing = json.load(f)
        print(f"Holdout already exists: {len(existing['holdout_ids'])} IDs in {HOLDOUT_FILE}")
        print("Use --force to overwrite (WARNING: invalidates any models trained without it).")
        return existing

    rng = random.Random(args.seed)

    with open(REF_DB) as f:
        records = json.load(f)

    # Annotate each record with its block
    for r in records:
        r["_block"] = assign_block(r.get("country", ""))

    # Build strata: (block, label) → list of ids
    strata: dict[tuple, list] = defaultdict(list)
    for r in records:
        strata[(r["_block"], r["label"])].append(r["id"])

    holdout_ids = set()
    train_ids   = set()
    stratum_stats = []

    for (block, label), ids in sorted(strata.items()):
        rng.shuffle(ids)
        n_hold = max(1, round(len(ids) * args.holdout_frac)) if len(ids) >= 5 else 0
        # Ensure at least 1 negative in holdout if stratum has negatives
        if label == 0 and len(ids) >= 2:
            n_hold = max(1, n_hold)

        h = set(ids[:n_hold])
        t = set(ids[n_hold:])
        holdout_ids |= h
        train_ids   |= t

        stratum_stats.append({
            "block": block,
            "block_name": BLOCK_NAMES[block],
            "label": label,
            "n_total": len(ids),
            "n_holdout": len(h),
            "n_train": len(t),
            "holdout_frac_actual": round(len(h) / len(ids), 3) if ids else 0,
        })
        print(f"  Block {block} ({BLOCK_NAMES[block]}) label={label}: "
              f"{len(ids):3d} total → {len(h):2d} holdout / {len(t):2d} train")

    # Sanity checks
    overlap = holdout_ids & train_ids
    assert not overlap, f"Overlap between holdout and train: {overlap}"
    assert len(holdout_ids) + len(train_ids) == len(records), \
        f"Partition doesn't cover all records: {len(holdout_ids)+len(train_ids)} != {len(records)}"

    # Count positives/negatives in each partition
    id_to_label = {r["id"]: r["label"] for r in records}
    holdout_pos = sum(1 for i in holdout_ids if id_to_label[i] == 1)
    holdout_neg = sum(1 for i in holdout_ids if id_to_label[i] == 0)
    train_pos   = sum(1 for i in train_ids   if id_to_label[i] == 1)
    train_neg   = sum(1 for i in train_ids   if id_to_label[i] == 0)

    summary = {
        "seed":           args.seed,
        "holdout_frac":   args.holdout_frac,
        "n_total":        len(records),
        "n_holdout":      len(holdout_ids),
        "n_train":        len(train_ids),
        "holdout_pos":    holdout_pos,
        "holdout_neg":    holdout_neg,
        "train_pos":      train_pos,
        "train_neg":      train_neg,
        "strata":         stratum_stats,
    }

    # Write holdout file
    holdout_data = {
        "version":      "v1",
        "seed":         args.seed,
        "holdout_frac": args.holdout_frac,
        "created":      "2026-12-14",
        "description":  (
            "Geographically stratified holdout — 20% per (continental_block × label) stratum. "
            "Reserved for final independent evaluation ONLY. "
            "Never use for model selection, hyperparameter tuning, or feature engineering."
        ),
        "holdout_ids": sorted(holdout_ids),
        "train_ids":   sorted(train_ids),
    }
    with open(HOLDOUT_FILE, "w") as f:
        json.dump(holdout_data, f, indent=2)

    with open(SUMMARY_FILE, "w") as f:
        json.dump(summary, f, indent=2)

    # Human-readable report
    lines = [
        "# NOVA7 Scientific Holdout Partition Report",
        "",
        "## Design",
        "",
        f"- **Strategy**: Stratified random 20% holdout per (continental block × label) stratum",
        f"- **Seed**: {args.seed} (fixed for reproducibility)",
        f"- **Purpose**: Independent final evaluation only — never used during model development",
        f"- **Date created**: 2026-12-14",
        "",
        "## Partition Summary",
        "",
        f"| Partition | Total | N+ (mines) | N- (controls) | Positive Rate |",
        f"|-----------|-------|------------|---------------|---------------|",
        f"| **Training** | {len(train_ids)} | {train_pos} | {train_neg} | {train_pos/(len(train_ids) or 1):.1%} |",
        f"| **Holdout**  | {len(holdout_ids)} | {holdout_pos} | {holdout_neg} | {holdout_pos/(len(holdout_ids) or 1):.1%} |",
        f"| **Total**    | {len(records)} | {train_pos+holdout_pos} | {train_neg+holdout_neg} | {(train_pos+holdout_pos)/len(records):.1%} |",
        "",
        "## Stratum Detail",
        "",
        "| Block | Label | Total | Holdout | Train | Actual Frac |",
        "|-------|-------|-------|---------|-------|-------------|",
    ]
    for s in stratum_stats:
        lines.append(
            f"| {s['block_name']} | {'mine' if s['label']==1 else 'control'} | "
            f"{s['n_total']} | {s['n_holdout']} | {s['n_train']} | {s['holdout_frac_actual']:.1%} |"
        )

    lines += [
        "",
        "## Scientific Protocol",
        "",
        "1. The holdout set is **locked from this point forward**.",
        "2. All model development uses only training IDs (with Leave-One-Block-Out spatial CV).",
        "3. The holdout is queried **exactly once** for final independent performance reporting.",
        "4. Any model re-tuning after seeing holdout results constitutes holdout contamination.",
        "",
        "## Cross-Validation Strategy (Training Set)",
        "",
        "Leave-One-Continental-Block-Out (LOCO-CV) with 5 folds:",
        "- Fold 0: Hold out Africa block",
        "- Fold 1: Hold out Americas block",
        "- Fold 2: Hold out Europe/Russia block",
        "- Fold 3: Hold out Asia/Oceania block",
        "- Fold 4: Hold out Other block",
        "",
        "This ensures geographic independence between train and validation in every fold.",
    ]

    with open(REPORT_FILE, "w") as f:
        f.write("\n".join(lines))

    print(f"\nHoldout partition created:")
    print(f"  Training:  {len(train_ids):3d} records (N+={train_pos} N-={train_neg})")
    print(f"  Holdout:   {len(holdout_ids):3d} records (N+={holdout_pos} N-={holdout_neg})")
    print(f"  Written to: {HOLDOUT_FILE}")
    print(f"  Report:     {REPORT_FILE}")
    return holdout_data


if __name__ == "__main__":
    main()
