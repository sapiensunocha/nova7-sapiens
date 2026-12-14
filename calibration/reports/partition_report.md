# NOVA7 Scientific Holdout Partition Report

## Design

- **Strategy**: Stratified random 20% holdout per (continental block × label) stratum
- **Seed**: 42 (fixed for reproducibility)
- **Purpose**: Independent final evaluation only — never used during model development
- **Date created**: 2026-12-14

## Partition Summary

| Partition | Total | N+ (mines) | N- (controls) | Positive Rate |
|-----------|-------|------------|---------------|---------------|
| **Training** | 606 | 560 | 46 | 92.4% |
| **Holdout**  | 152 | 140 | 12 | 92.1% |
| **Total**    | 758 | 700 | 58 | 92.3% |

## Stratum Detail

| Block | Label | Total | Holdout | Train | Actual Frac |
|-------|-------|-------|---------|-------|-------------|
| Africa | control | 19 | 4 | 15 | 21.1% |
| Africa | mine | 110 | 22 | 88 | 20.0% |
| Americas | control | 10 | 2 | 8 | 20.0% |
| Americas | mine | 373 | 75 | 298 | 20.1% |
| Europe/Russia | control | 11 | 2 | 9 | 18.2% |
| Europe/Russia | mine | 69 | 14 | 55 | 20.3% |
| Asia/Oceania | control | 16 | 3 | 13 | 18.8% |
| Asia/Oceania | mine | 112 | 22 | 90 | 19.6% |
| Other | control | 2 | 1 | 1 | 50.0% |
| Other | mine | 36 | 7 | 29 | 19.4% |

## Scientific Protocol

1. The holdout set is **locked from this point forward**.
2. All model development uses only training IDs (with Leave-One-Block-Out spatial CV).
3. The holdout is queried **exactly once** for final independent performance reporting.
4. Any model re-tuning after seeing holdout results constitutes holdout contamination.

## Cross-Validation Strategy (Training Set)

Leave-One-Continental-Block-Out (LOCO-CV) with 5 folds:
- Fold 0: Hold out Africa block
- Fold 1: Hold out Americas block
- Fold 2: Hold out Europe/Russia block
- Fold 3: Hold out Asia/Oceania block
- Fold 4: Hold out Other block

This ensures geographic independence between train and validation in every fold.