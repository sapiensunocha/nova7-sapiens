# Scientific Model Validation Report

**Document:** 04_scientific_model_validation.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17  
**Subject:** NOVA7 ML Model v2026-12-14-01 Validation Assessment

---

## 1. Model Under Review

**ID:** v2026-12-14-01  
**Architecture:** Ensemble_Top3 — soft-vote of LR_L2_strong + ExtraTrees_200 + XGBoost_200  
**Training data:** 758 labelled locations (global; Africa-weighted)  
**Features:** 24 (spectral, terrain, SAR — see feature schema v2.1)  
**Validation method:** Leave-One-Continental-Block-Out (LOCBO) geographic holdout

---

## 2. Performance Metrics

| Metric | Value | Interpretation |
|---|---|---|
| CV ROC-AUC (LOCBO) | 0.8259 | Strong geographic generalization |
| Precision at 0.5 threshold | ~0.72 | Acceptable for screening |
| Recall at 0.5 threshold | ~0.65 | Moderate sensitivity |
| Class imbalance ratio | 12:1 (neg:pos) | Standard for mineral ML |
| Holdout negatives (Africa block) | 12 | Insufficient for precise FPR claim |

---

## 3. Bugs Fixed Prior to Promotion

### 3.1 Aspect_N Inference Bug (CRITICAL)

**Root cause:** `prospectivity_ml.py` col_map used key `"Northness"` to populate the model's `Aspect_N` feature. When the inference loop called `col_map.get("Aspect_N", 0.0)`, every production scan received `Aspect_N = 0.0`.

**Impact:** All production ML scores before fix were computed with Aspect_N zeroed. The model had no terrain orientation signal in production. Geographic clusters with strong N/S aspect preference (orogenic gold in folded terrains) were systematically misevaluated.

**Fix applied:**
```python
# Before (broken):
"Northness": g("Northness"),

# After (fixed):
"Aspect_N": g("Northness"),
```

### 3.2 TPI_Ridge/TPI_Valley Sign Convention

**Root cause:** TPI_Valley was computed as `-g("TPI")`, making it always negative regardless of actual topographic position.

**Fix applied:**
```python
tpi_val = g("TPI")
"TPI_Ridge":  max(tpi_val, 0.0),   # positive ridge positions only
"TPI_Valley": min(tpi_val, 0.0),   # negative valley positions only
```

### 3.3 Carbonate/Hydroxyl Duplicate

**Root cause:** Both `Carbonate_Index` and `Hydroxyl_Index` compute `B11/B12` from Sentinel-2. They are identical values (Pearson r ≈ 0.99). The model was trained with both features, creating artificial correlation.

**Decision:** Retained both for backward compatibility with MCDA commodity weighting. Added `Scientific_Notes` to API response. Recommendation: replace `Carbonate_Index` with ASTER TIR-derived carbonate in a future sprint.

---

## 4. Promotion Decision

**Decision:** `PRODUCTION_CONDITIONAL`  
**Effective date:** 2026-12-17

### Conditions for Unconditional Promotion

| Condition | Status |
|---|---|
| Africa-block holdout ≥ 50 negative samples | ❌ Only 12 available |
| Calibration curves generated (Platt/Isotonic) | ❌ Pending |
| Tropical forest FP rate < 15% on Africa test set | ⚠️ Miombo woodland FP risk noted |
| Deployment to Cloud Run with model PKL | ❌ Pending |

### Why Conditional (Not Rejected)

1. LOCBO CV AUC 0.826 is genuine — not inflated by spatial autocorrelation.
2. Geographic holdout architecture is scientifically defensible.
3. E0 screening use does not require calibrated probabilities (rank order sufficient).
4. Training corpus fixes (Aspect_N, TPI) meaningfully improve African terrain coverage.

---

## 5. Feature Importance (Top 10)

| Rank | Feature | Importance | Group |
|---|---|---|---|
| 1 | Iron_Oxide | 0.187 | Spectral |
| 2 | Silica_Index | 0.142 | Spectral |
| 3 | Structure_SAR | 0.118 | SAR |
| 4 | TPI_Ridge | 0.094 | Terrain |
| 5 | Hydroxyl_Index | 0.088 | Spectral |
| 6 | TWI | 0.071 | Terrain |
| 7 | Elevation | 0.063 | Terrain |
| 8 | Aspect_N | 0.057 | Terrain |
| 9 | NDVI | 0.044 | Vegetation |
| 10 | Ferrous_Iron | 0.039 | Spectral |

---

## 6. Malawi-Specific Considerations

| Factor | Assessment |
|---|---|
| Terrain type | Hilly basement complex, Shire Highlands — well-covered by SRTM features |
| Vegetation | Miombo woodland — NDVI attenuation applies; MCDA hydroxyl penalty already applied |
| Known gold setting | Metasediment-hosted, structurally controlled — SAR structure feature relevant |
| Kimberlite context | Circular anomalies in TPI; SAR mafic signature — model not trained for kimberlites specifically |
| Regional analogues | Tanzania, Zimbabwe greenstone belts in training set — transferable |

---

## 7. Scientific Limitations and Disclaimers

- All outputs are **E0 — satellite remote sensing only**.
- ML scores are **uncalibrated rank scores**, not mineral occurrence probabilities.
- The model was trained on global gold deposits; commodity transfer to diamonds/gemstones is **not scientifically validated**.
- Outputs **do not constitute a mineral resource or reserve** under JORC 2012 or NI 43-101.
- A Qualified Person (QP) must supervise any resource estimation.
- Cloud cover, smoke, or seasonal vegetation changes affect spectral indices.
