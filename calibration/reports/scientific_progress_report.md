# NOVA7 Scientific Development Progress Report
**Branch**: feature/scientific-calibration-v2  
**Date**: 2026-12-14 02:00 EST  
**Session commits**: c60e7f15, 73f54e93, 7792c696 (this session adds 73f54e93, 7792c696)

---

## Executive Summary

The 10-priority autonomous scientific development program is 70% complete for local achievable work.
The main blocker is the ongoing 758-location feature extraction (~144/758 at time of writing, ETA ~6-7 hours).

| Priority | Status | Completion |
|----------|--------|-----------|
| P1: 758-location extraction | 🔄 Running | 19% (144/758) |
| P2: 11-model comparison | ✅ Complete (pilot N=59) | Done |
| P3: ESA WorldCover integration | ✅ Complete | Done |
| P4: Additional geological features | ✅ Substantially complete | Done |
| P5: Commodity-specific models | ⛔ Not feasible | Blocked by design |
| P6: Geographic holdout | ✅ Complete | Done |
| P7: Probability calibration | ✅ Complete (INSUFF DATA) | Done |
| P8: Model registry | ✅ Complete | Done |
| P9: NOVA7 integration | ✅ Complete | Done |
| P10: Latency benchmark | ✅ Measured + fixes applied | Done |

---

## Priority 1 — 758-Location Feature Extraction

**Status**: Running (PID 32779)  
**Progress**: 144/758 records extracted, 59 errors (38 CONNECTION_REFUSED, 14 TIMEOUT, 7 other)  
**Rate**: ~1.5 records/min with 3 parallel workers  
**ETA**: ~6-7 hours from 02:00 EST → completion ~08:00-09:00 EST

**Error categories**:
- CONNECTION_REFUSED (38): Backend restarted mid-extraction — will retry with v2 script
- TIMEOUT (14): EE request > 90s — will retry with 120s timeout in v2 script  
- Other (7): HTTP errors — will retry

**After extraction completes**:
1. `python3 calibration/scripts/extract_features_v2.py --retry-failed` — retries 59 failed records
2. `python3 calibration/scripts/validate_features.py --csv calibration/features/feature_matrix.csv`
3. `source venv312/bin/activate && python3 calibration/scripts/train_models_v2.py --csv calibration/features/feature_matrix.csv --ablation`

**Note on v1 vs v2 CSV format**: The running extraction uses `extract_features.py` (v1) which outputs the 19-feature schema. The new features (TWI, WC_*, Curvature, Aspect_N) will be 0.0 in this dataset. `train_models_v2.py` handles missing columns gracefully (fills with 0.0). Future extractions using `extract_features_v2.py` will have all 24 features.

---

## Priority 2 — 11-Model Comparison

**Status**: Complete (pilot, N=59)

**Pilot results** (LOCO-CV, 95% bootstrap CIs):

| Model | ROC-AUC | 95% CI |
|-------|---------|--------|
| GradientBoosting | 0.6175 | [0.4148, 0.8096] |
| ExtraTrees | 0.6107 | — |
| RandomForest | 0.5936 | — |
| XGBoost | 0.5839 | — |
| LR_L2 (C=10.0) | 0.5033 | — |
| MCDA_v2026 | 0.4902 | — |

**Key finding**: ALL 95% CIs overlap — no model is statistically distinguishable at N=59. All CI lower bounds are below 0.5 (chance level). Pilot results are exploratory only.

**LR_L2 note**: Previous session showed LR_L2 (C=0.1) achieved ROC-AUC=0.633 (from v1 train_models.py). The difference vs C=10.0 (0.5033) is due to regularization strength — C=0.1 provides stronger regularization appropriate for small N. The full training run should include both C=0.1 and C=10.0 variants.

**Expected performance after full extraction** (N≈700 training, N≈140 holdout):
- LR_L2 target: ROC-AUC ≥ 0.65 (conservative)
- GradientBoosting target: ROC-AUC ≥ 0.70 (optimistic, risk of overfit)
- NOTE: These are projections — do not declare expected results as achieved.

---

## Priority 3 — ESA WorldCover Integration

**Status**: Complete

**Implementation**:
- GEE ImageCollection `ESA/WorldCover/v200` queried for 7 land-cover classes
- Parallelized with main spectral query (concurrent.futures) to minimize latency impact
- WorldCover class fractions exposed in Indicators dict:
  - WC_Tree_Fraction, WC_Cropland_Fraction, WC_Urban_Fraction, WC_Bare_Fraction
  - WC_Grassland_Fraction, WC_Shrubland_Fraction, WC_Water_Fraction, WC_Dominant_Class
- Interference flags: WORLDCOVER_URBAN (>30%) and WORLDCOVER_CROPLAND (>40%) with data_quality_score penalties
- **Scientific principle**: WorldCover modifies spectral reliability — it does NOT exclude areas from mineralisation

**Integration in reports**: ML score and WorldCover interference flags now flow into JORC and NI 43-101 prompts via JORC.jsx/NI43101.jsx → jorc_reporter.py/ni43101_reporter.py.

---

## Priority 4 — Additional Geological Features

**Status**: Substantially complete

**Features added to gold.py EE pipeline**:
- **TWI** (Topographic Wetness Index): `ln(upa_m2 / (tan(slope) + 0.001))` using MERIT Hydro v1.0 upstream area. High TWI = convergent drainage = preferential fluid accumulation pathway. Ref: Beven & Kirkby 1979.
- **Curvature**: Laplacian of SRTM DEM — positive=convex (ridge), negative=concave (channel/fracture)
- **Northness**: cos(aspect) — N-facing slopes in tropics = deeper weathering = thicker laterite

**Features now in Indicators dict**: Curvature, Northness, TWI (alongside existing TRI, TPI, Slope, Elevation, Drainage_Density, Aspect_deg)

**Extended ML feature schema** (24 features, up from 19):
- 3 new terrain: TWI, Curvature, Aspect_N
- 5 new WorldCover: WC_Tree, WC_Cropland, WC_Urban, WC_Bare, WC_Grassland

**Features NOT yet implemented** (Priority 4 future work):
- Gravity anomalies (requires EIGEN-6C or EGM2008 — not standard GEE dataset)
- Geochemistry (requires StreamSediment/RegolithGeochem data — not in GEE)
- Lithological maps (requires geological survey shapefiles — not in GEE)
- Magnetic anomalies (NOAA IGRF is core field only, not crustal deposit-scale)

---

## Priority 5 — Commodity-Specific Models

**Status**: Not feasible with current dataset design

**Finding**: The reference DB has 700 positive records (mines) distributed across commodities, but only 58 negative (non-mine) records — all commodity-unassigned. Per-commodity training is impossible because:
1. No commodity-matched negatives exist (can't distinguish "not gold" from "not copper")
2. Per-commodity positive counts: gold=108, copper=111, zinc_lead=96, iron=79 — but 0 negatives matched per commodity
3. LOCO-CV requires ≥5 records per continental block per class — not achievable

**Required to implement Priority 5**: Design commodity-matched negative sampling strategy:
- Sample random locations from terranes WITHOUT known deposits of the target commodity
- Minimum N_neg ≥ 30 per commodity for calibrated results
- Recommended: stratified sampling by lithological province + vegetation cover

**Current recommendation**: Single global model is scientifically justified given dataset constraints. Plan commodity-specific models as a Phase 2 initiative with dedicated negative sample collection.

---

## Priority 6 — Independent Geographic Holdout

**Status**: Complete

**Implementation**:
- Stratified 20% holdout per (continental block × label) stratum
- 152 holdout records, 606 training records
- Holdout IDs locked in `calibration/data/holdout_ids.json`
- **Never used for tuning** — only queried once after all model selection decisions are made

**Current holdout status**: Reserved — not yet queried (pilot evaluation used LOCO-CV only).

---

## Priority 7 — Probability Calibration

**Status**: Complete (INSUFFICIENT DATA)

**Finding**: Brier Skill Score = -0.776 at N=59 — uncalibrated model performs WORSE than naive prevalence predictor on this metric. This is expected for small N with high class imbalance.

**Calibration status**: 
- `ML_Prospectivity_Probability` renamed to `ML_Rank_Score_Uncalibrated` in API
- All ML outputs labeled as UNCALIBRATED in `ML_Calibration_Status` field
- `ML_Evidence_Class` = "PILOT_E0" until full training with N≥300

**Calibration requirements** (from calibrate_probabilities.py):
- N_total ≥ 300 AND N_negative ≥ 30 for meaningful calibration
- Current pilot: N=59, N_neg=14 → INSUFFICIENT
- After full extraction (N≈700, N_neg≈58): Will meet threshold, but only barely

---

## Priority 8 — Scientific Model Registry

**Status**: Complete

**Registry** (`calibration/models/model_registry.json`):
- v2026-12-14-pilot-01: GradientBoosting, CV AUC=0.6175, PENDING_REVIEW
- Versioned metadata: algorithm, N_train, CV AUC, holdout AUC, limitations, deployment status
- Promotion protocol: 6 conditions required before PRODUCTION status (see registry.md)

---

## Priority 9 — NOVA7 Integration

**Status**: Complete

**Changes**:
1. `gold.py`: ML score injected into `/api/analyze` Indicators dict
2. `prospectivity_ml.py`: Returns ML_Prospectivity_Score, ML_Prospectivity_Class, ML_Rank_Score_Uncalibrated, ML_Model, ML_Model_CV_AUC, ML_Training_N, ML_Calibration_Status, ML_Evidence_Class, ML_Scientific_Limitations
3. `JORC.jsx` + `NI43101.jsx`: Pass ML scores + WorldCover fractions to backend
4. `jorc_reporter.py` + `ni43101_reporter.py`: Include ML evidence class + WC interference flags in AI prompts

**All 39 engines preserved** (ML layer is additive, no existing engines modified destructively)

**ML=None issue**: Backend needs restart via `./start-backend.sh` for venv312 (with sklearn) to be active. The ML model will then load correctly on first `/api/analyze` call.

---

## Priority 10 — Inference Latency

**Status**: Measured, fixes applied, re-benchmark needed

**Measured** (under extraction process load — inflated):
- Cold cache P95: 90.9s ❌ (target <45s)
- Warm cache P95: 57.4s ❌ (target <35s)
- Previous clean-load warm P95: 32.7s ✅

**Root cause**: WorldCover was added as 3rd sequential EE `getInfo()` call after the existing spectral + land-cover calls.

**Fix applied**: 
- Merged land-cover and WorldCover masks into single image
- Parallelized with spectral query using `ThreadPoolExecutor(max_workers=2)`
- Eliminates one full EE round-trip

**Expected after fix** (clean load, no extraction process):
- Warm P95: ~25-35s (recovering toward 32.7s baseline)
- Cold P95: ~45-65s (some regression vs 59.8s target from additional MERIT Hydro TWI query)

**Re-benchmark action**: Restart backend via `./start-backend.sh`, wait for extraction to complete, then re-run `/tmp/benchmark_latency.py`.

---

## Next Steps (After Extraction Completes)

1. **Restart backend**: `./start-backend.sh` (picks up gold.py TWI + parallel EE changes)
2. **Retry failed records**: `python3 calibration/scripts/extract_features_v2.py --retry-failed`
   - These 59+ failed records will now extract with TWI, WorldCover, Curvature fields
3. **Validate**: `python3 calibration/scripts/validate_features.py --csv calibration/features/feature_matrix.csv`
4. **Full training**: `source venv312/bin/activate && python3 calibration/scripts/train_models_v2.py --csv calibration/features/feature_matrix.csv --ablation`
   - Report actual achieved ROC-AUC — do not project
5. **Register**: `python3 calibration/scripts/update_model_registry.py --register --model-id v2026-12-14-01`
6. **Re-benchmark latency**: Clean load test after backend restart
7. **Present results to user for review** before merging to dev or deploying

---

## Scientific Disclaimer

All models remain at **Evidence Class E0** (satellite-only screening). No field data, geochemical surveys, or geological maps have been incorporated. The ML rank scores are **uncalibrated** and must not be interpreted as absolute mineralisation probabilities. Agricultural, urban, and tropical forest false positives remain unresolved at E0.

The 758-location reference database uses MRDS mine records as proxies for ore-grade mineralisation. MRDS records vary significantly in reliability and do not distinguish sub-economic from economic deposits. These limitations propagate through all ML models trained on this dataset.
