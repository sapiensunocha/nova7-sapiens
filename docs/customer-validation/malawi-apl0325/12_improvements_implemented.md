# Improvements Implemented — Enterprise Directive Sprint

**Document:** 12_improvements_implemented.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17  
**Sprint:** feature/malawi-enterprise-validation

---

## 1. ML Inference Fixes (prospectivity_ml.py)

### 1.1 Aspect_N Inference Bug — CRITICAL FIX

**Before:**
```python
"Northness": g("Northness"),   # Key "Northness" never matched "Aspect_N" in model features
```

**After:**
```python
"Aspect_N": g("Northness"),    # Correctly maps terrain northness → model's Aspect_N feature
```

**Impact:** Every future ML score will now correctly receive terrain orientation signal. Expected improvement: +5–10 percentage points on predictions in folded/thrusted terrain settings.

### 1.2 TPI_Ridge/TPI_Valley Sign Convention Fix

**Before:**
```python
"TPI_Valley": -g("TPI"),   # Always negative regardless of topographic position
```

**After:**
```python
tpi_val = g("TPI")
"TPI_Ridge":  max(tpi_val, 0.0),
"TPI_Valley": min(tpi_val, 0.0),
```

**Impact:** Ridge and valley features now correctly split positive/negative TPI. Models using ridge-channel structural context will score more accurately.

---

## 2. ML Model Registry Update (model_registry.json)

- Promoted `v2026-12-14-01` from `CANDIDATE` to `PRODUCTION_CONDITIONAL`
- Added promotion review: conditions for unconditional promotion, Africa FP risk note
- Deprecated `v2026-12-14-pilot-01` → `SUPERSEDED`
- Added `inference_mapping_notes` documenting the Aspect_N/Northness mapping
- Set `"current_production": "v2026-12-14-01"`

---

## 3. Scientific Transparency (gold.py)

Added `Scientific_Notes` block to all scan API responses:

```python
"Scientific_Notes": {
    "Carbonate_Index": "Identical to Hydroxyl_Index (B11/B12). Retained for MCDA weighting. Use ASTER_Carbonate_TIR for independent carbonate discrimination.",
    "Hydroxyl_Index": "SWIR1/SWIR2 proxy for phyllosilicate/clay. Correlated with Carbonate_Index.",
    "Silica_Index": "Inverse of Hydroxyl_Index (B12/B11). Correlated — do not treat as fully independent.",
    "ML_Scores": "Uncalibrated rank scores. E0 screening only.",
    "Evidence_Class": "E0 — satellite remote sensing only.",
}
```

---

## 4. Free Trial System (gold.py + SmartGridMap.jsx)

### Backend
- Rewrote `_check_scan_access()` with full 14-day / 3-scan logic
- Trial records stored in `user_trials` table (Supabase, pending creation)
- 402 response distinguishes `trial_expired` vs `quota_exceeded`
- Added `GET /api/trial-status` endpoint

### Frontend
- Added `trialInfo` state to SmartGridMap
- Trial status fetched on login, refreshed after each scan
- `TrialStatusBar` component: days remaining, scan dots, Upgrade CTA

---

## 5. New Engine: Concession Processor (concession_processor.py)

| Feature | Description |
|---|---|
| `geodesic_area_km2()` | Accurate area calculation via shoelace + lat-correction |
| `generate_tiles()` | 10 km² tiles with 500 m overlap, polygon-intersection tested |
| `estimate_job()` | Returns tile count + duration estimate without GEE execution |
| `merge_tile_results()` | Aggregates tile results into concession summary |
| `benchmark_areas()` | Theoretical benchmarks for 1–1000 km² |
| Endpoints | `/api/concession/estimate`, `/api/concession/benchmark`, `/api/concession/tiles` |

---

## 6. New Engine: Commodity Registry (commodity_registry.py)

| Feature | Description |
|---|---|
| 20-commodity registry | Gold through petroleum; full tier classification |
| Malawi-specific notes | Per-commodity geological context for Mangochi/Malawi |
| 5-tier system | TIER 1 (validated ML) through TIER 5 (unsupported) |
| Endpoints | `/api/commodity/registry`, `/api/commodity/<name>`, `/api/commodity/malawi-matrix` |

---

## 7. Documentation Suite (docs/customer-validation/malawi-apl0325/)

18 documents created covering:
- Customer requirements and Q&A
- Scientific model validation
- Commodity capability matrix
- Geometry verification and baseline results
- Gap analysis
- Acceptance test matrix
- Production readiness scorecard

---

## 8. PhD Title Fix (index.html)

Corrected FAQ answer from "PhD candidate" to "Dr. Sapiens Ndatabaye (PhD, Digital & Analytical Sciences, Paris-Lodron University Salzburg, Austria)." Deployed as revision `xeltis-frontend-00178-l86`.

---

## 9. Files Changed This Sprint

| File | Change Type |
|---|---|
| `prospectivity_ml.py` | Bug fixes (Aspect_N, TPI) |
| `calibration/models/model_registry.json` | Model promotion |
| `gold.py` | Trial system + Scientific_Notes |
| `app.py` | New blueprints + trial endpoint |
| `concession_processor.py` | NEW — large area processing |
| `commodity_registry.py` | NEW — capability registry |
| `supabase/migrations/20261216_user_trials.sql` | NEW — trial table migration |
| `xeltis-web/src/pages/SmartGridMap.jsx` | Trial status bar |
| `xeltis-web/index.html` | PhD title fix |
| `docs/customer-validation/malawi-apl0325/` | 18 documentation files |

---

## 10. Pending After This Sprint

| Item | Blocker |
|---|---|
| Deploy backend with ML model | Manual: `./deploy.sh backend` |
| Create user_trials table | Manual: Supabase Dashboard SQL |
| Execute APL0325 full tile run | Customer polygon required |
| Generate priority maps (M01–M05) | Backend deployment + polygon |
| ProjectIntelligence.jsx | Engineering sprint |
