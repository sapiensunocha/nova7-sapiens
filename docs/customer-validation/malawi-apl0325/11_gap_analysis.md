# Gap Analysis — G1 through G10

**Document:** 11_gap_analysis.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17

---

## G1 — Carbonate/Hydroxyl Index Duplication

**Gap:** `Carbonate_Index` and `Hydroxyl_Index` both compute `B11/B12` from Sentinel-2. Identical values (Pearson r ≈ 0.99). The model was trained with both, creating artificial multicollinearity.

**Severity:** Medium  
**Impact:** Commodity weighting slightly biased for carbonate-associated targets. No gross error — both features have similar information.  
**Resolution:** `Scientific_Notes` added to API response. Recommendation: replace `Carbonate_Index` with ASTER TIR-derived emissivity ratio in a future sprint.  
**Status:** ⚠️ Documented; not fully remediated

---

## G2 — ML Model Not Deployed to Cloud Run

**Gap:** `v2026-12-14-01` ensemble PKL files exist locally but are not in the Cloud Run Docker image. All production scans return `ML_Score: None`.

**Severity:** HIGH  
**Impact:** Every customer scan is missing the ML prospectivity score — the highest-value output of the pipeline. Reports show MCDA confidence only.  
**Resolution:** Deploy backend with model files included in Docker image or mounted via GCS.  
**Status:** ❌ Pending — requires `./deploy.sh backend`

---

## G3 — Aspect_N Inference Bug (FIXED)

**Gap:** `prospectivity_ml.py` col_map keyed Aspect_N as `"Northness"`. Model feature lookup `col_map.get("Aspect_N", 0.0)` returned 0.0 for every production inference.

**Severity:** CRITICAL (was)  
**Impact:** All historical ML scores were computed without terrain orientation signal. Geographic clusters with strong aspect preference (fold axis controls) were misevaluated.  
**Resolution:** Fixed — key renamed to `"Aspect_N"` in col_map.  
**Status:** ✅ Fixed in `prospectivity_ml.py`

---

## G4 — TPI_Valley Sign Convention (FIXED)

**Gap:** `TPI_Valley` was computed as `-g("TPI")`, making it always negative. Valley positions should be negative TPI (correct) but ridge positions (positive TPI) should produce 0 for TPI_Valley.

**Severity:** High (was)  
**Resolution:** Fixed — `min(tpi_val, 0.0)` and `max(tpi_val, 0.0)` for valley and ridge respectively.  
**Status:** ✅ Fixed in `prospectivity_ml.py`

---

## G5 — user_trials Table Missing from Supabase Production

**Gap:** Migration file exists locally (`supabase/migrations/20261216_user_trials.sql`) but the table does not exist in Supabase production. All trial enforcement code will fail at runtime with a database error.

**Severity:** High  
**Impact:** Free trial system is non-functional. All 50 platform users cannot trigger trial start. 402 error handling would throw an exception instead of returning the correct response.  
**Resolution:** Execute SQL via Supabase Dashboard SQL Editor:
```sql
CREATE TABLE IF NOT EXISTS user_trials (
    email TEXT PRIMARY KEY,
    trial_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```
**Status:** ❌ Pending manual step — requires Supabase Dashboard access

---

## G6 — APL0325 Official Polygon Not Available

**Gap:** The official cadastral polygon for Malawi mining application APL0325 is not publicly accessible. The Malawi Mines Department does not have a public GIS portal.

**Severity:** BLOCKER for full concession analysis  
**Impact:** Cannot execute the 258.73 km² tile analysis. Cannot verify reported area. Cannot generate concession maps.  
**Resolution:** Customer (Yami Gemstone Lab) must provide polygon in GeoJSON or KML format.  
**Status:** ❌ Blocked — awaiting customer input

---

## G7 — ASTER TIR Carbonate Discrimination Not Implemented

**Gap:** Independent carbonate detection (for kimberlite context and limestone-hosted gold) requires ASTER TIR emissivity band ratios (~8.3/11.3 μm). Current pipeline uses only Sentinel-2 SWIR which cannot distinguish carbonate from clay.

**Severity:** Medium  
**Impact:** Diamond kimberlite proxy is weaker without TIR carbonate signature. Ruby/marble host rock context less specific.  
**Resolution:** Add `aster_carbonate_tir` computation using `NASA/ASTER_GED/AG100_003` bands 10/13.  
**Status:** ❌ Not in this sprint; documented as future enhancement

---

## G8 — Infrastructure Distance Calculations Absent

**Gap:** Platform does not compute distance-to-road, distance-to-grid, distance-to-settlement, or distance-to-water for any scan point.

**Severity:** Medium  
**Impact:** Investor deliverables are missing critical logistics intelligence. Empower Metals benchmark requires these metrics.  
**Resolution:** Add `infrastructure_analysis.py` using OSM Overpass API or GEE road datasets.  
**Status:** ❌ Not in this sprint; documented

---

## G9 — Exploration Target Zone Delineation Not Automated

**Gap:** Current output is a point score per scan. Spatial zone delineation (contiguous high-score areas → exploration target polygons) is not automated.

**Severity:** Medium  
**Impact:** Exploration target register requires zone polygons, not just point scores. Manual interpretation required.  
**Resolution:** Add `zone_delineation()` to `concession_processor.py` — cluster high-confidence tiles, compute convex hull per cluster, assign priority rank.  
**Status:** ⚠️ Partially addressed in `merge_tile_results()` via `top_targets` list; zone polygon generation not yet implemented

---

## G10 — Capital Cost Estimation Absent from Platform

**Gap:** Platform produces no cost structuring for field follow-up phases (geochemistry, geophysics, drilling).

**Severity:** Low  
**Impact:** Investor presentations are less complete without cost guidance.  
**Resolution:** Add a static lookup table (Phase 0–3 cost ranges by commodity and area) to report templates.  
**Status:** ❌ Template-only; not in platform

---

## Summary

| Gap | Severity | Status |
|---|---|---|
| G1 Carbonate duplicate | Medium | ⚠️ Documented |
| G2 ML not deployed | HIGH | ❌ Pending deploy |
| G3 Aspect_N bug | CRITICAL | ✅ Fixed |
| G4 TPI_Valley sign | High | ✅ Fixed |
| G5 user_trials missing | High | ❌ Manual step |
| G6 APL0325 polygon | BLOCKER | ❌ Customer action |
| G7 ASTER TIR | Medium | ❌ Future |
| G8 Infrastructure | Medium | ❌ Future |
| G9 Zone delineation | Medium | ⚠️ Partial |
| G10 Cost estimates | Low | ❌ Future |
