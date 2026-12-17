# Existing System Capability Audit

**Document:** 03_existing_system_capability_audit.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17  
**Auditor:** NOVA7 Internal Audit (automated + manual)

---

## 1. Engine Inventory

The backend Flask application (`app.py`) registers 39 engines via `_try_import()` and `merge_apps()`.

| # | Engine File | Blueprint Name | Status |
|---|---|---|---|
| 1 | gold.py | gold_app | ✅ Active |
| 2 | ni43101_reporter.py | ni_app | ✅ Active |
| 3 | jorc_reporter.py | jorc_app | ✅ Active |
| 4 | master_engine.py | master_app | ✅ Active |
| 5 | twin_engine.py | twin_app | ✅ Active |
| 6 | defense_engine.py | defense_app | ✅ Active |
| 7 | xeltis_export.py | export_app | ✅ Active (38th engine) |
| 8 | concession_processor.py | concession_app | ✅ New (this sprint) |
| 9 | commodity_registry.py | commodity_app | ✅ New (this sprint) |
| 10–37 | Additional engines | Various | ✅ Registered via merge_apps |
| 38 | prospectivity_ml.py | (utility, not blueprint) | ✅ Active |

---

## 2. GEE Dataset Inventory

| Dataset | GEE ID | Resolution | Usage |
|---|---|---|---|
| Sentinel-2 SR | COPERNICUS/S2_SR_HARMONIZED | 10/20 m | Spectral indices |
| Sentinel-1 GRD | COPERNICUS/S1_GRD | 10 m | SAR structure |
| SRTM | USGS/SRTMGL1_003 | 30 m | Terrain: Elevation, TPI, TWI |
| Landsat-9 TIRS | LANDSAT/LC09/C02/T1_L2 | 100 m | Thermal: LST |
| ASTER GED | NASA/ASTER_GED/AG100_003 | 100 m | Emissivity |
| ESA WorldCover v200 | ESA/WorldCover/v200 | 10 m | Land cover |
| MERIT Hydro | MERIT/Hydro/v1_0_1 | 90 m | Flow accumulation, TWI |
| WCMC WDPA | WCMC/WDPA/current/polygons | Vector | Protected areas |

---

## 3. Spectral Index Inventory (gold.py)

| Index | Formula | Band Source | Purpose |
|---|---|---|---|
| Iron_Oxide | B4/B2 | S2 | Fe² + Fe³ minerals |
| Hydroxyl_Index | B11/B12 | S2 | Phyllosilicate/clay |
| Silica_Index | B12/B11 | S2 | Silicification |
| Carbonate_Index | B11/B12 | S2 | ⚠️ Duplicate of Hydroxyl |
| Ferrous_Iron | B11/B8 | S2 | Ferrous minerals |
| Clay_Mineral | B6/B7 | S2 | Illite/smectite |
| NDVI | (B8-B4)/(B8+B4) | S2 | Vegetation cover |
| Structure_SAR | σ⁰ VV+VH | S1 | Structural complexity |
| TWI | ln(a/tanβ) | MERIT | Soil moisture / drainage |
| Northness | cos(aspect) | SRTM | Aspect N-component |
| TPI | Z - Z̄(r=500m) | SRTM | Topographic position |
| Elevation | SRTM raw | SRTM | Absolute elevation |
| LST | Band ST_B10 | L9 | Surface temperature |
| Land_Cover | ESA class | WorldCover | Land use classification |

**Total: 14 spectral/terrain indices** (Carbonate duplicates Hydroxyl — documented in gold.py)

---

## 4. ML Model Inventory

| Model ID | Algorithm | Features | CV ROC-AUC | Status |
|---|---|---|---|---|
| v2026-12-14-01 | Ensemble_Top3 (LR+ET+XGB) | 24 | 0.8259 | PRODUCTION_CONDITIONAL |
| v2026-12-14-01-LR | Logistic Regression | 24 | 0.8030 | Available |
| v2026-12-14-01-ET | Extra Trees 200 | 24 | 0.8090 | Available |
| v2026-12-14-01-XGB | XGBoost 200 | 24 | 0.8132 | Available |
| v2026-12-14-pilot-01 | Ensemble_Top3 | 24 | 0.84* | SUPERSEDED (biased) |
| best_model_v2.pkl | (previous) | ~18 | ~0.70 | SUPERSEDED |

---

## 5. API Endpoint Inventory

| Method | Endpoint | Description |
|---|---|---|
| POST | /api/analyze | Primary gold scan (single point or polygon) |
| POST | /api/ni43101 | NI 43-101 report generation |
| POST | /api/jorc | JORC report generation |
| POST | /api/twin | Digital twin analysis |
| GET | /api/trial-status | Trial status for authenticated user |
| POST | /api/concession/estimate | Concession area estimate (no GEE) |
| GET | /api/concession/benchmark | Theoretical processing benchmarks |
| POST | /api/concession/tiles | Full concession tile processing |
| GET | /api/commodity/registry | Full commodity capability registry |
| GET | /api/commodity/<name> | Single commodity details |
| GET | /api/commodity/malawi-matrix | Malawi-specific capability matrix |

---

## 6. Known Gaps (G1–G10)

| Gap | Description | Severity | Status |
|---|---|---|---|
| G1 | Carbonate_Index duplicates Hydroxyl_Index (both B11/B12) | Medium | Documented in Scientific_Notes |
| G2 | ML model not deployed to Cloud Run (only local) | HIGH | Pending deployment |
| G3 | Aspect_N inference bug — was keyed as "Northness" in col_map | CRITICAL | Fixed in prospectivity_ml.py |
| G4 | TPI_Valley sign convention error (was always negative) | High | Fixed in prospectivity_ml.py |
| G5 | user_trials table not in Supabase production | High | Manual step documented |
| G6 | APL0325 official polygon not publicly accessible | BLOCKER | Customer must provide |
| G7 | ASTER TIR carbonate discrimination not implemented | Medium | Not in this sprint |
| G8 | Infrastructure distance calculations absent (roads, grid) | Medium | Documented in gap register |
| G9 | Exploration target zone delineation not automated | Medium | concession_processor.py partial |
| G10 | Capital cost estimation absent from platform | Low | Template only |

---

## 7. Supabase Database State

| Table | Status | Notes |
|---|---|---|
| profiles | ✅ Live | 50 user accounts |
| scans | ✅ Live | Scan history |
| reports | ✅ Live | Report records |
| scan_credits | ✅ Live | Usage tracking |
| user_trials | ❌ NOT CREATED | Migration file exists locally; requires Dashboard SQL execution |
| projects | ✅ Live | Customer projects |
| training_* (15 tables) | ✅ Live | Learning platform |

---

## 8. Frontend Component Inventory

| Component | File | Status |
|---|---|---|
| SmartGridMap | src/pages/SmartGridMap.jsx | ✅ Active + trial status bar added |
| NI43101 | src/pages/NI43101.jsx | ✅ Active |
| JORC | src/pages/JORC.jsx | ✅ Active |
| XeltisAI | src/pages/XeltisAI.jsx | ✅ New (unreviewed) |
| ProjectIntelligence | — | ❌ Not yet built |
| ConcessionProcessor UI | — | ❌ Not yet built |

---

## 9. Overall System Maturity

| Dimension | Score | Basis |
|---|---|---|
| Core scan pipeline | 7/10 | Works; ML not deployed; Aspect_N bug fixed |
| ML model quality | 6/10 | LOCBO CV 0.826; needs deployment + calibration |
| Commodity coverage | 5/10 | 20 commodities classified; gemstones contextual only |
| Large concession processing | 4/10 | Architecture built; not tested end-to-end |
| Professional deliverables | 5/10 | JORC/NI43-101 templates exist; maps incomplete |
| Free trial system | 4/10 | Code written; Supabase table missing |
| **Overall** | **5.2/10** | **Pre-commercial; enterprise-ready after G2+G5 resolved** |
