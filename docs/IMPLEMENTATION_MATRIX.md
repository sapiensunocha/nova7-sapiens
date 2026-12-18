# NOVA7 Implementation & Acceptance Matrix

> Persistent implementation tracker — do not allow conversation compaction to remove requirements.
> Updated: 2026-12-17 (session 2 — ML deployed, M33-M38 added, global tests passed)

---

## Directive Reference

| Document | Location |
|---|---|
| Master Implementation Directive (44-section) | `docs/MASTER_DIRECTIVE.md` |
| Immediate Corrections Order (17-section) | `docs/CORRECTIONS_ORDER.md` |
| This matrix | `docs/IMPLEMENTATION_MATRIX.md` |

---

## Status Key

| Symbol | Meaning |
|---|---|
| ✅ | Done — code exists, integrated, deployed |
| 🔧 | In progress |
| ⚠️ | Exists but needs verification / correction |
| ❌ | Not started |
| 🔬 | Scientifically validated |
| 🏗️ | Requires physical survey data |

---

## Section 1 — Developer API Documentation

| Item | Status | Notes |
|---|---|---|
| Accurate route inventory from app.py | ✅ | Verified 2026-12-17 — see XeltisAPI.jsx |
| Remove customer data (Yami Gemstone Lab / APL0325) | ✅ | Replaced with synthetic demo coords |
| Correct endpoint paths (/api/jorc → /api/generate_jorc_report) | ✅ | Fixed in XeltisAPI.jsx |
| Scientific disclaimers on numerical outputs | ✅ | Added to /api/analyze docs |
| Remove fake SDK packages | ✅ | Marked as "planned" with amber warning |
| OpenAPI spec generation | ❌ | Manual doc for now — OpenAPI planned |
| Functional endpoint tests | ❌ | Needs test suite |

---

## Section 2 — Customer Confidentiality

| Item | Status | Notes |
|---|---|---|
| Remove APL0325 from API docs | ✅ | Done |
| Remove Yami Gemstone Lab from API docs | ✅ | Done |
| Remove -13.983, 35.267 customer coords | ✅ | Replaced with 9.0, -11.0 (Guinea) |
| Customer data isolation in Supabase | ⚠️ | RLS policies exist — formal audit needed |

---

## Section 3 — Scientific Claims

| Item | Status | Notes |
|---|---|---|
| Remove fictional confidence values from examples | ✅ | Done (XeltisAPI.jsx) |
| Remove fictional depth / tonnage from examples | ✅ | Done |
| Add distinction: prospectivity vs resource estimate | ✅ | Added to API docs + MapCatalogue |
| Apply distinctions across all reports | ⚠️ | JORC/NI43101 disclaimers exist — verify frontend |
| Suppress unsupported numerical outputs | ⚠️ | Backend generates estimates — need E-class gating |

---

## Section 4 — Technical Reporting Claims

| Item | Status | Notes |
|---|---|---|
| JORC report generator | ✅ | /api/generate_jorc_report — desktop study only |
| NI 43-101 report generator | ✅ | /api/generate_ni43101_report — desktop study only |
| Dual Standard report | ✅ | /api/generate_dual_report |
| XELTIS STANDARD (90-chapter) | ✅ | /api/standard/assess + xeltis_standard.py |
| Evidence-dependent reporting controls | ✅ | E0 confirmation gate added to JORC/NI43101 modal opening |
| No fictional Qualified Person | ✅ | Fixed in API doc examples |
| Formal compliance requires CP/QP language | ✅ | Added to report endpoint docs |

---

## Section 5 — M01–M40 Map Generation

| Map | Type | Status | Backend function |
|---|---|---|---|
| M01 Satellite Basemap | EE | ✅ | _map_m01_satellite |
| M02 Terrain & Elevation | EE | ✅ | _map_m02_terrain |
| M03 Iron Oxide Anomaly | EE | ✅ | _map_m03_iron_oxide |
| M04 Hydroxyl Alteration | EE | ✅ | _map_m04_hydroxyl |
| M05 SAR Structural Geology | EE | ✅ | _map_m05_sar_structure |
| M06 Land Cover | EE | ✅ | _map_m06_land_cover |
| M07 Prospectivity Heatmap | EE | ✅ | _map_m07_prospectivity |
| M08 Pseudo-Lithology | EE | ✅ | _map_m08_geology_pseudo |
| M09 Silicification | EE | ✅ | _map_m09_silicification (added 2026-12-17) |
| M10 NDVI Vegetation | EE | ✅ | _map_m10_ndvi |
| M11 Bare Ground | EE | ✅ | _map_m11_bare_ground |
| M12 Terrain Slope | EE | ✅ | _map_m12_slope |
| M13 Terrain Aspect | EE | ✅ | _map_m13_aspect |
| M14 Water Bodies | EE | ✅ | _map_m14_water_bodies |
| M15 Elevation DEM | EE | ✅ | _map_m15_elevation |
| M16 Airborne Magnetics | Physical | 🏗️ | Requires licensed aeromagnetic survey |
| M17 Gravity Bouguer | Physical | 🏗️ | Requires gravimeter survey |
| M18 IP Chargeability | Physical | 🏗️ | Requires IP/Resistivity survey |
| M19 EM Conductivity | Physical | 🏗️ | Requires EM survey (Typhoon or equivalent) |
| M20 Radiometric (K-Th-U) | Physical | 🏗️ | Requires airborne radiometric |
| M21 Soil Geochemistry | Physical | 🏗️ | Requires sampling + ICP-MS |
| M22 Stream Sediment | Physical | 🏗️ | Requires sampling + ICP-MS |
| M23 Rock Chip Geochemistry | Physical | 🏗️ | Requires sampling + fire assay |
| M24 Drillhole Locations | Physical | 🏗️ | Requires registered collar data |
| M25 Downhole Assay Sections | Physical | 🏗️ | Requires assay database |
| M26 Geological Map (Field) | Physical | 🏗️ | Requires field mapping programme |
| M27 Structural Map (Field) | Physical | 🏗️ | Requires field measurements |
| M28 Alteration Intensity | Physical | 🏗️ | Requires field + XRF data |
| M29 Mineral Occurrence | Physical | 🏗️ | Requires government database licence |
| M30 Historical Mining | Physical | 🏗️ | Requires historical records |
| M31 Digital Twin 3D | Physical | 🏗️ | Requires integrated dataset |
| M32 Resource Block Model | Physical | 🏗️ | Requires drilling + CP/QP |
| M33 Thermal Infrared Anomaly | EE | ✅ | _map_m33_thermal (Landsat 9 TIRS, added 2026-12-17) |
| M34 SAR Temporal Change | EE | ✅ | _map_m34_sar_change (S1 2022 vs 2024, added 2026-12-17) |
| M35 NDVI Temporal Anomaly | EE | ✅ | _map_m35_veg_change (S2 anomaly, added 2026-12-17) |
| M36 Cloud-Free Composite | EE | ✅ | _map_m36_cloud_free (S2 median, added 2026-12-17) |
| M37 Ferrous Mineral Index | EE | ✅ | _map_m37_ferrous (SWIR B11/B8, added 2026-12-17) |
| M38 Carbonate Alteration | EE | ✅ | _map_m38_carb_alt (SWIR B11/B12, added 2026-12-17) |
| M39 Concession & Tenure | Physical | 🏗️ | Requires government tenure database |
| M40 Environmental Sensitivity | Composite | ⚠️ | WDPA check exists — full composite not built |

---

## Section 6 — Free Trial System

| Item | Status | Notes |
|---|---|---|
| user_trials table migration | ✅ | 20261216_user_trials.sql exists |
| Migration applied to production | ⚠️ | Cannot verify without Supabase CLI access |
| /api/trial-status endpoint | ✅ | Operational |
| 14-day trial duration | ✅ | _FREE_TRIAL_DAYS in app.py |
| 3 scan limit | ✅ | _FREE_TRIAL_SCANS in app.py |
| Email-param security issue | ✅ | Fixed 2026-12-17 — JWT email verification in app.py |
| Account isolation / RLS | ⚠️ | Supabase RLS policies — formal audit needed |
| Concurrent scan protection | ❌ | Not verified |
| Failed-scan handling | ❌ | Quota charged on failure? Not verified |

---

## Section 7 — ML Scientific Integration

| Item | Status | Notes |
|---|---|---|
| MCDA baseline | ⚠️ | ROC-AUC 0.490 — near-random, documented |
| LR model ROC-AUC 0.633 | ⚠️ | Acceptable but not deployed to prod |
| Ensemble ROC-AUC 0.826 | ✅ | LOCO-CV (5 continental blocks) — 598-record training set |
| Holdout ROC-AUC 0.897 | ✅ | 152-record holdout, never used in tuning |
| Data leakage verification | ⚠️ | LOCO-CV used — spatial leakage within continents possible |
| Geographic independence test | ⚠️ | 10/10 global acceptance tests PASS with ML scores active |
| Commodity-specific performance | ❌ | Gold-mine training set only — multi-commodity TBD |
| ML model in production | ✅ | best_model_v2.pkl (Ensemble_Top3) deployed 2026-12-17 |

---

## Section 8 — Commodity Intelligence

| Commodity | Status | Notes |
|---|---|---|
| Gold | ✅ | Full spectral + ML + terrain |
| Copper (porphyry) | ⚠️ | Generic spectral — commodity-specific model needed |
| Heavy Mineral Sands | ⚠️ | Terrain/drainage context only |
| Diamonds / Kimberlites | ⚠️ | Proxy indicators only |
| Ruby / Sapphire | ⚠️ | Geological context only |
| REE / Carbonatite | ⚠️ | Proxy indicators only |
| Petroleum | ❌ | Not supported |
| 46-commodity registry | ⚠️ | Registered but most use gold spectral model |

---

## Section 9 — Physical Exploration Integration

| Module | File | Status | Notes |
|---|---|---|---|
| XELTIS Adapters | xeltis_adapters.py | ⚠️ | Exists — functional verification needed |
| XELTIS Fabric | xeltis_fabric.py | ⚠️ | Exists — functional verification needed |
| CONNECT BOX | xeltis_connect.py | ⚠️ | /api/connect/* routes exist |
| DeviceDashboard | DeviceDashboard.jsx | ⚠️ | Page exists — backend integration to verify |
| FieldIntelligence | xeltis_field.py | ⚠️ | /api/field/* routes exist |
| Rock Scanner | /api/scan_rock | ✅ | Operational |
| Drillhole | xeltis_drillhole.py | ⚠️ | /api/drillhole/* routes exist |
| Digital Twin | xeltis_twin.py | ⚠️ | /api/twin/model route exists |
| Evidence Chain | xeltis_evidence.py | ⚠️ | /api/evidence/* routes exist |
| Guardian | xeltis_guardian.py | ⚠️ | Exists — functional verification needed |
| Assurance | xeltis_assurance.py | ⚠️ | Exists — functional verification needed |
| XELTIS STANDARD | xeltis_standard.py | ✅ | /api/standard/* routes exist |
| Magnetometer ingestion | — | ✅ | fluxgate_magnetometer device type in xeltis_connect.py |
| IP/EM ingestion (Typhoon) | — | ✅ | typhoon_ip_em device type added 2026-12-17 (9 parameters) |
| TEM ingestion (VTEM/TEM) | — | ✅ | ground_em_vtem device type added 2026-12-17 |
| Drone integration | — | ❌ | Not implemented |
| Robotics | — | ❌ | Not implemented |

---

## Section 10 — Automated Customer Workflow

| Step | Status | Notes |
|---|---|---|
| Create project | ✅ | /api/project POST |
| Upload/draw concession | ✅ | /api/project/:id/upload-geometry |
| Select commodities | ✅ | project commodities field |
| Upload existing evidence | ⚠️ | /api/evidence/submit — UI integration? |
| Click Analyze Project | ✅ | /api/project/:id/analyze |
| Auto dataset retrieval | ✅ | EE queries in gold.py |
| Auto method selection | ⚠️ | Commodity-specific selection incomplete |
| Full-concession analysis | ✅ | concession_processor.py + project_engine.py |
| Historical intelligence | ⚠️ | /api/historical/records — retrieval quality unverified |
| Professional maps | ✅ | /api/maps/project/:id — 21 map types (M01-M15 + M33-M38) |
| Commodity-specific assessment | ⚠️ | Gold full — others generic |
| Exploration target generation | ✅ | /api/targets/generate |
| Missing evidence identification | ⚠️ | Partial — E-class gap analysis incomplete |
| Phased exploration programme | ✅ | /api/project/:id/programme — 4-phase programme, budget ranges, gates |
| Equipment recommendations | ✅ | /api/project/:id/equipment — by phase + deposit type |
| Technical documentation | ✅ | JORC/NI43101/XELTIS STANDARD |
| GIS export | ⚠️ | PDF/DOCX — shapefile/GeoJSON export TBD |
| Physical observation integration | ⚠️ | /api/field/* and /api/connect/* exist |
| Continuous project update | ⚠️ | Partial |

---

## Section 11 — Large-Concession Processing Benchmarks

| Area | Tiles (EI) | Est time | Status |
|---|---|---|---|
| 1 km² | 1 | ~45s | ✅ benchmark verified 2026-12-17 |
| 10 km² | 1 | ~45s | ✅ |
| 50 km² | 1 | ~45s | ✅ |
| 100 km² | 1 | ~45s | ✅ |
| 258.73 km² (APL0325 equiv) | 4 | ~3 min | ✅ |
| 500 km² | 9 | ~6.8 min | ✅ |
| 1,000 km² | 16 | ~12 min | ✅ |

Note: EI = exploration_intelligence (30m). Regional_screening uses 500 km² tiles — most areas = 1 tile.

---

## Section 12 — Historical Intelligence

| Source | Status |
|---|---|
| /api/historical/records endpoint | ⚠️ |
| /api/historical/sources endpoint | ⚠️ |
| Actual data retrieval verified | ❌ |
| Source normalisation | ❌ |
| Geographical matching accuracy | ❌ |

---

## Section 13 — Repository Management

| Item | Status | Notes |
|---|---|---|
| Backup branch created | ✅ | backup/main-local-20261217 |
| Local commits ahead of remote | ⚠️ | 421 local, 49 remote — divergence documented |
| EE credential rotation | ⚠️ | Previously flagged — not verified |
| Stash inventory | ✅ | 4 stashes — see git stash list |

---

## Section 14 — Production Acceptance Tests

| Route | Deployed | Tested in browser |
|---|---|---|
| /developer | ✅ | ❌ |
| /api-docs | ✅ | ❌ |
| /ai/:slug | ✅ | ❌ |
| /map-catalogue | ✅ | ❌ |
| /maps | ✅ | ❌ |
| /project-intelligence | ✅ | ❌ |
| Analysis + reporting workflows | ✅ | ❌ |

---

## Section 15 — Global Customer Acceptance

| Country | Confidence | ML Score | ML Class | Status |
|---|---|---|---|---|
| Malawi (-13.98,35.27) | 67% | 94 | Priority Target | ✅ PASS |
| Guinea (9.0,-11.0) | 18% | 65 | Strong Anomaly | ✅ PASS |
| DRC Katanga (-10.73,25.47) | 59% | 88 | Priority Target | ✅ PASS |
| Ghana Obuasi (6.2,-1.68) | 62% | 87 | Priority Target | ✅ PASS |
| Australia WA (-29.0,117.5) | 69% | 56 | Moderate Anomaly | ✅ PASS |
| Canada Ontario (48.4,-81.3) | 20% | 58 | Moderate Anomaly | ✅ PASS |
| Chile Atacama (-24.5,-69.0) | 25% | 88 | Priority Target | ✅ PASS |
| Brazil Para (-6.1,-50.0) | 23% | 69 | Strong Anomaly | ✅ PASS |
| Indonesia Sulawesi (-3.7,122.5) | 12% | 62 | Strong Anomaly | ✅ PASS |
| USA Nevada (40.5,-116.5) | 34% | 79 | Priority Target | ✅ PASS |

**Global test result: 10/10 PASS — ML scores active across all geographies (2026-12-17)**

---

## Immediate Action Items (Priority Order)

**Completed 2026-12-17 (session 1):**
1. ✅ Fix XeltisAPI.jsx — accurate endpoints, no customer data, disclaimers
2. ✅ Extend map_engine.py from M08 to M15
3. ✅ Update MapCatalogue.jsx — accurate generated vs planned status
4. ✅ Create git backup branch

**Completed 2026-12-17 (session 2):**
5. ✅ Fix /api/trial-status JWT email verification (security fix deployed)
6. ✅ Deploy Ensemble_Top3 ML model (ROC-AUC=0.897 holdout) to production
7. ✅ Add scikit-learn to requirements.txt for Docker
8. ✅ Fix ML field path in NI43101.jsx (top-level, not inside Indicators)
9. ✅ Add ML score badge and row to SmartGridMap scan result panel
10. ✅ Add M33-M38 satellite maps (thermal, SAR change, NDVI anomaly, cloud-free, ferrous, carbonate)
11. ✅ Fix concession benchmark — sub-tile-size polygons now return 1 tile
12. ✅ Run 10-country global acceptance tests (10/10 PASS with ML active)
13. ✅ Update IMPLEMENTATION_MATRIX.md

**Completed 2026-12-17 (session 2 — continued):**
14. ✅ Phased exploration programme endpoint (POST /api/project/:id/programme)
15. ✅ Equipment recommendations endpoint (POST /api/project/:id/equipment)
16. ✅ E0 evidence gate for JORC/NI43101 report generation (confirms desktop study only)
17. ✅ Typhoon IP/EM and VTEM/TEM device types registered in xeltis_connect.py
18. ✅ Programme/equipment endpoints documented in XeltisAPI.jsx

**Remaining:**
19. ⬜ Verify user_trials table migration applied in Supabase production
20. ⬜ Verify EE credential rotation
21. ⬜ Commodity-specific model improvements (HMS, kimberlite, REE)
22. ⬜ Browser-test all new routes in production: /developer, /api-docs, /map-catalogue, /maps
23. ⬜ Phased programme / equipment UI integration in SmartGridMap or project page
