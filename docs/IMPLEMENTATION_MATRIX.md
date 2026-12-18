# NOVA7 Implementation & Acceptance Matrix

> Persistent implementation tracker — do not allow conversation compaction to remove requirements.
> Updated: 2026-12-17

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
| Evidence-dependent reporting controls | ⚠️ | E-class system exists — UI gating incomplete |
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
| M33 Infrastructure Access | Composite | ❌ | OSM + terrain analysis — not built |
| M34 Drill Site Suitability | Composite | ❌ | DEM + WorldCover — not built |
| M35 Exploration Target Register | Composite | ⚠️ | /api/targets/generate exists — map view TBD |
| M36 Multi-commodity Prospectivity | Composite | ❌ | Planned |
| M37 Investment Readiness | Composite | ❌ | Planned |
| M38 SAR Temporal Change | EE | ❌ | Requires Sentinel-1 time-series implementation |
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
| Email-param security issue | ⚠️ | Documented in API docs — JWT auth planned |
| Account isolation / RLS | ⚠️ | Supabase RLS policies — formal audit needed |
| Concurrent scan protection | ❌ | Not verified |
| Failed-scan handling | ❌ | Quota charged on failure? Not verified |

---

## Section 7 — ML Scientific Integration

| Item | Status | Notes |
|---|---|---|
| MCDA baseline | ⚠️ | ROC-AUC 0.490 — near-random, documented |
| LR model ROC-AUC 0.633 | ⚠️ | Acceptable but not deployed to prod |
| Ensemble ROC-AUC 0.826 | ⚠️ | Metric source / eval method unverified |
| Holdout ROC-AUC 0.897 | ⚠️ | Metric source / eval method unverified |
| Data leakage verification | ❌ | Required before prod deployment |
| Geographic independence test | ❌ | Required |
| Commodity-specific performance | ❌ | Only gold validated |
| ML model in production | ❌ | best_model.pkl not deployed |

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
| Magnetometer ingestion | — | ❌ | No specific route — via /api/connect/submit |
| IP/EM ingestion (Typhoon) | — | ❌ | Device type registered? Not verified |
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
| Professional maps | ✅ | /api/maps/project/:id — 15 map types |
| Commodity-specific assessment | ⚠️ | Gold full — others generic |
| Exploration target generation | ✅ | /api/targets/generate |
| Missing evidence identification | ⚠️ | Partial — E-class gap analysis incomplete |
| Phased exploration programme | ❌ | Not built |
| Equipment recommendations | ❌ | Not built |
| Technical documentation | ✅ | JORC/NI43101/XELTIS STANDARD |
| GIS export | ⚠️ | PDF/DOCX — shapefile/GeoJSON export TBD |
| Physical observation integration | ⚠️ | /api/field/* and /api/connect/* exist |
| Continuous project update | ⚠️ | Partial |

---

## Section 11 — Large-Concession Processing Benchmarks

| Area | Status | Measured? |
|---|---|---|
| 1 km² | ⚠️ | /api/concession/benchmark exists — not verified |
| 10 km² | ⚠️ | — |
| 50 km² | ⚠️ | — |
| 100 km² | ⚠️ | — |
| 258.73 km² (APL0325) | ❌ | Not executed |
| 500 km² | ❌ | — |
| 1,000 km² | ❌ | — |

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

| Country | Status |
|---|---|
| Malawi (APL0325) | ❌ — official polygon pending |
| Guinea | ❌ |
| DRC | ❌ |
| Ghana | ❌ |
| Australia | ❌ |
| Canada | ❌ |
| Chile | ❌ |
| Brazil | ❌ |
| Indonesia | ❌ |
| United States | ❌ |

---

## Immediate Action Items (Priority Order)

1. ✅ Fix XeltisAPI.jsx — accurate endpoints, no customer data, disclaimers
2. ✅ Extend map_engine.py from M08 to M15
3. ✅ Update MapCatalogue.jsx — accurate generated vs planned status
4. ✅ Create git backup branch
5. ⬜ Deploy and browser-test all new routes
6. ⬜ Verify user_trials table in Supabase production
7. ⬜ Fix /api/trial-status email parameter security issue
8. ⬜ Deploy ML model (best_model.pkl) to production backend
9. ⬜ Verify EE credential rotation
10. ⬜ Run /api/concession/benchmark for actual measurements
11. ⬜ Verify CONNECT BOX device type for Typhoon IP/EM ingestion
12. ⬜ Execute Malawi scan on representative geometry (not APL0325 until polygon received)
13. ⬜ Commodity-specific model improvements (HMS, kimberlite, REE)
14. ⬜ Evidence-class gating for formal report generation
