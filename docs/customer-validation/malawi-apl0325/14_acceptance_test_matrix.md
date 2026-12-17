# Acceptance Test Matrix — A01 through A32

**Document:** 14_acceptance_test_matrix.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17

---

## Legend

| Symbol | Meaning |
|---|---|
| ✅ | Passed |
| ⚠️ | Partially passed / workaround needed |
| ❌ | Failed / Not executed |
| 🚫 | Blocked by external dependency |

---

## Group 1: Platform Access (A01–A05)

| ID | Test | Requirement | Result | Notes |
|---|---|---|---|---|
| A01 | Official APL0325 polygon available | Verified boundary from Malawi cadastre | 🚫 | Public cadastre not available; customer must supply |
| A02 | Full 258.73 km² concession processed | All tiles returned, results merged | ❌ | Blocked by A01 |
| A03 | Customer account exists | Account registered on app.xeltis.org | ✅ | Confirmed |
| A04 | Ordinary customer can create/access project | End-to-end trial workflow works | ⚠️ | Trial code written; user_trials table missing |
| A05 | Trial workflow verified | 14-day, 3-scan trial functional | ❌ | Blocked by Supabase table |

---

## Group 2: Commodity Classification (A06–A12)

| ID | Test | Requirement | Result | Notes |
|---|---|---|---|---|
| A06 | Commodity capabilities classified | Registry with tier levels | ✅ | commodity_registry.py: 20 commodities, 5 tiers |
| A07 | Petroleum flagged unsupported | TIER 5 explicit | ✅ | Documented in registry + customer requirements |
| A08 | Gold returns Tier 1 response | ML score + spectral + terrain | ⚠️ | MCDA works; ML score None (model not deployed) |
| A09 | Diamonds return Tier 3 response | Geological suitability report | ✅ | Registry returns correct tier/notes |
| A10 | Gemstones return Tier 4 response | Contextual intelligence only | ✅ | Ruby/Sapphire/Aquamarine/Tourmaline correctly tiered |
| A11 | Malawi matrix endpoint returns correct commodities | 7 applicable + 1 unsupported | ✅ | /api/commodity/malawi-matrix functional |
| A12 | Customer-facing tier descriptions are accurate | No overclaiming | ✅ | Limitations documented in registry |

---

## Group 3: Scientific Accuracy (A13–A20)

| ID | Test | Requirement | Result | Notes |
|---|---|---|---|---|
| A13 | Aspect_N inference bug fixed | Model receives terrain orientation signal | ✅ | Fixed in prospectivity_ml.py |
| A14 | TPI_Ridge/Valley sign correct | Ridge=positive, Valley=negative | ✅ | Fixed in prospectivity_ml.py |
| A15 | ML model promoted conditionally | PRODUCTION_CONDITIONAL status | ✅ | model_registry.json updated |
| A16 | ML model deployed to Cloud Run | model PKL in production image | ❌ | Not yet deployed |
| A17 | Carbonate duplicate documented | Scientific_Notes in API response | ✅ | Added to gold.py |
| A18 | MCDA confidence non-zero on land scan | > 12% on valid land point | ⚠️ | Baseline scan landed on water; re-run needed |
| A19 | LOCBO holdout ROC-AUC ≥ 0.80 | Model meets scientific threshold | ✅ | 0.8259 documented |
| A20 | Evidence class E0 applied to all outputs | No overclaiming of confidence class | ✅ | E0 applied system-wide |

---

## Group 4: Large Area Processing (A21–A26)

| ID | Test | Requirement | Result | Notes |
|---|---|---|---|---|
| A21 | estimate_job() returns correct tile count | ~26 tiles for 258.73 km² | ⚠️ | Code written; not tested against real polygon |
| A22 | Tile generation handles polygon boundary | Ray-casting correctly includes/excludes tiles | ⚠️ | Code written; not tested |
| A23 | Water tiles auto-excluded from concession stats | Lake Malawi tiles suppressed | ⚠️ | Logic in merge_tile_results(); not tested |
| A24 | Concession estimate endpoint live | /api/concession/estimate responds 200 | ⚠️ | Blueprint registered; deployment needed |
| A25 | Full tile run completes for 50 km² test | End-to-end processing | ❌ | Not executed |
| A26 | Full APL0325 tile run completes | 258.73 km² end-to-end | 🚫 | Blocked by polygon + deployment |

---

## Group 5: Professional Deliverables (A27–A32)

| ID | Test | Requirement | Result | Notes |
|---|---|---|---|---|
| A27 | JORC report generated with real APL0325 data | Non-zero spectral values, correct location | ⚠️ | Template works; APL0325 valid scan needed |
| A28 | NI 43-101 report generated | ECI reflects actual scan data | ⚠️ | Same blocker |
| A29 | PDF export captures full report | Complete report in PDF | ✅ | xeltis_export.py functional |
| A30 | GIS export produces valid GeoJSON | Downloadable, loadable in QGIS | ⚠️ | Export code exists; concession polygon export not tested |
| A31 | Trial status bar visible in UI | Scan count + days remaining shown | ⚠️ | Code written; table missing |
| A32 | Investor presentation template available | document 25 distinguishes prospectivity from investment | ✅ | Template referenced in customer requirements |

---

## Summary Counts

| Group | Tests | ✅ Pass | ⚠️ Partial | ❌ Fail | 🚫 Blocked |
|---|---|---|---|---|---|
| Platform Access | 5 | 1 | 1 | 1 | 2 |
| Commodity Classification | 7 | 5 | 1 | 0 | 0 |
| Scientific Accuracy | 8 | 6 | 1 | 1 | 0 |
| Large Area Processing | 6 | 0 | 3 | 1 | 2 |
| Professional Deliverables | 6 | 2 | 3 | 0 | 0 |
| **TOTAL** | **32** | **14 (44%)** | **9 (28%)** | **3 (9%)** | **4 (13%)** |

---

## Critical Path to Full Pass

1. ✅ Fix Aspect_N + TPI bugs (done)
2. ❌ Deploy backend with ML model → resolves A08, A16, A18
3. ❌ Create user_trials Supabase table → resolves A04, A05, A31
4. 🚫 Receive APL0325 official polygon from customer → resolves A01, A02, A26, A27, A28
5. ❌ Execute full concession tile run → resolves A21–A26
