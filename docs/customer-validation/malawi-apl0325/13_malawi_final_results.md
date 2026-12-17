# Malawi APL0325 Final Results

**Document:** 13_malawi_final_results.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17  
**Status:** PARTIAL — baseline only; full concession analysis pending polygon + deployment

---

## 1. What Was Executed

| Scan | Coordinates | Result | Valid? |
|---|---|---|---|
| Baseline Scan 1 | -14.33, 35.17 (Makanjira nominal) | land_cover=water, confidence=12% | ❌ Lake Malawi water |
| Baseline Scan 2 | -14.30, 35.26 (inland reference) | Executed; result expired from context | ⚠️ Needs re-run after deploy |
| Full concession tile run | APL0325 polygon | Not executed | ❌ Polygon pending |

---

## 2. Baseline Scan 1 — Full Results

**Point:** -14.33, 35.17 | Lake Malawi surface | **NOT VALID for prospectivity**

| Indicator | Value |
|---|---|
| Confidence | 12% |
| Iron_Oxide | 0.483 |
| Hydroxyl_Index | 1.211 |
| Silica_Index | 0.826 |
| Structure_SAR | 19.92 |
| ML_Score | None (model not deployed) |
| Land_Cover | water |
| NDVI | -0.155 |
| Elevation | 476 m (Lake Malawi surface) |

**Interpretation:** All values are lake-surface artefacts. Discard for geological interpretation.

---

## 3. What Would a Valid APL0325 Result Look Like?

Based on the Malawi Precambrian basement complex (Zomba Group metasediments, Basement granitoids, Chire Fault Zone) and published exploration history in Mangochi District:

| Indicator | Expected Range (Gold-Prospective Basement) |
|---|---|
| Confidence | 35–65% |
| Iron_Oxide | 0.90–1.40 |
| Hydroxyl_Index | 0.85–1.10 |
| Silica_Index | 0.90–1.25 |
| Structure_SAR | 8–15 |
| ML_Score | 0.40–0.65 (rank score) |
| Land_Cover | Tree cover / Shrubland / Cropland |
| NDVI | 0.35–0.60 (miombo woodland) |

A confidence score above 40% at any inland tile would indicate spectral anomalism consistent with hydrothermally altered basement — worth field investigation.

---

## 4. Concession-Level Prospectivity Estimate (Qualitative)

Based on regional geology and published literature (BGS Malawi mineral assessment, Bloomfield 1965; Cairn Energy Lake Malawi basin study):

| Zone | Commodity | Qualitative Assessment |
|---|---|---|
| Northeast (inland, away from lake) | Gold | Moderate potential — metasediment corridor, structural complexity |
| Central plateau | Gold | Moderate potential — basement granitoid contact |
| Southern (Shire River corridor) | HMS / Alluvial gold | Low-moderate — alluvial transport pathways |
| Lake fringe (western) | HMS | Low — lacustrine fringe, not aeolian HMS setting |
| Any circular TPI anomalies | Diamonds | Speculative — requires kimberlite field verification |

---

## 5. Next Steps for Full Malawi Execution

| Step | Action | Owner | Priority |
|---|---|---|---|
| 1 | Customer submits APL0325 polygon (GeoJSON/KML) | Yami Gemstone Lab | IMMEDIATE |
| 2 | Deploy backend with ML model | NOVA7 | Before step 3 |
| 3 | Create user_trials table (Supabase Dashboard) | NOVA7 | Before step 3 |
| 4 | Run `/api/concession/estimate` on official polygon | NOVA7 | After step 1 |
| 5 | Execute full tile analysis (exploration_intelligence) | NOVA7 | After steps 1-3 |
| 6 | Generate priority maps (M01–M08) | NOVA7 | After step 5 |
| 7 | Prepare investor briefing package | NOVA7 | After step 6 |
| 8 | Customer activates trial and runs 3 point scans | Yami | Parallel to steps 2-3 |

---

## 6. Deliverable Package for Customer

Once full analysis is complete, the deliverable package will include:

| Deliverable | Format | Status |
|---|---|---|
| Concession-wide prospectivity map | PDF + GeoJSON | ❌ Pending polygon |
| Per-commodity score map | PDF | ❌ Pending |
| Exploration target register (ranked P1–P5 zones) | PDF + CSV | ❌ Pending |
| Infrastructure context map | PDF | ❌ Pending |
| USGS MRDS comparative context | PDF | ⚠️ Template ready |
| JORC-format preliminary statement | PDF | ⚠️ Template ready |
| NI 43-101-format preliminary statement | PDF | ⚠️ Template ready |
| GIS export (GeoTIFF + KMZ) | Zip | ❌ Pending |
| Investor summary presentation | PPTX | ❌ Pending |

---

## 7. Scientific Limitations

All results from NOVA7 for APL0325 are:
- **E0 — satellite remote sensing only**
- Not verified by field sampling, drilling, or laboratory analysis
- Not a Mineral Resource or Reserve under JORC 2012 or NI 43-101
- Not confirmed by a Qualified Person (QP)
- Subject to cloud cover, vegetation, and seasonal variation artefacts
