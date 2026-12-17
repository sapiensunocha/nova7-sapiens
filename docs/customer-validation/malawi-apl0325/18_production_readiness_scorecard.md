# Production Readiness Scorecard — Founder Briefing

**Document:** 18_production_readiness_scorecard.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17  
**Classification:** INTERNAL — FOUNDER BRIEFING

---

## 1. Executive Summary

The NOVA7/XELTIS platform is **commercially ready for single-point screening** (free trial) and **technically architectured for large concession analysis**, but **not yet deployable as a full enterprise product** due to two blocking items: ML model deployment and the user_trials Supabase table.

**Overall Readiness Score: 54/100**

Honest assessment. No inflation.

---

## 2. Dimension Scores

### D1 — Core Scan Pipeline

**Score: 7/10**

| Factor | Assessment |
|---|---|
| Single-point scan works end-to-end | ✅ |
| Spectral indices computed correctly | ✅ (G1 minor duplicate noted) |
| ML scores returned | ❌ Model not deployed |
| Malawi baseline on valid land point | ⚠️ Re-run needed |
| Water/non-land detection | ✅ (confirmed by Scan 1) |

---

### D2 — ML Model Quality

**Score: 6/10**

| Factor | Assessment |
|---|---|
| LOCBO CV ROC-AUC | ✅ 0.826 — genuine geographic holdout |
| Aspect_N inference bug | ✅ Fixed |
| TPI sign convention | ✅ Fixed |
| Model deployed to production | ❌ Local only |
| Probability calibration | ❌ Not done |
| Africa FPR characterization | ⚠️ 12 holdout negatives — insufficient |

---

### D3 — Commodity Coverage

**Score: 6/10**

| Factor | Assessment |
|---|---|
| 20-commodity registry built | ✅ |
| 5-tier classification | ✅ |
| Malawi-specific notes | ✅ |
| Gold (Tier 1) functional | ⚠️ MCDA works; ML missing |
| Gemstone Tier 4 correctly limited | ✅ |
| Petroleum Tier 5 explicit | ✅ |

---

### D4 — Large Concession Processing

**Score: 4/10**

| Factor | Assessment |
|---|---|
| Architecture designed | ✅ |
| Tiling algorithm written | ✅ |
| Merge algorithm written | ✅ |
| Endpoint registered | ✅ |
| End-to-end tested | ❌ Not tested |
| Deployed to Cloud Run | ❌ |
| APL0325 polygon available | 🚫 Blocked |

---

### D5 — Free Trial System

**Score: 3/10**

| Factor | Assessment |
|---|---|
| Trial logic written (backend) | ✅ |
| Trial status bar written (frontend) | ✅ |
| Trial status API endpoint | ✅ |
| user_trials table in Supabase | ❌ MISSING |
| End-to-end trial test | ❌ Blocked |
| Quota enforcement tested | ❌ Blocked |

---

### D6 — Professional Deliverables

**Score: 5/10**

| Factor | Assessment |
|---|---|
| JORC report template | ✅ |
| NI 43-101 report template | ✅ |
| PDF export | ✅ |
| XELTIS STANDARD 90-chapter | ✅ |
| Concession-wide maps | ❌ Not generated |
| Exploration target register | ❌ Not executed |
| GIS export (GeoTIFF) | ⚠️ Code exists; not tested on concession |

---

### D7 — Scientific Integrity

**Score: 8/10**

| Factor | Assessment |
|---|---|
| E0 classification enforced | ✅ |
| Scientific_Notes in API response | ✅ |
| Carbonate duplicate documented | ✅ |
| JORC disclaimer present | ✅ |
| NI 43-101 disclaimer present | ✅ |
| ML uncalibrated probabilities disclosed | ✅ |
| Petroleum limitation explicit | ✅ |
| Gem detection limitation explicit | ✅ |

---

### D8 — Cartographic Output

**Score: 2/10**

| Factor | Assessment |
|---|---|
| Map catalogue defined (M01–M40) | ✅ |
| Maps actually generated | ❌ 0 of 40 |
| Data available for 14/40 maps | ⚠️ |
| Interactive map in SmartGridMap | ✅ |

---

### D9 — Customer Experience

**Score: 6/10**

| Factor | Assessment |
|---|---|
| Account registered | ✅ |
| Trial status bar in UI | ⚠️ Code written; table missing |
| Commodity questions answered | ✅ |
| Concession questions answered | ✅ |
| PDF deliverable ready | ✅ |
| ProjectIntelligence UI | ❌ Not built |

---

### D10 — Platform Stability

**Score: 7/10**

| Factor | Assessment |
|---|---|
| API tests 81/81 passing | ✅ |
| Warm P95 < 60s | ✅ 32.7s |
| Cold P95 < 120s | ✅ 59.8s |
| 50 registered users | ✅ |
| No known runtime crashes | ✅ |
| New engines not yet deployed | ⚠️ |

---

### D11 — Commercial Readiness

**Score: 5/10**

| Factor | Assessment |
|---|---|
| Pricing page exists | ✅ |
| Trial-to-paid conversion path | ⚠️ /pricing linked; payment not tested |
| Customer-facing documentation | ✅ 18 docs created |
| Qualified investor disclaimer | ✅ |
| First paying customer ready to onboard | ⚠️ Yami awaiting polygon |

---

## 3. Total Score

| Dimension | Weight | Score | Weighted |
|---|---|---|---|
| D1 Core Scan Pipeline | 15% | 7 | 1.05 |
| D2 ML Model Quality | 15% | 6 | 0.90 |
| D3 Commodity Coverage | 10% | 6 | 0.60 |
| D4 Large Concession | 10% | 4 | 0.40 |
| D5 Free Trial | 8% | 3 | 0.24 |
| D6 Deliverables | 10% | 5 | 0.50 |
| D7 Scientific Integrity | 10% | 8 | 0.80 |
| D8 Cartography | 7% | 2 | 0.14 |
| D9 Customer Experience | 7% | 6 | 0.42 |
| D10 Platform Stability | 5% | 7 | 0.35 |
| D11 Commercial Readiness | 3% | 5 | 0.15 |
| **TOTAL** | **100%** | — | **54/100** |

---

## 4. The Two Things That Unlock Commercial Launch

| Item | Action | Effort | Impact |
|---|---|---|---|
| **1. Deploy backend** | `./deploy.sh backend` (after committing all changes) | 10 min | Unlocks ML scores, all new endpoints, Aspect_N fix |
| **2. Create user_trials table** | Paste SQL into Supabase Dashboard SQL Editor | 2 min | Unlocks entire free trial system |

After these two steps, the score rises to approximately **68/100** — sufficient for the first paid customer onboarding.

---

## 5. The One Thing That Unlocks APL0325 Full Analysis

| Item | Action | Effort | Impact |
|---|---|---|---|
| **APL0325 polygon** | Customer submits GeoJSON/KML | 0 min (customer action) | Unlocks D4 from 4→8, D6 from 5→7, D8 from 2→5 |

If the polygon arrives this week, the score rises to approximately **78/100**.

---

## 6. 90-Day Roadmap to 85/100

| Sprint | Focus | Target Score |
|---|---|---|
| Now (2 actions) | Deploy + Supabase table | 68/100 |
| Week 1 | APL0325 polygon + first full run | 78/100 |
| Week 2 | Priority maps M01–M08 generated | 82/100 |
| Month 1 | ProjectIntelligence UI + zone delineation | 84/100 |
| Month 2 | ASTER TIR + infrastructure distance | 85/100 |
| Month 3 | Calibrated ML probabilities + Africa FPR expansion | 87/100 |
