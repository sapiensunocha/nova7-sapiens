# Malawi Customer Requirements — APL0325

**Generated:** 2026-12-25  
**Classification:** INTERNAL — Contains sanitized references only. Full details in docs/customer-validation/malawi-apl0325/ (private, do not expose publicly).

---

## Customer Summary

| Field | Value |
|-------|-------|
| Customer | Yami Gemstone Lab & Export Incorporation |
| Licence | APL0325 |
| Location | Makanjira–Mirango, Mangochi, Malawi |
| Concession area | 258.73 km² |
| Account | Registered on app.xeltis.org |
| Status | Awaiting APL0325 official polygon from customer |

---

## Requested Commodities (15 targets)

| Commodity | XELTIS Tier | Current Status |
|-----------|-------------|----------------|
| Gold / Alluvial gold | Tier 1 | ⚠️ MCDA works; ML deployed; baseline re-run needed |
| Heavy Mineral Sands | Tier 2 | ⚠️ Terrain/drainage proxy only |
| Ilmenite | Tier 2 | ⚠️ HMS proxy |
| Magnetite | Tier 2 | ⚠️ SAR/iron-oxide proxy |
| Zircon | Tier 2 | ⚠️ HMS proxy |
| Rutile | Tier 2 | ⚠️ HMS proxy |
| Monazite | Tier 2 | ⚠️ HMS proxy |
| Diamonds / Kimberlites | Tier 3 | ✅ Geological suitability — correct tier documented |
| Ruby | Tier 4 | ✅ Contextual intelligence — correctly limited |
| Sapphire | Tier 4 | ✅ Contextual intelligence — correctly limited |
| Aquamarine | Tier 4 | ✅ Contextual intelligence — correctly limited |
| Tourmaline | Tier 4 | ✅ Contextual intelligence — correctly limited |
| Petroleum / Natural Gas | Tier 5 | ✅ Explicitly unsupported — documented |
| Deep geophysical | — | ⚠️ Typhoon IP/EM device type registered; survey pending |
| Phased exploration planning | — | ✅ 4-phase programme endpoint deployed |

---

## Acceptance Test Summary (A01–A32, as of 2026-12-17)

| Group | Tests | ✅ | ⚠️ | ❌ | 🚫 |
|-------|-------|---|---|---|---|
| Platform Access | 5 | 1 | 1 | 1 | 2 |
| Commodity Classification | 7 | 5 | 1 | 0 | 0 |
| Scientific Accuracy | 8 | 6 | 1 | 1 | 0 |
| Large Area Processing | 6 | 0 | 3 | 1 | 2 |
| Professional Deliverables | 6 | 2 | 3 | 0 | 0 |
| **TOTAL** | **32** | **14 (44%)** | **9 (28%)** | **3 (9%)** | **4 (13%)** |

Full test matrix: `docs/customer-validation/malawi-apl0325/14_acceptance_test_matrix.md`

---

## Production Readiness Score (2026-12-17)

**54/100** — Commercially ready for single-point screening. NOT ready for full enterprise product.

Full scorecard: `docs/customer-validation/malawi-apl0325/18_production_readiness_scorecard.md`

---

## Critical Blockers

| Blocker | Impact | Action Required |
|---------|--------|----------------|
| APL0325 official polygon missing | Blocks full 258.73 km² analysis (A01, A02, A26–A28) | Customer must supply GeoJSON/KML |
| user_trials Supabase table uncertain | Blocks free trial system (A04, A05, A31) | Paste 20261216_user_trials.sql into Supabase SQL Editor |
| Backend not redeployed since Dec 19 | Representatives work is live; Dec 22 android work is NOT deployed | Run ./deploy.sh backend from main (after merging feature branch) |

---

## Two Immediate Actions to Reach 68/100

1. **Merge feature/android-v3-assets → dev → main → deploy backend**  
   Commands: `git checkout main && git merge feature/android-v3-assets && ./deploy.sh backend`

2. **Apply user_trials migration in Supabase**  
   File: `supabase/migrations/20261216_user_trials.sql`  
   Action: Paste into Supabase Dashboard SQL Editor for project `weabfpujnqiefcoypybf`

---

## Confidentiality Requirements

- Do NOT expose APL0325 coordinates, concession polygon, or Yami Lab data in public documentation
- API developer docs use synthetic coordinates (9.0, -11.0 Guinea) as examples
- Customer account data is isolated in Supabase (RLS — formal audit pending)
- NDA system deployed Dec 18 — required before sensitive geological data submission

---

## Supporting Documents (private — in this repo)

- `docs/customer-validation/malawi-apl0325/01_customer_requirements.md` — full requirements
- `docs/customer-validation/malawi-apl0325/05_commodity_capability_matrix.md` — per-commodity assessment
- `docs/customer-validation/malawi-apl0325/11_gap_analysis.md` — gap analysis
- `docs/customer-validation/malawi-apl0325/13_malawi_final_results.md` — final results
- `docs/customer-validation/malawi-apl0325/18_production_readiness_scorecard.md` — full scorecard
