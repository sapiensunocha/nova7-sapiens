# XELTIS — Customer Journey Maps
**Audit Date:** 2026-12-14 | **16 Customer Categories**

---

## Journey Measurement Key
- **Steps:** Number of distinct pages/actions
- **Clicks:** Approximate mouse/tap interactions
- **Blockers:** Issues that prevent or impede journey completion
- Status: ✅ Works | ⚠️ Friction | ❌ Broken/Missing

---

## Category 1: First-Time Visitor

**Discovery:** Google search → app.xeltis.org (or xeltis.org)

| Step | Action | Status | Issue |
|---|---|---|---|
| 1 | Lands on app.xeltis.org | ⚠️ | Sees spinner for 1.5s, then /login |
| 2 | Sees login page — no product context | ❌ | No value proposition visible |
| 3 | Clicks "Register" | ✅ | Link present |
| 4 | Fills 12+ mandatory fields across 4 sections | ⚠️ | Excessive friction |
| 5 | Verifies email | ⚠️ | Adds extra step |
| 6 | Logs in → sees map | ✅ | Map loads |
| 7 | Confused about what to do | ❌ | No onboarding |

**Total steps to first value: 7** | **Total clicks: ~15**
**Key blocker:** No public landing page; visitor must register before seeing any product value.
**Recommendation:** Create a public homepage with value proposition, demo video, and "Try a free scan" CTA.

---

## Category 2: Beginner Without Geological Knowledge

**Discovery:** Internet search → "how to find minerals with satellite"

| Step | Action | Status | Issue |
|---|---|---|---|
| 1–6 | Same as Category 1 registration flow | ⚠️ | Same friction |
| 7 | Lands on /map | ✅ | Map visible |
| 8 | Clicks a point on the map | ⚠️ | No instruction on what to do |
| 9 | Selects mineral type | ✅ | Dropdown available |
| 10 | Triggers scan | ✅ | Scan runs |
| 11 | Receives "Iron Oxide Index: 1.74" | ❌ | No explanation of what this means |
| 12 | Looks for help | ❌ | No contextual help, no tooltip |
| 13 | Attempts JORC report | ❌ | No context on what JORC is |

**Key blockage:** Scientific output is completely unexplained. No glossary, no "What does this mean?" link, no guided interpretation. A beginner cannot extract value from results.

---

## Category 3: Exploration Geologist

**Profile:** Professional with geological background, evaluating platform for prospect screening.

| Step | Action | Status |
|---|---|---|
| 1 | Visits xeltis.org, reads NOVA7 page | ✅ |
| 2 | Navigates to app.xeltis.org | ✅ |
| 3 | Registers, verifies | ⚠️ (heavy form) |
| 4 | Opens /map, draws polygon over prospect area | ✅ |
| 5 | Reviews spectral indices (Iron, Silica, Hydroxyl) | ✅ |
| 6 | Requests JORC report | ✅ |
| 7 | Reviews JORC output — 23-section AI-generated report | ✅ |
| 8 | Notes "PILOT_E0" ML evidence class — understands limitation | ✅ |
| 9 | Looks for field data input / drill results | ⚠️ |
| 10 | Finds /field (but only by typing URL) | ❌ No navigation link |
| 11 | Looks for commodity-specific model | ❌ Not available (P5 blocked) |

**Strong points:** JORC/NI43-101 output quality, spectral index depth, LOCO-CV ML scores.
**Gaps:** Navigation to field tools, no commodity-specific models, no lithological maps.

---

## Category 4: Geophysicist

| Step | Status | Notes |
|---|---|---|
| Registration | ⚠️ | Same friction |
| Access /devices (IoT adapters) | ❌ | URL not in sidebar — must know URL |
| Connect magnetometer/GPR | ❌ | xeltis_connect.py is SKELETON only |
| Magnetic anomaly data | ❌ | IGRF-13 gives core field only; crustal anomalies not available |
| Import GIS shapefile | ⚠️ | /shp upload engine exists but not in navigation |

**Conclusion:** Geophysicist workflow is poorly supported. Device connectivity is a skeleton; magnetic anomaly data is limited to IGRF.

---

## Category 5: Mining Company

**Profile:** Established producer evaluating satellite monitoring for active mine.

| Step | Action | Status |
|---|---|---|
| 1 | Evaluates xeltis.org corporate site | ✅ |
| 2 | Looks for enterprise pricing | ⚠️ "Contact Sales" = mailto |
| 3 | Registers | ⚠️ Same individual registration — no enterprise onboarding |
| 4 | Looks for stockpile monitoring | ❌ /stockpile URL not surfaced |
| 5 | Looks for operations management | ❌ /operations hidden |
| 6 | Looks for digital twin | ⚠️ /twin accessible but demo default |
| 7 | Looks for multi-user / team access | ❌ Not found |
| 8 | Looks for white-label API | ❌ XeltisAPI.jsx exists but no API docs page |

**Key gap:** No enterprise-specific onboarding or account structure. Single-user registration form does not accommodate team accounts.

---

## Category 6: Exploration Company (Junior Miner)

**Profile:** Junior miner evaluating satellite targeting before field campaign.

| Step | Action | Status |
|---|---|---|
| 1 | Evaluates pricing page | ✅ |
| 2 | Sees Junior Miner at $499/mo — "unlimited scans" | ✅ |
| 3 | Clicks "Subscribe" | ❌ Dead button — no checkout |
| 4 | Emails sapiens@xeltis.org to subscribe | ❌ Conversion breaks |
| 5 | Runs polygon scans over license area | ✅ (after manual subscription) |
| 6 | Generates JORC report | ✅ |
| 7 | Downloads PDF | ✅ |
| 8 | Needs NI 43-101 | ⚠️ Only via /map modal — no /ni43101 URL |

**Critical break:** Subscription checkout is broken. Junior Miner target customer cannot self-serve.

---

## Category 7: Mineral Concession Owner

**Profile:** Owns exploration licence, needs initial screening report for investors.

| Step | Action | Status |
|---|---|---|
| 1 | Finds XELTIS via "mineral exploration report Africa" search | ⚠️ SEO gaps |
| 2 | Visits app.xeltis.org | ❌ Sees login, not product |
| 3 | Registers | ⚠️ 12+ fields |
| 4 | Runs JORC scan on concession | ✅ |
| 5 | Receives PDF report to show investors | ✅ |
| 6 | Looks for Ground Truth field program | ✅ Pricing page |
| 7 | Clicks "Request Program" | ⚠️ Opens mailto — no form |

**Positive:** Core use case (scan → PDF report) works end-to-end.

---

## Category 8: Mining Investor

**Profile:** Investment fund evaluating mineral assets.

| Step | Action | Status |
|---|---|---|
| 1 | Visits xeltis.org, reviews corporate profile | ✅ |
| 2 | Navigates to /pitch-deck | ✅ 20-slide deck accessible |
| 3 | Registers for platform | ⚠️ |
| 4 | Navigates to /investment portal | ❌ Fully hardcoded/simulated data |
| 5 | Looks for verified deal flow | ❌ Investment.jsx is mock data |
| 6 | Looks for ML prospectivity of target | ✅ Via /map |
| 7 | Needs MRE (resource estimate) | ⚠️ AI-generated, not QP-verified |

**Critical:** /investment page is entirely simulated. Investor seeing "Annual Return: 18.4%" on hardcoded cards will lose trust when they realise it's placeholder data.

---

## Category 9: Government Institution / Regulator

**Profile:** Mining ministry evaluating national mineral resource database.

| Step | Action | Status |
|---|---|---|
| 1 | Contacts via sapiens@xeltis.org | ✅ |
| 2 | Receives demo | — |
| 3 | Needs national-scale coverage | ⚠️ 758-location MRDS database, not full national |
| 4 | Looks for cadastre integration | ⚠️ /api/cadastre exists, not surfaced |
| 5 | Multi-user institutional access | ❌ Not available |

---

## Category 10: University / Researcher

| Step | Action | Status |
|---|---|---|
| 1 | Finds XELTIS via "AI mineral exploration research" | ⚠️ SEO gaps |
| 2 | Looks for academic pricing | ❌ No academic tier |
| 3 | Looks for data export / API access | ⚠️ Enterprise plan only (contact) |
| 4 | Needs LOCO-CV methodology documentation | ❌ Not publicly accessible |
| 5 | Needs scientific references for the ML model | ⚠️ Available in reports but not on website |

---

## Category 11: Field Technician

| Step | Action | Status |
|---|---|---|
| 1 | Opens app on mobile | ⚠️ Web app, not guaranteed mobile-optimised |
| 2 | Navigates to /field | ❌ Not in sidebar — URL only |
| 3 | Records GPS observation | ✅ Real geolocation API |
| 4 | Uploads photo | ✅ Photo upload available |
| 5 | Goes offline | ✅ Offline state detected |
| 6 | Syncs on reconnect | ✅ Sync mechanism present |
| 7 | Checks Android app | ✅ AnalyzeScreen + MapScreen |

**Positive:** Field workflow is one of the better-implemented areas.

---

## Category 12: Laboratory

| Step | Action | Status |
|---|---|---|
| 1 | Accesses /devices | ❌ URL not in navigation |
| 2 | Uploads lab assay file | ✅ Lab file upload in DeviceDashboard |
| 3 | QA/QC validation | ✅ Validation on upload |
| 4 | Connects XRF spectrometer | ❌ SKELETON — no hardware drivers |
| 5 | Connects LIMS system | ❌ Not found |

---

## Category 13: Environmental Specialist

| Step | Action | Status |
|---|---|---|
| 1 | Accesses carbon/ESG tools | ⚠️ /carbon via URL |
| 2 | Runs property intelligence scan | ✅ |
| 3 | Reviews ESG guardian report | ⚠️ /api/guardian accessible |
| 4 | WORLDCOVER_URBAN interference flags | ✅ In scan output |
| 5 | Looks for protected area check | ✅ WDPA layer in /api/analyze |

---

## Category 14: Responsible Mining Professional

| Step | Action | Status |
|---|---|---|
| 1 | Accesses /chain (evidence chain) | ✅ Functional SHA-256 ledger |
| 2 | Accesses /api/trace (traceability) | ⚠️ No UI page for traceability |
| 3 | Accesses CAHRA conflict mineral check | ✅ In guardian/analyze output |
| 4 | ESG scoring (25 categories) | ✅ via /api/guardian |
| 5 | Looks for Kimberley Process / 3TG compliance | ⚠️ Referenced in guardian but no dedicated UI |

---

## Category 15: Artisanal / Small-Scale Miner (ASM)

| Step | Action | Status |
|---|---|---|
| 1 | Finds XELTIS on mobile | ⚠️ |
| 2 | Reads pricing — $65/mo minimum | ❌ Pricing too high for ASM |
| 3 | Needs Swahili / French interface | ❌ French partial; Swahili absent |
| 4 | Low-bandwidth connectivity | ⚠️ SPA loads ~2MB JS |
| 5 | Runs basic scan | ⚠️ Needs account |
| 6 | Understands spectral output | ❌ No simplified output mode |

**Conclusion:** ASM operators are not served by the current product. Pricing, language, bandwidth, and interface complexity are all blockers.

---

## Category 16: Enterprise Administrator

| Step | Action | Status |
|---|---|---|
| 1 | Signs up for Enterprise plan | ❌ No self-serve enterprise signup |
| 2 | Contacts sales via mailto | ⚠️ |
| 3 | Needs to manage team users | ❌ No admin panel found |
| 4 | Needs usage reports / billing | ❌ No admin billing dashboard |
| 5 | Needs white-label configuration | ❌ Not available in UI |
| 6 | Needs SLA documentation | ❌ Not found |
| 7 | Needs API key management | ❌ XeltisAPI.jsx exists but no key management UI |

---

## Journey Summary Matrix

| Category | Steps to Value | Checkout | Onboarding | Navigation |
|---|---|---|---|---|
| First-time visitor | 7 | ❌ | ❌ | ❌ |
| Beginner | 11 | ❌ | ❌ | ❌ |
| Exploration geologist | 7 | ❌ | ⚠️ | ⚠️ |
| Geophysicist | 8 | ❌ | ❌ | ❌ |
| Mining company | 8 | ❌ | ❌ | ❌ |
| Junior miner | 8 | ❌ | ⚠️ | ⚠️ |
| Concession owner | 7 | ❌ | ⚠️ | ⚠️ |
| Investor | 6 | ❌ | ❌ | ❌ |
| Government | 5 | N/A | ❌ | ❌ |
| University | 6 | ❌ | ❌ | ❌ |
| Field technician | 5 | ✅* | ⚠️ | ⚠️ |
| Laboratory | 6 | ❌ | ❌ | ❌ |
| Environmental | 7 | ❌ | ⚠️ | ⚠️ |
| Responsible mining | 7 | ❌ | ⚠️ | ⚠️ |
| ASM | 8 | ❌ | ❌ | ❌ |
| Enterprise admin | 8 | ❌ | ❌ | ❌ |

*Field technician has a working workflow but checkout for subscription is still broken.

**Universal gaps:** Self-serve checkout (all), onboarding guidance (most), navigation to specialist engines (most), contextual scientific explanations (all).
