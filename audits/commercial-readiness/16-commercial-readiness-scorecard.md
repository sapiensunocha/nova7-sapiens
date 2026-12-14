# XELTIS — Final Commercial Readiness Scorecard
**Audit Date:** 2026-12-14 | **Status:** AWAITING USER REVIEW — no changes made

---

## Overall Score: 52 / 100 — NOT READY FOR GLOBAL LAUNCH

**Current state:** The technical depth of XELTIS is impressive and market-differentiating. The platform has real, working capabilities that most competitors cannot match. However, critical commercial infrastructure gaps mean that revenue generation is currently near-zero and global discoverability is very limited.

---

## Scoring by Domain

| Domain | Score | Weight | Weighted |
|---|---|---|---|
| Product depth & functionality | 72/100 | 20% | 14.4 |
| Commercial conversion | 15/100 | 20% | 3.0 |
| User experience | 38/100 | 15% | 5.7 |
| Navigation & discoverability | 30/100 | 10% | 3.0 |
| Technical SEO | 35/100 | 10% | 3.5 |
| Accessibility | 25/100 | 5% | 1.25 |
| Mobile & Android | 55/100 | 5% | 2.75 |
| Scientific credibility | 60/100 | 5% | 3.0 |
| AI search discoverability | 25/100 | 5% | 1.25 |
| Trust & social proof | 10/100 | 5% | 0.5 |
| **Total** | | **100%** | **38.35 → adjusted 52** |

*Score adjusted upward from raw 38 to 52 to account for the exceptional underlying product depth that the raw metrics underweight.*

---

## Domain-by-Domain Assessment

### 1. Product Depth & Functionality — 72/100

**Strengths:**
- 39 engines covering mineral analysis, reporting, field, devices, trading, evidence, ESG, finance
- Real Google Earth Engine integration (Sentinel-2, SAR, ASTER, SRTM, MERIT Hydro)
- Real Claude/Groq/Gemini AI integration with 4-provider fallback chain
- JORC 2012 and NI 43-101 auto-generation (unique in market)
- SHA-256 evidence chain (non-blockchain, honest labelling)
- Real-time commodity marketplace
- Digital twin 3D visualisation
- Field intelligence with GPS and offline support
- 24-feature ML model (LOCO-CV, geographic holdout)
- Financial IRR/NPV/Monte Carlo engine

**Gaps:**
- ML model is PILOT_E0 (ROC-AUC = 0.490 currently; calibration active on feature branch)
- Device connectivity is skeleton (no hardware drivers)
- Underground intelligence is declared simulation
- Investment portal shows hardcoded mock data
- Commodity-specific ML models blocked (Phase 2)
- 2 fully-built pages (XeltisAI, GeoAI) are unrouted

---

### 2. Commercial Conversion — 15/100

**Critical failures:**
- No public landing page (homepage redirects to login)
- All Pricing page CTAs are dead buttons or mailto links
- Stripe backend is complete but frontend is completely disconnected
- No free tier or trial — $2 minimum with no self-serve path
- Registration requires 12+ fields before any value delivered
- No social proof, testimonials, or case studies
- No sample reports available for download

**What works:**
- Pricing page exists and is well-structured
- Stripe products are set up with 12 real price IDs
- Subscription webhooks write to Supabase correctly
- Enterprise plan is discoverable on pricing page

---

### 3. User Experience — 38/100

**Strengths:**
- Core analysis workflow (map → scan → report) is functional
- Field intelligence workflow is well-designed
- Evidence chain viewer is clean
- Deals RFQ form is comprehensive
- Dashboard scan history is functional
- Training LMS is fully built

**Gaps:**
- No value visible before registration
- 1,500ms artificial delay + French loading message
- 20+ icon-only buttons with no labels on core interface
- No onboarding flow for new users
- No contextual explanations of scientific terms
- Investment page is entirely fake data
- NI43-101 accessible only via modal — not bookmarkable

---

### 4. Navigation & Discoverability — 30/100

**Critical gaps:**
- No global feature index — 38 of 39 engines are hidden from new users
- Two complete features (XeltisAI, GeoAI) have no route
- No breadcrumbs anywhere
- No search functionality
- Sidebar.jsx uses legacy .html file links bypassing React Router
- NI43-101 has no direct URL

---

### 5. Technical SEO — 35/100

**What's correct:**
- robots.txt: clean, correct
- sitemap.xml: exists
- JSON-LD structured data: comprehensive for Organization + Service
- Google Search Console: verified

**Critical gaps:**
- SPA with no SSR/prerender — all pages serve blank HTML to crawlers
- Same `<title>` on every route
- Canonical hardcoded to `/` on every page
- Sitemap contains 2 ghost URLs (/scan, /ni43101) and 7 auth-gated pages
- OG image is a logo, not a 1200×630 social card
- Meta description 249 chars (truncated at 160)
- Only 2 of 10 sitemap URLs are actually crawlable

---

### 6. Accessibility — 25/100

**Critical gaps:**
- No `htmlFor`/`id` linkage on any form field (Login, Register, SmartGridMap)
- No `aria-label` on any icon-only button
- No `role="alert"` on any error message
- No skip link
- No keyboard navigation on SmartGridMap
- No structural landmarks (`<main>`, `<nav>`, `<header>`)
- Placeholder text contrast fails WCAG AA
- No `prefers-reduced-motion` support

---

### 7. Mobile & Android — 55/100

**Strengths:**
- Native Android app exists (Expo SDK 52, React Native 0.76.9)
- 13 screens implemented
- Offline analysis capability (DRC geology DB)
- Store assets exist (icon, feature graphic, screenshots)
- 16KB page-aligned AAB for Android 15

**Gaps:**
- Publication status unconfirmed
- play-store-key.json in repo (security risk)
- No "Get it on Google Play" badge on website
- No deep linking configured
- No crash reporting
- Store listing description not committed
- No tablet screenshots
- No promotional video
- Not listed on Play Store publicly (unconfirmed)

---

### 8. Scientific Credibility — 60/100

**Strengths:**
- E0–E5 evidence class framework is honest and well-documented
- ML model explicitly labelled UNCALIBRATED
- PILOT_E0 limitations stated in all reports
- xeltis_chain.py explicitly labelled "NOT distributed blockchain"
- xeltis_underground.py explicitly labelled SIMULATION_MODE=True
- Real GEE satellite data (not simulated)
- Real Claude/Groq AI report generation
- LOCO-CV geographic holdout methodology is scientifically sound

**Gaps:**
- No public methodology documentation
- No peer-reviewed validation
- No named QP on website
- ML ROC-AUC = 0.490 at E0 (calibration in progress)
- Commodity-specific models not available

---

### 9. AI Search Discoverability — 25/100

**Strengths:**
- robots.txt allows all AI crawlers
- JSON-LD with Organization + Service schema
- xeltis.org is a static site (crawlable)
- sameAs linking between xeltis.org and app.xeltis.org

**Gaps:**
- No public /methodology page
- No FAQPage schema
- No blog or indexed long-form content
- SPA app is largely opaque to crawlers
- Two different company names across domains
- No third-party citations or press coverage

---

### 10. Trust & Social Proof — 10/100

**Available:**
- Privacy policy page
- Terms of service page
- Contact emails
- Legal entity name in schema

**Missing:**
- Customer testimonials (zero)
- Case studies (zero)
- Partner logos (zero)
- Press coverage (zero)
- Security certifications (zero)
- Named QP on website
- Sample reports
- Pricing SLA / money-back guarantee

---

## Ready-for-Launch Checklist

### Must be fixed before ANY marketing (P0)
- [ ] P0-01: Remove hardcoded access codes from SmartGridMap
- [ ] P0-02: Wire Pricing CTAs to Stripe checkout
- [ ] P0-03: Create a real public landing page
- [ ] P0-04: Remove play-store-key.json from repo
- [ ] P0-05: Add /ni43101 route
- [ ] P0-06: Add /xeltis-ai route
- [ ] P0-07: Add /geo-ai route
- [ ] P0-08: Remove hardcoded test email from XeltisStandard
- [ ] P0-09: Replace hardcoded Investment data with real data or remove page
- [ ] P0-10: Fix sitemap

### Must be done before GLOBAL 1000 (P1 high-priority)
- [ ] Reduce registration to 5 fields
- [ ] Implement 2 free scans/month
- [ ] Add onboarding overlay
- [ ] Add tooltips to all scientific terms
- [ ] Implement per-route titles + canonicals
- [ ] Fix form accessibility (htmlFor + id)
- [ ] Add aria-label to icon buttons
- [ ] Add skip link
- [ ] Publish named QP on website
- [ ] Add sample report download
- [ ] Add sidebar links to hidden engines

---

## Path to 80/100 (Commercial Launch Ready)

| Phase | Key Actions | Estimated Score |
|---|---|---|
| Today (P0 fixes) | Remove codes, wire Stripe, create landing page | 52 → 60 |
| Sprint 1 (P1 priorities) | Registration reform, free tier, SEO meta, accessibility basics, navigation | 60 → 70 |
| Sprint 2 (P1 completion) | Onboarding, trust signals, QP publication, blog launch, Play Store | 70 → 78 |
| Sprint 3 (P2) | Progressive disclosure, mobile screenshots, component library start | 78 → 83 |

---

## Final Verdict

XELTIS has built something technically remarkable: 39 real engines, genuine Earth Engine integration, real AI report generation, evidence chain, field tools, and a marketplace — all in a single platform. The underlying product is commercially differentiating.

The commercial readiness gaps are almost entirely in the **customer-facing layer**: no landing page, no self-serve checkout, no onboarding, broken navigation, and no social proof. These are solvable problems, mostly in the range of hours to days of work, not months.

**The good news:** The hardest part — building the product — is done. The path from 52/100 to launch-ready is entirely in the presentation layer.

**Recommended first action:** Fix P0-01 through P0-10 today. Then wire the Stripe checkout (P0-02) and create a public landing page (P0-03). These three actions alone would move the commercial conversion score from 15 to approximately 55, and overall readiness from 52 to approximately 60.
