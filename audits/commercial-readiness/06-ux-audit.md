# XELTIS — User Experience Audit
**Audit Date:** 2026-12-14

---

## 1. First Impression

**What a new visitor actually sees:**
1. `app.xeltis.org` loads a full-screen black page
2. A yellow spinning ring appears
3. Text reads: **"Initialisation de Xeltis Enterprise..."** (in French)
4. After 1,500 ms, the page redirects to `/login`

**Problems:**
- No value proposition, no product screenshots, no explanation of what XELTIS is
- Loading message is in French — the platform is primarily English
- An artificial 1,500 ms delay adds latency with no benefit
- No logo during loading phase

**Impact:** A potential customer who finds XELTIS through any channel — search, social, word of mouth — immediately sees a login wall with no product context. This is the single highest-priority UX issue.

---

## 2. Registration Friction

**Current flow:** 4 sections, 12+ mandatory fields, email verification

| Field | Required | Justification |
|---|---|---|
| Full name | Yes | Reasonable |
| Email | Yes | Reasonable |
| Phone number | Yes | Unnecessarily gated at registration |
| Country | Yes | Could be deferred |
| City | Yes | Unnecessarily gated at registration |
| Date of birth | Yes | Age verification? Not explained |
| Password | Yes | Reasonable |
| Confirm password | Yes | Reasonable |
| Professional role | Yes | Could be collected after first scan |
| Organisation name | Conditional | Reasonable |
| Organisation type | Conditional | Reasonable |
| Activity description | Conditional | Excessive at registration |
| 3 consent checkboxes | Yes | Reasonable (GDPR) |

**Recommended:** Reduce to: email, password, full name, role (dropdown) + 1 consent checkbox. Collect enrichment data progressively after first value is delivered.

**Industry benchmark:** Mineral AI platforms like GoldSpot and typical SaaS tools require 3–5 fields at registration. XELTIS requires 10–13.

---

## 3. Core Analysis Workflow (SmartGridMap)

**What works well:**
- Interactive Leaflet map with satellite base layer
- Coordinate input for precise location
- Polygon drawing with area calculation
- Mineral selector dropdown
- Real scan results returned in ~30-90s
- Scan history with result drawer
- PDF export via html2canvas + jsPDF

**What is confusing:**
- No onboarding overlay or first-run tutorial
- 3,006-line single-file component — the UI complexity reflects the code complexity
- 20+ toolbar buttons, most with icons only and no labels
- Scan result uses technical terminology without explanations:
  - "Iron Oxide Index: 1.74" — what is a good value?
  - "Confidence: 67%" — confidence in what, exactly?
  - "PILOT_E0" — meaningless to non-technical users
- NI 43-101 is accessible only via scan history drawer modal — not discoverable
- No "what can I do with these results?" guidance

---

## 4. Scientific Terminology Transparency

**Problem:** The platform uses high levels of scientific jargon with no explanations:

| Term | Shown to user? | Explained? |
|---|---|---|
| Iron Oxide Index | Yes | No |
| Hydroxyl Index | Yes | No |
| Silica Index | Yes | No |
| SAR Structure Index | Yes | No |
| LOCO-CV | In reports | No |
| PILOT_E0 | In ML output | No |
| ROC-AUC | In reports | No |
| TWI | In reports | No |
| Brier Score | In calibration context | No |
| JORC Table 1 | In JORC report | No |
| Inferred/Indicated/Measured | In resources | No |

**Recommendation:** Add tooltip or info icon (?) next to every scientific term that links to a 1–2 sentence explanation. This is achievable without redesigning any page.

---

## 5. Navigation Usability

**Problems identified:**

1. **No global feature index.** After logging in, users see the map. The other 38 engines are not presented anywhere. Users must know the URL.
2. **Sidebar links to .html files** in Sidebar.jsx — legacy paths that bypass React Router and may 404.
3. **No breadcrumbs.** Users on `/jorc` have no visual indication they are inside the NOVA7 application.
4. **No back navigation.** Most pages have no "← Back" link. Browser back button works but is the only way.
5. **Mixed navigation patterns.** Some pages use the sidebar, others use their own nav, others use the top bar.
6. **XeltisAI and GeoAI are hidden.** Two complete features are unreachable from any page.

---

## 6. Information Architecture Issues

**Structural confusion:**

| Issue | Impact |
|---|---|
| /investment shows hardcoded demo data | High — destroys trust when discovered |
| /twin defaults to demo scene (isDemo=true) | Medium — demo vs real is unclear |
| /map has hardcoded legacy access codes in JS bundle | Critical — security + inconsistent bypass |
| NI43101 has no route — hidden in modal | High — users can't share NI43-101 URL |
| /pricing page CTAs are dead buttons | Critical — conversion completely broken |
| App init shows French text | Medium — language confusion |

---

## 7. Positive UX Elements

| Feature | Assessment |
|---|---|
| Field Intelligence workflow | Well-designed: GPS auto-fill, online/offline detection, observation types |
| Evidence Chain viewer | Clear: hash display, verification status, CSV export |
| Deals RFQ form | Complete: 24 minerals, incoterms, budget fields, 11-status state machine |
| JORC/NI43101 PDF export | Functional: html2canvas + jsPDF with chart capture |
| Marketplace skeleton loaders | Well-implemented loading states |
| Training LMS | Comprehensive: bookmarks, badges, discussions, certificates |
| Dashboard scan history | Functional: timeline, detail drawer, stat cards |

---

## 8. Progressive Disclosure Assessment

The platform is extremely capable but presents maximum complexity immediately. Progressive disclosure — showing only what a user needs at each stage — could dramatically simplify the experience without removing advanced features.

**Proposed disclosure levels:**

| Level | User type | Features shown |
|---|---|---|
| L1 (First scan) | Anyone | Map, mineral select, scan, download result |
| L2 (Explorer) | Geologist | + JORC/NI43101, polygon scan, ML score |
| L3 (Advanced) | Professional | + All 39 engines, field tools, evidence chain |
| L4 (Enterprise) | Teams | + Admin, multi-user, API access, white-label |

Currently everything is at L3/L4 complexity for all users simultaneously.

---

## 9. Mobile UX Assessment

Based on available mobile screenshots (home, map, pricing):

- Mobile home: Loads the login redirect screen — no mobile landing page
- Mobile map: Leaflet map renders but toolbar layout on mobile is unverified
- Mobile pricing: Static content renders acceptably

**Unverified on mobile:** JORC report generation, NI43-101, Evidence Chain, Digital Twin (Three.js), PDF export, Field Intelligence, all analysis panels.

---

## 10. Performance UX

| Metric | Status | Impact |
|---|---|---|
| Cold scan time (clean) | ~60-90s | Users need a progress indicator explaining what's happening |
| Warm scan time | ~25-35s | Acceptable with progress indicator |
| App init delay | 1.5s artificial | Remove: provides no value |
| Three.js global load | ~600KB | Loads even on pages that don't use it |
| Chart.js double load | ~350KB duplicate | Wasteful |

**Recommendation:** Add a scan progress panel showing: "Querying satellite data... Running spectral analysis... Generating AI narrative..." This turns a confusing wait into an informative experience.

---

## 11. Trust and Credibility Gaps

| Element | Present | Notes |
|---|---|---|
| Named QP / Competent Person | ❌ | Named internally but not on website |
| Scientific methodology documentation | ❌ | Not publicly accessible |
| Peer review or academic citation | ❌ | Not found |
| Customer testimonials | ❌ | Not found |
| Case studies | ❌ | Not found |
| Partner logos | ❌ | Not found |
| Security certifications | ❌ | Not found |
| Data privacy assurance | Partial | Privacy policy page exists |
| "As seen in" press | ❌ | Not found |
| Sample reports for download | ❌ | Not found |

**Highest value add:** A downloadable sample JORC PDF and a named QP on the website would significantly increase perceived credibility with professional mining audiences.

---

## 12. UX Priority Summary

| Priority | Issue | Effort | Impact |
|---|---|---|---|
| P0 | Replace Home.jsx redirect with a real marketing landing page | Medium | Very High |
| P0 | Wire Pricing page CTAs to Stripe checkout | Low | Very High |
| P0 | Remove hardcoded access codes from SmartGridMap | Low | Critical (security) |
| P1 | Add onboarding overlay for first-time users | Medium | High |
| P1 | Add tooltips/glossary for all scientific terms | Medium | High |
| P1 | Add XeltisAI and GeoAI routes to App.jsx | Low | High |
| P1 | Add /ni43101 as a standalone route | Low | Medium |
| P1 | Reduce registration form to 5 fields | Low | High |
| P1 | Remove artificial 1,500ms delay in Home.jsx | Low | Low-Medium |
| P1 | Change loading message to English | Low | Low |
| P1 | Build a feature index / "What can I do?" page | Medium | High |
| P2 | Add scan progress indicator | Low | High |
| P2 | Replace hardcoded /investment data with real Supabase data | High | High |
| P2 | Add sample report PDF to public site | Low | Medium |
| P2 | Add tooltip icons to all scientific indicator terms | Low | High |
| P3 | Implement progressive disclosure (L1/L2/L3) | High | High |
