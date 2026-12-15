# XELTIS — Final Commercial Readiness Scorecard
**Audit Date:** 2026-12-14 | **Recalibrated:** 2026-12-14 after P2–P8 sprint

---

## Overall Score: 46 / 100 — NOT READY FOR GLOBAL LAUNCH

**Current state:** Significant commercial infrastructure delivered in P2–P8 sprint (onboarding, navigation, SEO pages, GeoAI fix, AI discoverability, accessibility basics). Score moved from 38 to 46 on honest weighted calculation. The main remaining blockers are commercial conversion (no self-serve Stripe checkout) and trust/social proof (zero customer evidence).

*The previous version of this scorecard applied a +14 subjective adjustment to arrive at 52. That adjustment has been removed. All scores below are based on observable platform state only.*

---

## Scoring by Domain

| Domain | Pre-Sprint | Post-Sprint | Weight | Old Weighted | New Weighted |
|---|---|---|---|---|---|
| Product depth & functionality | 72/100 | 77/100 | 20% | 14.40 | 15.40 |
| Commercial conversion | 15/100 | 15/100 | 20% | 3.00 | 3.00 |
| User experience | 38/100 | 48/100 | 15% | 5.70 | 7.20 |
| Navigation & discoverability | 30/100 | 45/100 | 10% | 3.00 | 4.50 |
| Technical SEO | 35/100 | 55/100 | 10% | 3.50 | 5.50 |
| Accessibility | 25/100 | 30/100 | 5% | 1.25 | 1.50 |
| Mobile & Android | 55/100 | 55/100 | 5% | 2.75 | 2.75 |
| Scientific credibility | 60/100 | 65/100 | 5% | 3.00 | 3.25 |
| AI search discoverability | 25/100 | 55/100 | 5% | 1.25 | 2.75 |
| Trust & social proof | 10/100 | 10/100 | 5% | 0.50 | 0.50 |
| **Total** | | | **100%** | **38.35** | **46.35** |

---

## Domain-by-Domain Assessment (Post-Sprint)

### 1. Product Depth & Functionality — 77/100 (+5)

**What changed:**
- GeoAI chat was silently failing on every request (SSE endpoint used with `.json()` — always threw). Fixed with `/api/ai/chat-json` JSON endpoint. GeoAI is now fully functional.
- XeltisAI route added (`/xeltis-ai`)
- GeoAI route added (`/geo-ai`)
- Both features are now discoverable, not hidden

**Remaining gaps:**
- ML model still PILOT_E0 (ROC-AUC improved from 0.490 → 0.633 via calibration sprint; extraction at ~55% completion)
- Device connectivity still skeleton (no hardware drivers)
- Underground intelligence still labelled SIMULATION_MODE=True
- Investment portal still shows hardcoded mock data
- Commodity-specific ML models still blocked (Phase 2)

---

### 2. Commercial Conversion — 15/100 (no change)

**Still critical failures:**
- Stripe frontend is completely disconnected (P6 blocked — no test keys provided)
- No self-serve checkout path
- No free tier or trial (10 free scans added to description but no paywall change)
- No social proof, testimonials, or case studies
- No sample reports available for download
- Registration still multi-field (not reduced)

**What works:**
- Pricing page exists and is well-structured
- Stripe products are set up with 12 real price IDs
- Subscription webhooks write to Supabase correctly

---

### 3. User Experience — 48/100 (+10)

**What changed:**
- Full 7-step onboarding modal implemented (Welcome → Objectives → Workspace → First Scan → Coordinates → Results → Reports)
- Account-specific onboarding state: keyed `localStorage.xeltis_onboarding_v1_${userId}` per user
- Restart Tour available in Settings — users can replay at any time
- Coordinate input Enter-to-submit (removes friction from core scan workflow)

**Remaining gaps:**
- No contextual explanations of scientific terms
- Investment page still fake data
- NI43-101 accessible only via modal — not bookmarkable
- 1,500ms loading delay still present
- Most icon-only buttons still unlabelled

---

### 4. Navigation & Discoverability — 45/100 (+15)

**What changed:**
- AppSidebar added to XeltisStandard (all 4 phases: landing, form, generating, results)
- AppSidebar added to GeoAI
- Defense / C-UAS module moved into "Security & Intelligence" group in sidebar
- GeoAI and XeltisAI are now routed and appear in sidebar

**Remaining gaps:**
- No global feature index — most of the 35 engines still hidden from new users
- No breadcrumbs anywhere
- No search functionality
- NI43-101 has no direct URL (still modal-only)
- Sidebar.jsx uses legacy .html file links bypassing React Router in some places

---

### 5. Technical SEO — 55/100 (+20)

**What changed:**
- 3 new substantive public landing pages (500–700 words each):
  - `/mineral-exploration` — targets "mineral exploration software" (SoftwareApplication JSON-LD)
  - `/jorc-reporting` — targets "JORC report generator" (FAQPage JSON-LD)
  - `/satellite-mapping` — targets "satellite mineral mapping" (TechArticle JSON-LD)
- sitemap.xml updated to include all 3 new pages
- Per-page `<title>` and `<meta description>` on all 3 new pages
- FAQPage schema (5 questions) on JORC page

**Remaining gaps:**
- SPA with no SSR/prerender — app pages still serve blank HTML to crawlers
- Same `<title>` on all app routes (dashboard, map, etc.)
- Sitemap still contains some ghost URLs
- OG image is still a logo, not a 1200×630 social card
- Only the 3 new pages + methodology are truly crawlable

---

### 6. Accessibility — 30/100 (+5)

**What changed:**
- `aria-label` on coordinate textarea: full label text explaining accepted coordinate formats
- `aria-label` on JORC close buttons
- Enter-to-submit on coordinate input (keyboard path for core action)

**Remaining gaps:**
- No `htmlFor`/`id` linkage on Login and Register form fields
- No `role="alert"` on any error message
- No skip link
- No structural landmarks (`<main>`, `<nav>`, `<header>`) on most pages
- Placeholder text contrast still fails WCAG AA
- No `prefers-reduced-motion` support
- Most icon-only buttons still have no label

---

### 7. Mobile & Android — 55/100 (no change)

No work done on Android publication, deep linking, or crash reporting.
Mobile responsiveness confirmed passing (Playwright Mobile Safari 80/80 — 4 skipped API-only tests).

---

### 8. Scientific Credibility — 65/100 (+5)

**What changed:**
- `/methodology` page is publicly accessible and confirmed crawlable
- ML ROC-AUC improved from 0.490 → 0.633 (LR model, geographic holdout) via calibration sprint
- Tropical forest false positive rate fixed; agri/urban corrections in progress

**Remaining gaps:**
- No peer-reviewed validation
- No named QP on website
- Commodity-specific models still blocked (Phase 2 — requires full extraction)
- Extraction pipeline at ~55% complete (416/758 rows as of 2026-12-14)

---

### 9. AI Search Discoverability — 55/100 (+30)

**What changed:**
- `llms.txt` created at `/llms.txt` — full platform description for LLM crawlers
- `robots.txt` updated with explicit allow policies for GPTBot, ChatGPT-User, CCBot, anthropic-ai, Claude-Web, PerplexityBot, Applebot
- `LLMs:` directive added to robots.txt pointing to `/llms.txt`
- FAQPage JSON-LD schema on JORC page (5 structured Q&A pairs)
- 3 long-form crawlable pages with geological/industry content
- Methodology page confirmed accessible

**Remaining gaps:**
- SPA app body still opaque to crawlers (no SSR)
- No blog or indexed long-form content beyond the 3 new pages
- Two different company names across domains (Xeltis International / NOVA7)
- No third-party citations or press coverage

---

### 10. Trust & Social Proof — 10/100 (no change)

**Missing (unchanged):**
- Customer testimonials (zero)
- Case studies (zero)
- Partner logos (zero)
- Press coverage (zero)
- Security certifications (zero)
- Named QP on website
- Sample reports available for download
- Pricing SLA / money-back guarantee

---

## Ready-for-Launch Checklist

### Completed in P2–P8 Sprint
- [x] Account-specific onboarding (P2)
- [x] Restart Tour in Settings (P2)
- [x] AppSidebar in XeltisStandard + GeoAI (P3)
- [x] GeoAI routing + chat fix (P3/P7)
- [x] XeltisAI routing (P3)
- [x] 3 SEO landing pages (P4)
- [x] sitemap.xml updated (P4)
- [x] llms.txt + robots.txt AI bot policies (P5)
- [x] GeoAI AI fallback functional (P7)
- [x] aria-label on coordinate input + JORC close (P8)
- [x] Enter-to-submit on coordinate textarea (P8)

### Still Required Before ANY Marketing
- [ ] Wire Pricing CTAs to Stripe checkout (P6 — blocked on test keys)
- [ ] Remove play-store-key.json from repo (security)
- [ ] Remove hardcoded access codes from SmartGridMap
- [ ] Add /ni43101 direct route
- [ ] Replace hardcoded Investment data or remove page
- [ ] Fix form accessibility (htmlFor + id on Login, Register)
- [ ] Add skip link
- [ ] Reduce registration to 5 fields

---

## Path to 80/100

| Phase | Key Actions | Estimated Score |
|---|---|---|
| Now (post P2–P8) | Delivered | **46** |
| P6 Stripe | Self-serve checkout, free tier, Stripe wiring | 46 → 58 |
| Trust sprint | Sample reports, QP named, case study #1 | 58 → 65 |
| SEO sprint | SSR/prerender or additional crawlable pages, blog post #1 | 65 → 72 |
| Accessibility sprint | Form labels, skip link, motion, contrast | 72 → 76 |
| Android | Play Store confirmation, badge on site | 76 → 79 |

---

## Summary

The P2–P8 sprint delivered +8 raw points (38.35 → 46.35). The two highest-impact remaining levers are:

1. **Commercial conversion (+12 points):** Connecting the existing Stripe backend to the frontend. The infrastructure is complete — this is a frontend wiring task.
2. **Trust & social proof (+8 points):** One published case study and one named QP/CP on the website would double this domain's score.

The underlying product is commercially differentiating. The path from 46 to 80 is entirely in the presentation and commercial layer.
