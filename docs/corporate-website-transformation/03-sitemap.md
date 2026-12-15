# 03 — Public Website Sitemap

**Date:** 2026-12-15
**Status:** Phase 1 implementation

## Implemented routes

### Corporate homepage
- `/` — Enterprise homepage (13 sections)

### Product pages
- `/nova7` — NOVA7 platform overview ✓ NEW
- `/nova7/assessment` → resolves to Nova7Page (stub)
- `/nova7/enterprise` → resolves to Nova7Page (stub)
- `/products` → resolves to Nova7Page

### Enterprise pages
- `/about` — About XELTIS ✓ NEW
- `/demo` — Request a Demonstration ✓ NEW
- `/contact` → resolves to DemoPage
- `/contact-sales` → resolves to DemoPage

### SEO / Capability pages (pre-existing, preserved)
- `/mineral-exploration` — Mineral exploration (redesigned)
- `/jorc-reporting` — JORC reporting support (redesigned)
- `/satellite-mapping` — Satellite mapping (redesigned)
- `/methodology` — Scientific methodology (pre-existing)
- `/xeltis-standard` — XELTIS STANDARD (authenticated)
- `/pricing` — Pricing and plans

### Stub routes (resolve to nearest implemented page)
- `/industries/*` → MineralExploration
- `/capabilities/*` → MineralExploration
- `/insights` → Methodology
- `/research` → Methodology
- `/events` → AboutPage
- `/news` → AboutPage
- `/careers` → AboutPage
- `/docs` → Methodology
- `/faq` → Methodology
- `/support` → DemoPage
- `/services/*` → DemoPage

### Legal (pre-existing)
- `/privacy-policy`
- `/terms-of-service`
- `/user-data-deletion`

## Phase 2 required pages

Priority order:
1. `/industries/mining` — dedicated mining industry page
2. `/industries/investment` — dedicated investment page
3. `/insights` — editorial hub
4. `/events` — events hub with 2027-28 US strategy content
5. `/about/research` — research and innovation
6. `/about/responsibility` — responsible development
