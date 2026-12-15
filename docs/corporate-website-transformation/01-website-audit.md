# 01 — Existing Website Audit

**Date:** 2026-12-15
**Branch:** feature/xeltis-enterprise-website

## Baseline State

### Critical deficiencies identified

| Issue | Severity | Location |
|-------|----------|----------|
| Excessively narrow content containers (~55–65% viewport) | Critical | All sections |
| No meaningful photographic imagery | Critical | Homepage, SEO pages |
| All sections dark-background, monotonous | High | Entire site |
| Corporate positioning: "Screen Any Mineral Prospect in 60 Seconds" | High | Hero |
| Homepage promotes $2 pricing, PILOT_E0, ROC-AUC metrics | High | Hero, Features |
| Navigation limited to 6 items, no mega menus | High | LandingPage nav |
| Footer minimal — no product/industry/company directory | High | Footer |
| XELTIS positioned as satellite scanning tool not corporate entity | High | Throughout |
| Technical claims on homepage (SHA-256, spectral indices) | Medium | Features section |
| Gold divider under every heading — repetitive | Medium | Throughout |

### Existing public routes preserved

```
/                    → LandingPage (now enterprise homepage)
/mineral-exploration → MineralExploration (SEO page)
/jorc-reporting      → JORCReporting (SEO page)
/satellite-mapping   → SatelliteMapping (SEO page)
/methodology         → Methodology
/pricing             → Pricing
/marketplace         → Marketplace (public browse)
/privacy-policy      → PrivacyPolicy
/terms-of-service    → TermsOfService
/user-data-deletion  → UserDataDeletion
/pitch-deck          → PitchDeck
```

### Design token audit

```css
nova7-navy:    #060D1A  ✓ preserved
nova7-gold:    #F5C842  ✓ preserved
nova7-teal:    #00E6B4  ✓ preserved
nova7-blue:    #3A7BD5  ✓ preserved
nova7-offwhite:#E8EAF6  ✓ preserved
```

### Existing assets

- `/xeltis-logo.png` — logo (light on dark)
- `/deck-assets/img_01.png` through `img_17.*` — pitch deck images
- `/sitemap.xml`, `/robots.txt`, `/llms.txt` — SEO infrastructure
- `/google1c32fa03052a8322.html` — Google verification

### Protected systems — no changes made

- Scientific models and calibration pipeline
- Supabase auth and database schema
- All authenticated NOVA7 app routes (/map, /jorc, /xeltis-standard, etc.)
- Backend API (app.py)
- Stripe entitlements
- Playwright test suite (80 passed / 4 skipped)
