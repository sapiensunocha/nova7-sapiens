# XELTIS — Prioritised Improvement Backlog
**Audit Date:** 2026-12-14
**Classification:** P0=Critical launch blocker | P1=Important before GLOBAL 1000 | P2=Post-launch | P3=Long-term

---

## P0 — Critical Launch Blockers (Fix before any marketing)

| ID | Issue | Location | Severity | Effort | Customer Impact |
|---|---|---|---|---|---|
| P0-01 | **Hardcoded legacy access codes in production JS bundle** | SmartGridMap.jsx line 49: `['XELTIS-ADMIN-2024', 'VIP-SAPIENS-X7', …]` | CRITICAL SECURITY | 15 min | All users — security breach |
| P0-02 | **Pricing page CTA buttons are dead** — no checkout | Pricing.jsx | CRITICAL COMMERCIAL | 2–4 hrs | All paying customers |
| P0-03 | **No public landing page** — Home.jsx redirects to login | App.jsx, Home.jsx | CRITICAL CONVERSION | 2–3 days | All new visitors |
| P0-04 | **play-store-key.json committed to repo** | nova7-android/play-store-key.json | CRITICAL SECURITY | 15 min | GCP/Play Store account |
| P0-05 | **NI43101 has no standalone route** — modal-only | App.jsx | HIGH | 30 min | All NI43-101 users |
| P0-06 | **XeltisAI is fully built but unreachable** — no route | App.jsx | HIGH | 15 min | All AI assistant users |
| P0-07 | **GeoAI is fully built but unreachable** — no route | App.jsx | HIGH | 15 min | All geo-AI users |
| P0-08 | **`email: 'test@xeltis.org'` hardcoded default** in XELTIS STANDARD | XeltisStandard.jsx | HIGH | 30 min | XELTIS STANDARD users |
| P0-09 | **Investment page shows hardcoded mock data** — "Annual Return 18.4%", "Expansion Lithium Manono" | Investment.jsx | HIGH | 1–2 days | All investors |
| P0-10 | **Sitemap contains broken URLs** (/scan, /ni43101) and 7 auth-gated pages | public/sitemap.xml | HIGH SEO | 30 min | Search indexing |

---

## P1 — Important Before GLOBAL 1000 Campaign

### Registration & Onboarding
| ID | Issue | Location | Effort | Impact |
|---|---|---|---|---|
| P1-01 | Reduce registration form from 12+ to 5 fields | Register.jsx | 2–4 hrs | Very high — doubles conversion |
| P1-02 | Implement 2 free scans/month (no card) | Backend + Frontend | 1–2 days | Very high — removes entry barrier |
| P1-03 | Add onboarding overlay for first-time users | SmartGridMap.jsx | 1–2 days | High |
| P1-04 | Remove artificial 1,500ms delay in Home.jsx | Home.jsx | 15 min | Low-medium |
| P1-05 | Change loading message to English ("Initialising...") | App.jsx | 5 min | Low |

### Navigation & Discovery
| ID | Issue | Location | Effort | Impact |
|---|---|---|---|---|
| P1-06 | Build a feature index page ("All NOVA7 Engines") | New page | 1 day | High |
| P1-07 | Add sidebar links to: /field, /chain, /devices, /twin, /xeltis-standard | Sidebar/AppSidebar | 2–4 hrs | High |
| P1-08 | Fix Sidebar.jsx .html links to use React Router paths | Sidebar.jsx | 1–2 hrs | Medium |
| P1-09 | Add breadcrumb navigation to all deep pages | Shared component | 1 day | Medium |

### Scientific UX
| ID | Issue | Location | Effort | Impact |
|---|---|---|---|---|
| P1-10 | Add tooltip/info icon (?) to all scientific indicator terms | SmartGridMap + reports | 1–2 days | Very high for beginners |
| P1-11 | Add scan progress indicator ("Querying satellite data... Running AI...") | SmartGridMap | 2–4 hrs | High |
| P1-12 | Add "What does this mean?" contextual panel for PILOT_E0 and evidence class | Reports | 1 day | High |

### SEO & Discoverability
| ID | Issue | Location | Effort | Impact |
|---|---|---|---|---|
| P1-13 | Implement per-route `<title>` and `<meta description>` via React Helmet | All pages | 1–2 days | Very high SEO |
| P1-14 | Implement per-route `<link rel="canonical">` | All pages | Same as above | Critical SEO |
| P1-15 | Fix sitemap: 10 → 6 correct public URLs | sitemap.xml | 30 min | Medium SEO |
| P1-16 | Create proper 1200×630 OG social card image | Design asset | 2 hrs | Medium |
| P1-17 | Add Bing Webmaster Tools verification | Public dir | 15 min | Low |
| P1-18 | Add prerendering for / , /marketplace, /pricing via vite-plugin-prerender | vite.config.js | 4 hrs | High SEO |

### Accessibility
| ID | Issue | Location | Effort | Impact |
|---|---|---|---|---|
| P1-19 | Add `htmlFor`/`id` to all form label+input pairs | Login, Register, SmartGridMap | 2–4 hrs | Critical A11Y |
| P1-20 | Add `aria-label` to all icon-only buttons | All pages | 2–4 hrs | Critical A11Y |
| P1-21 | Add `role="alert"` / `aria-live` to error messages | All pages | 1 hr | High A11Y |
| P1-22 | Add skip navigation link | App.jsx | 15 min | High A11Y |
| P1-23 | Add `<main>`, `<nav>`, `<header>` landmarks | All pages | 4 hrs | High A11Y |
| P1-24 | Fix placeholder text contrast (#9CA3AF → #6B7280) | index.css | 15 min | Medium A11Y |

### Commercial Trust
| ID | Issue | Location | Effort | Impact |
|---|---|---|---|---|
| P1-25 | Publish named QP/Competent Person on website | xeltis.org, pricing page | 30 min | High trust |
| P1-26 | Add downloadable sample JORC PDF to pricing page | Pricing.jsx | 2 hrs | High conversion |
| P1-27 | Add FAQ section to pricing page | Pricing.jsx | 2–4 hrs | Medium |
| P1-28 | Add calendar booking link to Enterprise CTA (Calendly/Cal.com) | Pricing.jsx | 30 min | Medium |
| P1-29 | Align entity names between xeltis.org and app.xeltis.org schema | index.html, xeltis.org | 15 min | AI discoverability |

### Android
| ID | Issue | Location | Effort | Impact |
|---|---|---|---|---|
| P1-30 | Move play-store-key.json to EAS Secrets | nova7-android/ | 15 min | Security |
| P1-31 | Add "Get it on Google Play" badge to app.xeltis.org | Home or footer | 30 min | App downloads |
| P1-32 | Complete Play Store data safety declarations | Play Console | 2 hrs | Compliance |
| P1-33 | Write keyword-rich Play Store listing description | Play Console | 2 hrs | Discoverability |

---

## P2 — Post-Launch Improvements

| ID | Issue | Effort | Impact |
|---|---|---|---|
| P2-01 | Add `prefers-reduced-motion` to all animations | Low | A11Y |
| P2-02 | Lazy-load Three.js (only on /twin) | Low | Performance |
| P2-03 | Eliminate Chart.js double-load (CDN + npm) | Low | Performance |
| P2-04 | Add FAQPage JSON-LD to pricing page | Low | AI search |
| P2-05 | Add SoftwareApplication schema for NOVA7 | Low | AI search |
| P2-06 | Add mobile screenshots for core workflows | Medium | Play Store |
| P2-07 | Add tablet screenshots (768px) for key pages | Medium | Play Store |
| P2-08 | Implement progressive disclosure (L1/L2/L3 feature levels) | High | UX |
| P2-09 | Replace Investment.jsx with real Supabase-backed data | High | Trust |
| P2-10 | Build traceability UI page for /api/trace | Medium | Responsible mining |
| P2-11 | Add annual billing option to subscriptions | Medium | ARPU |
| P2-12 | Add ARIA roles to custom widgets (tabs, drawers, dialogs) | High | A11Y |
| P2-13 | Add keyboard navigation to SmartGridMap controls | High | A11Y |
| P2-14 | Add Product JSON-LD to marketplace listing pages | Medium | SEO |
| P2-15 | Write 3–5 SEO blog articles (keyword targets from matrix) | High | SEO |
| P2-16 | Integrate Sentry or Firebase Crashlytics in Android app | Medium | Stability |
| P2-17 | Configure App Links / deep linking in Android | Medium | UX |
| P2-18 | Remove SmartGridMap.jsx.bak from source tree | Low | Housekeeping |
| P2-19 | Add `<meta name="twitter:site">` and `<meta name="twitter:creator">` | Low | Social |
| P2-20 | Add PWA manifest for mobile browser installability | Low | Mobile UX |

---

## P3 — Long-Term Optimisation

| ID | Issue | Effort | Impact |
|---|---|---|---|
| P3-01 | Implement shared component library (Button, Card, Input, Modal) | Very High | Consistency |
| P3-02 | Add locale files for ES, PT, AR, ZH, DE, RU, SW | High | Global reach |
| P3-03 | Implement RTL support for Arabic | High | Arabic market |
| P3-04 | Publish scientific validation report (ML model) | High | Credibility |
| P3-05 | Submit to G2, Capterra, Product Hunt for third-party citations | Medium | AI discoverability |
| P3-06 | Implement hreflang when French routes are added | Low | International SEO |
| P3-07 | Implement SSR or static prerender for all public routes | Very High | SEO |
| P3-08 | Build enterprise admin panel (team users, usage, billing) | Very High | Enterprise |
| P3-09 | Implement commodity-specific ML models (requires Phase 2 negative sampling) | Very High | Scientific |
| P3-10 | Complete xeltis_connect hardware drivers (BLE, MQTT) | Very High | Device ecosystem |
| P3-11 | Move xeltis_underground from simulation to real hardware | Very High | Underground market |
| P3-12 | Implement Hyperledger Fabric bridge (xeltis_fabric) | Very High | Blockchain |

---

## Effort/Impact Matrix Summary

| Quadrant | Items | Action |
|---|---|---|
| High Impact, Low Effort (Do First) | P0-01, P0-04, P0-05, P0-06, P0-07, P0-08, P0-10, P1-04, P1-05, P1-19, P1-20, P1-22, P1-24, P1-25, P1-28, P1-29 | Execute immediately |
| High Impact, Medium Effort (Schedule) | P0-02, P0-03, P1-01, P1-02, P1-06, P1-10, P1-13, P1-14, P1-18, P1-26 | 1st sprint |
| High Impact, High Effort (Plan) | P1-03, P2-08, P2-09, P2-13, P3-01 | Backlog with design |
| Low Impact, Low Effort (Fill gaps) | P1-15, P1-16, P1-17, P2-14, P2-18, P2-19, P2-20 | As time allows |
