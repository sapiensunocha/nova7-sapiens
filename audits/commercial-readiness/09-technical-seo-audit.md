# XELTIS — Technical SEO Audit
**Audit Date:** 2026-12-14 | **Properties:** xeltis.org + app.xeltis.org

---

## Executive Summary

The XELTIS web application has significant technical SEO gaps that prevent effective organic search indexing. The most critical issue is the pure client-side React SPA architecture: Googlebot sees an empty `<div id="root">` for every URL, and because all substantive pages require authentication, the crawlable surface is extremely limited. The corporate site (xeltis.org) is a static multi-page site with better crawlability but limited content depth.

---

## 1. Architecture — SPA Without SSR (Critical)

| Property | Value |
|---|---|
| Rendering | Pure CSR (Client-Side Rendering) |
| SSR | None |
| Prerender | None |
| Framework | React 19 + Vite 8 |
| SSG plugins | None configured in vite.config.js |

**Impact:** Google defers JavaScript rendering. For a site with ~50 routes, most of which are auth-gated, Googlebot will crawl the empty HTML shell on first visit and may or may not come back to render JS. Auth-required pages will redirect to `/login` before Googlebot can render content.

**Static HTML available to crawlers:** Only `index.html` content (title, meta, JSON-LD) is available without JavaScript.

---

## 2. robots.txt

```
User-agent: *
Allow: /
Disallow: /api/
Sitemap: https://app.xeltis.org/sitemap.xml
```

**Assessment:** Clean and correct. API routes are excluded. Sitemap is declared.

---

## 3. Sitemap Analysis

**File:** `public/sitemap.xml` — 10 URLs

| URL | Exists in Router | Auth Required | Crawlable | Action |
|---|---|---|---|---|
| `/` | ✅ | No | Yes (but redirects to /login) | Keep — but fix |
| `/marketplace` | ✅ | No | Yes | Keep |
| `/deals` | ✅ | **Yes** | No — redirects to /login | Remove |
| `/scan` | ❌ **NO ROUTE** | — | 404/redirect | Remove |
| `/dashboard` | ✅ | **Yes** | No | Remove |
| `/jorc` | ✅ | **Yes** | No | Remove |
| `/ni43101` | ❌ **NO ROUTE** | — | 404/redirect | Remove |
| `/projects` | ✅ | **Yes** | No | Remove |
| `/carbon` | ✅ | **Yes** | No | Remove |
| `/operations` | ✅ | **Yes** | No | Remove |

**Currently indexable from sitemap:** 2 of 10 URLs (`/` and `/marketplace`).

**Missing from sitemap (should be added):**
- `/pricing` — Public, high commercial intent
- `/pitch-deck` — Public, investor content  
- `/privacy-policy` — Public, required for trust
- `/terms-of-service` — Public
- `/survey` — Public
- `xeltis.org` pages — Need their own sitemap

**`lastmod` dates:** All set to `2026-08-04` — static, inaccurate. Should reflect actual deployment dates.

---

## 4. Meta Tags

### Title Tag
- **Current:** `Xeltis — Mineral Intelligence & Commodity Marketplace | West & Central Africa` (74 chars)
- **Issue:** 74 characters — Google truncates at ~60. The same title appears on EVERY page (no per-route dynamic titles).
- **Impact:** Every page competes with the homepage for the same title in SERPs.

### Meta Description
- **Current:** 249 characters
- **Issue:** Google displays ~155–160 characters. The description is truncated in all SERPs.
- **Issue:** Same description on every page — no route-specific descriptions.

### Canonical
- **Current:** `<link rel="canonical" href="https://app.xeltis.org/">` hardcoded in `index.html`
- **Critical:** Every page — including `/pricing`, `/marketplace`, `/pitch-deck` — has the same canonical pointing to `/`. This signals to Google that all pages are duplicates of the homepage. Google may refuse to index them independently.

### Language
- `<html lang="en">` — PASS

---

## 5. Open Graph Tags

| Tag | Value | Assessment |
|---|---|---|
| `og:type` | website | ✅ Correct |
| `og:url` | https://app.xeltis.org/ | ⚠️ Hardcoded to homepage |
| `og:title` | "Xeltis — Verified Mineral Supplier & Commodity Marketplace" | ✅ Good |
| `og:description` | 215 chars | ✅ Acceptable |
| `og:image` | xeltis-logo.png | ❌ Logo ≠ social card |
| `og:image:width/height` | 1200/630 declared | ❌ Actual logo is not 1200×630 |
| `og:locale` | en_US | ✅ Correct |

**OG Image issue:** Using the company logo as the OG image produces poor social card previews. LinkedIn, WhatsApp, and Facebook render a small logo tile instead of a compelling visual. Create a proper 1200×630 branded social card image.

---

## 6. Twitter Card Tags

| Tag | Value | Assessment |
|---|---|---|
| `twitter:card` | summary_large_image | ✅ |
| `twitter:title` | "Xeltis — Verified Mineral Supplier" | ✅ |
| `twitter:description` | Present | ✅ |
| `twitter:image` | xeltis-logo.png | ❌ Same logo issue |
| `twitter:site` | Missing | ⚠️ No @handle |
| `twitter:creator` | Missing | ⚠️ |

---

## 7. Structured Data (JSON-LD)

Three schema types in `index.html`:
1. `Organization` — well-formed, includes knowsAbout array and sameAs links
2. `WebSite` — standard
3. `Service` (Commodity Marketplace) — includes 13 product offers with detailed descriptions

**Strengths:** Comprehensive product catalog in schema. knowsAbout covers key domains.

**Issues:**
- Schema is static in index.html — cannot be extended per-page
- No `Product` schema on marketplace listing pages
- No `FAQPage` schema (missed opportunity for SERP rich results)
- No `Article` or `BlogPosting` schema (no blog/resources section with crawlable content)
- No `BreadcrumbList` schema
- Schema references `app.xeltis.org` as the sameAs target — should reference `xeltis.org` as the canonical corporate entity

---

## 8. Google Search Console

`/public/google1c32fa03052a8322.html` exists and is correctly formatted — GSC ownership verified via HTML file method. **PASS.**

No Bing Webmaster verification file found.

---

## 9. Page Speed / Core Web Vitals (Estimated)

| Factor | Assessment | Impact |
|---|---|---|
| External CDN dependencies | 6 scripts + 3 CSS from CDN in index.html | LCP risk — blocking render |
| Chart.js double load (CDN + npm) | ~350KB duplicate | Wasteful |
| Three.js from CDN | ~600KB | Heavy — loaded globally for all pages |
| Google Fonts (2 families) | ~50KB | Minor |
| Vite code splitting | Configured by default | Mitigates JS bundle size |
| Image optimization | No WebP, no srcset found | LCP risk |
| gzip/Brotli | Not explicit in nginx.conf | Cloud Run may handle |

**Likely LCP risk:** Three.js and multiple CDN scripts are loaded on every page, not lazily. The `<script>` tags in `<head>` are not `defer`red — they are render-blocking. This will hurt First Contentful Paint scores.

---

## 10. Indexable Pages Summary

| URL | Publicly crawlable | Has unique content | In sitemap | Should be in sitemap |
|---|---|---|---|---|
| `app.xeltis.org/` | Yes (after JS) | No (spinner + redirect) | Yes | Yes (with better content) |
| `/marketplace` | Yes | Yes (listings) | Yes | Yes |
| `/pricing` | Yes | Yes (high intent) | No | **Yes** |
| `/pitch-deck` | Yes | Yes | No | **Yes** |
| `/privacy-policy` | Yes | Yes | No | Yes |
| `/terms-of-service` | Yes | Yes | No | Yes |
| `/survey` | Yes | Yes | No | Yes |
| `/register` | Yes | Thin (form) | No | Optional |
| `/login` | Yes | Thin (form) | No | No |
| All other routes | No (auth-gated) | — | Should be removed | No |

---

## 11. Hreflang / International SEO

No `hreflang` tags present. With English + French locale files, `hreflang="en"` and `hreflang="fr"` tags should be added when French routes/content exist.

---

## 12. URL Structure

- Clean, semantic URLs (`/marketplace`, `/pricing`, `/jorc`) — PASS
- No trailing slash inconsistency visible
- No `www` vs non-www issue (canonical forces `app.xeltis.org`)
- Two domains (`xeltis.org` vs `app.xeltis.org`) — these are intentionally separate properties. The relationship between them in Search Console needs to be managed properly to avoid domain authority dilution.

---

## 13. Prioritised SEO Fixes

| Priority | Fix | Effort |
|---|---|---|
| P0 | Implement per-route `<title>` and `<meta name="description">` using React Helmet Async | Low-medium |
| P0 | Implement per-route `<link rel="canonical">` (not hardcoded to `/`) | Low — same React Helmet |
| P0 | Fix sitemap: remove ghost/auth URLs; add `/pricing`, `/pitch-deck`, `/privacy-policy` | Low |
| P0 | Create proper 1200×630 OG social card image | Low |
| P1 | Add prerendering for public routes (`/`, `/marketplace`, `/pricing`) via vite-plugin-prerender | Medium |
| P1 | Defer CDN `<script>` tags that are not needed on first load | Low |
| P1 | Lazy-load Three.js — only needed on `/twin` route | Low |
| P1 | Trim meta description to ≤155 chars | Low |
| P1 | Add Bing Webmaster Tools verification | Low |
| P1 | Add `twitter:site` and `twitter:creator` handles | Low |
| P2 | Add FAQPage JSON-LD to pricing page | Low |
| P2 | Add Product schema to marketplace listing pages | Medium |
| P2 | Submit xeltis.org sitemap separately in GSC | Low |
| P3 | Implement hreflang when French routes are added | Low |
| P3 | Add blog / resources section with crawlable, indexed content | High |
