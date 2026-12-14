# XELTIS — User Interface Design Inventory
**Audit Date:** 2026-12-14 | **Read-only inspection of source code and screenshots**

---

## 1. Brand Identity

| Element | Value | Source |
|---|---|---|
| Brand name | Xeltis | index.html |
| Tagline (app) | Mineral Intelligence & Commodity Marketplace | index.html `<title>` |
| Tagline (corporate) | Sovereign Earth Intelligence & Asset Monitoring | xeltis.org index.html |
| Legal name | Xeltis International Ltd | Schema.org |
| Contact email | contact@xeltis.org, sapiens@xeltis.org | Multiple |
| Corporate type | Corporation / Ltd | Schema.org |

---

## 2. Colour Palette

### Primary Tokens (defined in `src/index.css` `:root`)

| Token | Hex | Use |
|---|---|---|
| `--xeltis-gold` | `#FFD700` | Primary brand accent, active nav, borders, CTAs |
| `--xeltis-dark` | `#000000` | Background (global default) |
| `--xeltis-white` | `#FFFFFF` | Primary text, card text |
| `--xeltis-gray-light` | `#F3F2EF` | Content area background (authenticated pages) |
| `--xeltis-gray-medium` | `#CED0D4` | Borders, dividers |

### Extended Tokens (Tailwind `tailwind.config.js`)
| Token | Hex |
|---|---|
| `xeltis-gold` | `#FFD700` |
| `xeltis-dark` | `#000000` |
| `xeltis-gray` | `#1F2937` |

### Inconsistencies Found
| Location | Value | Issue |
|---|---|---|
| `pitchdeck.css` `:root --gold` | `#FFC107` | Amber, not pure gold — diverges from brand |
| `index.html` meta `theme-color` | `#F5C842` | Third gold variant — lighter, also diverges |
| Standard Tailwind yellow | `yellow-400` (#facc15) | Used in loading spinner and some pages |

**Conclusion:** Three different gold values are in active use. Unify to `#FFD700` across all contexts.

---

## 3. Typography

| Context | Font | Weights | Declared In |
|---|---|---|---|
| Body (global) | Inter | 400, 500, 600, 700, 800 | Google Fonts via index.html |
| Body fallback | Roboto | 300, 400, 500, 700 | Google Fonts |
| Pitch Deck | Exo 2 (primary) | 400, 700 | pitchdeck.css |
| Corporate site | Exo 2, Space Grotesk, Roboto | 300, 400, 700 | xeltis.org |
| Icon font | Font Awesome 6.0.0-beta3 | — | CDN (index.html) |
| Icon components | Lucide React 0.577.0 | — | npm (Sidebar, pages) |

**Issue:** Two icon systems are loaded simultaneously (Font Awesome CDN + Lucide React). This adds ~200 KB of CSS/font overhead unnecessarily. Font Awesome is a beta version (6.0.0-beta3) rather than the stable 6.5+ release.

---

## 4. Logo Usage

- Favicon: `/public/xeltis-logo.png` (PNG, used as both favicon and apple-touch-icon)
- OG image: `https://app.xeltis.org/xeltis-logo.png` — logo used as social card image (incorrect: OG image should be 1200×630)
- Sidebar: `sidebar-logo-img` class with `max-height: 120px`
- Loading screen: Logo not shown — only spinner + text
- **Missing:** No SVG version referenced. No dark/light logo variants. No horizontal lock-up. No minimum clear space specification.

---

## 5. Navigation

### Global Navigation (Sidebar — authenticated pages)
- 260px fixed left sidebar (`sidebar-nova7` CSS class)
- Gold border-bottom on header section
- Logo centred in header (`max-height: 120px`)
- Nav items: 48px height, 6px border-radius, 1rem horizontal margin
- Active state: `background: #FFD700; color: #000000; font-weight: 600`
- Hover: same as active + `transform: translateX(5px)` slide animation
- Icons: Font Awesome `<i>` elements with 20px fixed width, 12px right margin
- Stale component (`Sidebar.jsx`) uses `.html` file links — not React Router

### Mobile Navigation (< 1024px)
- Sidebar collapses; fixed top bar 56px height appears
- Page content gets `padding-top: 56px` via `.page-main`
- **No hamburger menu component found in shared code** — individual pages implement their own mobile nav

### Top Bar
- Defined per-page — no shared `AppHeader` component
- `AppSidebar.jsx` exists as an alternative sidebar component

---

## 6. Buttons

| Variant | Tailwind Classes | Use |
|---|---|---|
| Primary | `bg-yellow-400 text-black font-bold py-2 px-4 rounded` (approximate) | Main CTAs |
| Sidebar nav | `.nav-link-sidebar` custom CSS | Navigation links |
| Icon-only | Various — no consistent pattern | Toolbar actions |
| Destructive | `bg-red-500 text-white` | Delete/logout |
| Ghost | `bg-transparent border border-gray-600` | Secondary actions |

**Issues:**
- Icon-only buttons (SmartGridMap toolbar) have no `aria-label` — accessibility blocker
- Pricing page "Get Started" / "Subscribe" buttons have no `onClick` handler — dead UI
- No consistent button component — each page defines its own styles

---

## 7. Forms

### Input Fields
- Global: `border border-gray-300 rounded px-3 py-2 text-sm` pattern
- Dark forms (login, register): white background on dark page, `bg-white text-black`
- **No `htmlFor`/`id` linkage on any form field found in Login, Register, or SmartGridMap**

### Form Sections (Register.jsx — 4 sections)
1. Personal Information (name, email, phone, country, city, DOB)
2. Credentials (role select, organisation, activity)
3. Security (password, confirm password with show/hide toggle)
4. Consent (3 checkboxes: T&C, comms, age 18+)

**UX Issue:** 12+ mandatory fields before any value is delivered. No progress indicator across the 4 sections.

---

## 8. Cards

Used throughout Dashboard, Marketplace, Projects, Pricing:
- Background: `bg-white` or `bg-gray-800` depending on page theme
- Border radius: `rounded-lg` (8px) or `rounded-xl` (12px)
- Shadow: `shadow-md` or `shadow-lg`
- **No shared Card component** — defined inline per page

---

## 9. Maps

| Capability | Library | Status |
|---|---|---|
| Interactive base map | Leaflet 1.9.4 | Implemented |
| Polygon/circle draw | leaflet-draw 1.0.4 | Implemented |
| Geocoder search | leaflet-control-geocoder | Implemented |
| Heat map layer | leaflet-heat (local JS file) | Implemented |
| Coordinate search | Custom input | Implemented |
| 3D globe | globe.gl (xeltis.org) | Corporate site only |
| 3D mine model | Three.js r128 + OrbitControls | DigitalTwin3D (demo default) |

---

## 10. Charts

- Chart.js 4.5.1 loaded both via CDN (index.html) and npm (package.json) — **double load**
- Used in: Dashboard (scan stats), JORC/NI43-101 (spectral radar), DigitalTwin3D
- No shared chart configuration or theme — each page sets its own Chart.js options

---

## 11. Dark Mode & Themes

- **Default: dark** (`body { background: #000000; color: #FFFFFF }`)
- **High Contrast mode:** `.high-contrast` class toggle — `--xeltis-dark` → `#1F2937`, `--xeltis-gray-light` → `#FFFFFF`
- **No light mode.** No `prefers-color-scheme` media query.
- Authenticated page content areas use `bg-gray-50` or `--xeltis-gray-light` (#F3F2EF) creating a light-on-dark contrast with the sidebar

---

## 12. Loading Indicators

| Context | Implementation |
|---|---|
| App init (auth check) | Full-screen black + yellow spinner + "Initialisation de Xeltis Enterprise..." (French) |
| Page content | No shared skeleton loader; individual pages use Tailwind `animate-pulse` or custom |
| Scan processing | SmartGridMap: custom progress messages in result panel |
| Marketplace | Skeleton loaders (well implemented) |

**Issue:** App init message is in French (`Initialisation de Xeltis Enterprise...`) while the app is primarily English. This is the first text an English-speaking user sees.

---

## 13. Error States

- Form errors: conditional `<div>` with `text-red-500` — no `role="alert"`, no auto-focus
- API errors: inline per-page — no global error boundary component found
- 404: React Router fallback redirects to `/map` (authenticated) or `/login` (not authenticated) — no dedicated 404 page
- **No global toast/notification system** — each page handles its own error display

---

## 14. Empty States

- Dashboard (no scans): Not explicitly designed — renders empty arrays
- Training (no courses): DB is empty; Training.jsx behavior in empty state unknown
- Marketplace (no listings): skeleton loaders exist; empty state design unknown
- **No shared EmptyState component observed**

---

## 15. Responsive Layouts

| Breakpoint | Behaviour |
|---|---|
| ≥ 1024px (lg) | Full 260px sidebar + main content area |
| < 1024px | Sidebar hidden; fixed 56px top bar; `padding-top: 56px` |
| < 768px (md) | Single column; Learning platform panels collapse |

**Issues:**
- SmartGridMap (the core analysis interface) has not been confirmed responsive on tablet/mobile
- E2E screenshots show mobile screenshots exist for home, map, and pricing but not for most analysis pages
- No portrait/landscape orientation handling documented

---

## 16. Design Consistency Issues

| Issue | Severity | Pages Affected |
|---|---|---|
| Three different gold hex values (#FFD700, #FFC107, #F5C842) | Medium | Pitch deck, theme-color, app |
| Mixed French/English text | High | Investment (all French), Register (mixed), app init spinner (French) |
| Two icon libraries (Font Awesome + Lucide) | Low | Global |
| No shared component library — UI reinvented per page | High | All 50+ pages |
| Chart.js loaded twice (CDN + npm) | Medium | All pages |
| Loading screen shows no logo | Low | App init |
| No 404 page | Medium | Broken/unknown URLs |
| Sidebar.jsx and AppSidebar.jsx are parallel implementations | Medium | Authenticated pages |
| No shared Button, Card, Input, or Modal component | High | All pages |
| External CSS/JS libraries loaded from CDN (reliability risk) | Medium | index.html |
