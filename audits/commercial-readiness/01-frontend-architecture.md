# XELTIS Digital Ecosystem — Complete Frontend Architecture Report
**Audit Date:** 2026-12-14 | **Auditor:** Claude Code (read-only, no changes made)

---

## 1. Digital Properties Overview

| Property | URL | Technology | Status |
|---|---|---|---|
| Corporate website | xeltis.org | Vite + vanilla HTML/JS, GSAP | Live on Vercel |
| Web application | app.xeltis.org | React 19 + Vite 8 + Tailwind + Supabase | Live on GCP Cloud Run |
| Android application | Google Play (internal track) | Expo SDK 52 / React Native 0.76.9 | Internal distribution only |
| Backend API | nova7-backend-382117221028.us-central1.run.app | Flask (Python 3.12), 39 engines | Live on GCP Cloud Run |

---

## 2. Corporate Website — xeltis.org

**Location:** `/Users/sapiensndatabaye/Desktop/APPS/xeltis-vite/`

### Pages (17 HTML files)
| File | Purpose |
|---|---|
| index.html | Homepage: "Sovereign Earth Intelligence & Asset Monitoring" |
| nova7.html | NOVA7 product page |
| reports.html | JORC & NI 43-101 description |
| projects.html | Project portfolio |
| mission.html | Corporate mission |
| discover.html | Technology discovery |
| career.html | Careers |
| contact.html | Contact form |
| updates.html | News/updates |
| launches.html | Product launches |
| geotrace.html | GeoTrace sub-product |
| mozgis.html | MozGIS sub-product |
| drc.html | DRC regional focus |
| ip.html | Intellectual property |
| terms.html | Terms of service |
| xeltis-demo.html | Product demo |

### Technology Stack
- Vite bundler, plain HTML multi-page architecture
- GSAP + ScrollTrigger for animations
- globe.gl for 3D homepage globe
- Fonts: Exo 2, Space Grotesk, Roboto (Google Fonts)
- JSON-LD structured data: `Corporation` schema (XELTIS LTD)
- Canonical: `https://xeltis.org/`
- Links to `app.xeltis.org` for the application

### Schema.org Entity
- Type: Corporation
- sameAs: app.xeltis.org, linkedin.com/company/xeltis
- Contact: sapiens@xeltis.org

---

## 3. Web Application — app.xeltis.org

**Location:** `/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/xeltis-web/`

### Technical Stack
| Component | Library/Version |
|---|---|
| Framework | React 19.2.0 |
| Bundler | Vite 8.0.0-beta.13 |
| Routing | React Router DOM 7.13.1 |
| Styling | Tailwind CSS 3.4.19 + custom CSS |
| Auth/DB | Supabase JS 2.98.0 |
| Maps | Leaflet 1.9.4 + React-Leaflet 5.0.0 + leaflet-draw |
| 3D | Three.js 0.187.0 |
| Charts | Chart.js 4.5.1 + react-chartjs-2 |
| Payments | Stripe (backend only; no Stripe.js in frontend) |
| PDF export | jsPDF 4.2.1 + html2canvas 1.4.1 |
| I18n | i18next 27.1.4 + react-i18next |
| Icons | Lucide React 0.577.0 + Font Awesome 6.0.0-beta3 |
| Video/Meeting | @zoom/meetingsdk 6.10.0 |
| HTTP client | Axios 1.13.6 |
| Testing | Playwright 1.66.0 |

---

## 4. Complete Route Map

### Public Routes (no authentication required)
| Route | Component | Purpose | Status |
|---|---|---|---|
| `/` | Home.jsx | Session router → redirects to /map or /login | IMPLEMENTED but not a landing page |
| `/login` | Login.jsx | Email/password login via Supabase | IMPLEMENTED |
| `/register` | Register.jsx | 4-section registration form | IMPLEMENTED |
| `/forgot-password` | ForgotPassword.jsx | Password reset email | IMPLEMENTED |
| `/email-verification` | EmailVerification.jsx | Post-register email confirm screen | IMPLEMENTED |
| `/confirmation` | Confirmation.jsx | Post-confirmation redirect | IMPLEMENTED |
| `/public/scan/:token` | PublicScanPage.jsx | Shared scan results (token-gated) | IMPLEMENTED |
| `/privacy-policy` | PrivacyPolicy.jsx | Privacy policy (legal) | IMPLEMENTED |
| `/terms-of-service` | TermsOfService.jsx | Terms of service | IMPLEMENTED |
| `/delete-account` | DeleteAccount.jsx | Account deletion request | IMPLEMENTED |
| `/user-data-deletion` | UserDataDeletion.jsx | GDPR data deletion | IMPLEMENTED |
| `/survey` | SurveyPublic.jsx | Public survey form | IMPLEMENTED |
| `/survey-dashboard` | SurveyDashboard.jsx | Survey results dashboard | IMPLEMENTED |
| `/verify` | Verify.jsx | Email verification handler | IMPLEMENTED |
| `/pitch-deck` | PitchDeck.jsx | Investor pitch deck (20 slides) | IMPLEMENTED |
| `/madini` | MadiniForm.jsx | Madini AI design form | IMPLEMENTED |
| `/madini/live` | MadiniLive.jsx | Madini live session | IMPLEMENTED |
| `/pricing` | Pricing.jsx | Pricing plans (static — no checkout wired) | PARTIAL |
| `/marketplace` | Marketplace.jsx | Public commodity marketplace browse | PARTIAL |
| `/marketplace/:id` | MarketplaceListing.jsx | Individual listing detail | PARTIAL |
| `/seller/:userId` | SellerProfile.jsx | Seller public profile | PARTIAL |

### Protected Routes (authentication required)
| Route | Component | Purpose | Status |
|---|---|---|---|
| `/map` | SmartGridMap.jsx | Core analysis interface (3,006 lines) | IMPLEMENTED |
| `/dashboard` | Dashboard.jsx | Analytics + scan history | IMPLEMENTED |
| `/profile` | Profile.jsx | User profile management | IMPLEMENTED |
| `/community` | Community.jsx | Community forum | IMPLEMENTED |
| `/investment` | Investment.jsx | Investment portal | SIMULATED (hardcoded data) |
| `/resources` | Resources.jsx | Resource library | IMPLEMENTED |
| `/settings` | Settings.jsx | Account settings | IMPLEMENTED |
| `/jorc` | JORC.jsx | JORC 2012 report generator | IMPLEMENTED |
| `/xeltis-standard` | XeltisStandard.jsx | 90-chapter XELTIS STANDARD | IMPLEMENTED |
| `/defense` | Defense.jsx | Defense intelligence engine | PARTIAL |
| `/operations` | Operations.jsx | Mine operations reporter | PARTIAL |
| `/disaster` | Disaster.jsx | Disaster response engine | PARTIAL |
| `/cuas` | CUAS.jsx | Counter-UAS engine | PARTIAL |
| `/earth-intel` | super_earth.jsx | Super Earth / infrastructure | PARTIAL |
| `/infrastructure` | super_earth.jsx | Alias for /earth-intel | PARTIAL |
| `/real-estate` | RealEstateEngine.jsx | Real estate intelligence | PARTIAL |
| `/stockpile` | StockpileMonitoringEngine.jsx | Stockpile monitoring | PARTIAL |
| `/rock-scanner` | RockScannerEngine.jsx | Rock sample scanner | PARTIAL |
| `/land-intel` | LandIntel.jsx | Land intelligence | PARTIAL |
| `/agriculture` | Agriculture.jsx | Agriculture intelligence | PARTIAL |
| `/carbon` | CarbonReport.jsx | Carbon / property intelligence | PARTIAL |
| `/deals` | Deals.jsx | Commodity deals RFQ | IMPLEMENTED |
| `/admin/deals` | AdminDeals.jsx | Deal administration | IMPLEMENTED |
| `/marketplace/create` | MarketplaceCreate.jsx | Create marketplace listing | PARTIAL |
| `/marketplace/order/:id` | OrderTracking.jsx | Order status tracking | PARTIAL |
| `/projects` | MiningProjects.jsx | Mining project tracker | PARTIAL |
| `/projects/new` | ProposeProject.jsx | Propose new project | PARTIAL |
| `/projects/:id` | ProjectDetail.jsx | Project detail view | PARTIAL |
| `/field` | FieldIntelligence.jsx | Field observation tool | IMPLEMENTED |
| `/twin` | DigitalTwin3D.jsx | 3D digital twin viewer | PARTIAL (demo default) |
| `/chain` | EvidenceChain.jsx | Hash-chained audit log | IMPLEMENTED |
| `/devices` | DeviceDashboard.jsx | IoT device manager | IMPLEMENTED |
| `/training` | Training.jsx | LMS learning platform | IMPLEMENTED (DB empty) |
| `/verify` (protected) | ProfileVerification.jsx | Business profile verification | PARTIAL |

### Unrouted Pages (built but not wired into router)
| File | Purpose | Status |
|---|---|---|
| XeltisAI.jsx | Multi-modal AI assistant with doc generation | IMPLEMENTED but UNROUTED |
| GeoAI.jsx | Google Maps + AI geo-intelligence hybrid | IMPLEMENTED but UNROUTED |
| NI43101.jsx | NI 43-101 Technical Report generator | IMPLEMENTED, modal-only via SmartGridMap |
| AiPublic.jsx | Public AI chatbot | Status unknown |

---

## 5. Frontend Services Layer

| Service | File | Reality | Notes |
|---|---|---|---|
| nova7api.js | src/services/nova7api.js | PARTIAL | Axios wrapper; most pages bypass it and use fetch() directly |
| blockchain.js | src/services/blockchain.js | IMPLEMENTED | Real SHA-256 hash chain via SubtleCrypto |
| supabase.js | src/lib/supabase.js | IMPLEMENTED | Standard Supabase client |
| marketplace.js | src/services/marketplace.js | PARTIAL | Catalog + live price fetch |
| XeltisAPI.js | src/services/XeltisAPI.js | PARTIAL | API wrapper |
| afrManager.js | src/services/afrManager.js | Unknown | AFR manager service |
| catalog_data.js | src/services/catalog_data.js | SIMULATED | Static catalog data |
| smartContract.js | src/services/smartContract.js | SKELETON | Smart contract hooks (no blockchain network) |
| i18n.js | src/lib/i18n.js | IMPLEMENTED | English + French locales wired |

---

## 6. Implementation Status Summary

| Category | Count | Notes |
|---|---|---|
| Fully implemented routes | 24 | Real API calls, real data |
| Partially implemented routes | 22 | Mix of real + stub/hardcoded |
| Simulated routes | 2 | Investment (hardcoded), Underground (declared simulation) |
| Unrouted but built | 3 | XeltisAI, GeoAI, NI43101 (modal only) |
| Missing/404 routes in sitemap | 2 | /scan, /ni43101 |

---

## 7. Critical Architecture Issues

| Issue | Severity | Location |
|---|---|---|
| Hardcoded legacy access codes in production JS bundle | CRITICAL | SmartGridMap.jsx line 49: `['XELTIS-ADMIN-2024', 'VIP-SAPIENS-X7', …]` |
| XeltisAI and GeoAI pages built but unreachable | HIGH | No routes in App.jsx |
| NI43101 accessible only as modal — no direct URL | HIGH | Only opened from SmartGridMap scan history |
| Home.jsx is a router not a landing page | HIGH | Unauthenticated visitors see only a spinner |
| Pricing page CTAs all go to mailto — no self-serve checkout | CRITICAL | Pricing.jsx |
| Hardcoded `email: 'test@xeltis.org'` in XeltisStandard | MEDIUM | XeltisStandard.jsx |
| Mixed French/English UI without language toggle on key pages | MEDIUM | Investment.jsx (fully French), Register.jsx (mixed) |
| Sidebar.jsx uses `.html` file links bypassing React Router | MEDIUM | Sidebar.jsx nav links |
| `.bak` file in production source tree | LOW | SmartGridMap.jsx.bak |
