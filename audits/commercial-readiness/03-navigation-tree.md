# XELTIS — Complete Navigation Tree
**Audit Date:** 2026-12-14

---

## 1. Corporate Website (xeltis.org)

```
xeltis.org/
├── / (index.html)                     — Homepage: Sovereign Earth Intelligence
├── /nova7.html                        — NOVA7 product page
├── /reports.html                      — JORC & NI 43-101 description
├── /projects.html                     — Project portfolio
├── /mission.html                      — Corporate mission
├── /discover.html                     — Technology discovery
├── /career.html                       — Careers
├── /contact.html                      — Contact form
├── /updates.html                      — News/updates
├── /launches.html                     — Product launches
├── /geotrace.html                     — GeoTrace product
├── /mozgis.html                       — MozGIS product
├── /drc.html                          — DRC regional focus
├── /ip.html                           — Intellectual property
├── /terms.html                        — Terms of service
└── /xeltis-demo.html                  — Demo page

Header Navigation (all pages):
├── NOVA7 → /nova7.html
├── JORC & NI 43-101 → /reports.html
├── TRAINING → app.xeltis.org/training (external, new tab)
├── PROJECTS → /projects.html
└── [Burger] → Mission | Discover | Career | Updates | Launches
```

---

## 2. Web Application (app.xeltis.org)

### Public Routes (no login required)
```
app.xeltis.org/
├── /                     Home.jsx           — Session router (not a landing page)
│                                              → authenticated → /map
│                                              → unauthenticated → /login
│
├── /login                Login.jsx          — Email/password + social login
├── /register             Register.jsx       — 4-section registration (12+ fields)
├── /forgot-password      ForgotPassword.jsx — Password reset email
├── /email-verification   EmailVerification  — Post-register email confirm
├── /confirmation         Confirmation.jsx   — Post-confirmation
│
├── /public/scan/:token   PublicScanPage.jsx — Token-gated shared scan result
├── /pricing              Pricing.jsx        — Plans (static — no checkout wired)
├── /marketplace          Marketplace.jsx    — Public commodity marketplace browse
│   └── /marketplace/:id  MarketplaceListing — Individual listing
│       └── /seller/:uid  SellerProfile.jsx  — Seller profile
│
├── /pitch-deck           PitchDeck.jsx      — 20-slide investor deck
├── /madini               MadiniForm.jsx     — Madini AI design form
│   └── /madini/live      MadiniLive.jsx     — Madini live session
├── /survey               SurveyPublic.jsx   — Public survey
│   └── /survey-dashboard SurveyDashboard   — Survey results
├── /verify               Verify.jsx         — Email verification handler
├── /privacy-policy       PrivacyPolicy.jsx  — Privacy policy
├── /terms-of-service     TermsOfService.jsx — Terms of service
├── /delete-account       DeleteAccount.jsx  — Account deletion
└── /user-data-deletion   UserDataDeletion   — GDPR data deletion
```

### Protected Routes (login required)

#### Core Analysis
```
├── /map                  SmartGridMap.jsx   — PRIMARY: satellite analysis, reports, history
│   └── [modal]           NI43101.jsx        — NI 43-101 report (modal only — no direct URL)
│   └── [modal]           JORC.jsx           — Also accessible standalone at /jorc
```

#### Reports (accessible from /map or directly)
```
├── /jorc                 JORC.jsx           — JORC 2012 report generator
└── /xeltis-standard      XeltisStandard.jsx — 90-chapter XELTIS STANDARD report
```

#### User & Account
```
├── /dashboard            Dashboard.jsx      — Analytics + scan history
├── /profile              Profile.jsx        — User profile management
├── /settings             Settings.jsx       — Account settings
└── /training             Training.jsx       — LMS learning platform
```

#### Specialist Engines
```
├── /defense              Defense.jsx        — Defense intelligence
├── /operations           Operations.jsx     — Mine operations reporter
├── /disaster             Disaster.jsx       — Disaster response
├── /cuas                 CUAS.jsx           — Counter-UAS
├── /earth-intel          super_earth.jsx    — Earth intelligence
├── /infrastructure       super_earth.jsx    — Alias
├── /real-estate          RealEstateEngine   — Real estate intelligence
├── /stockpile            StockpileMonitorEngine — Stockpile monitoring
├── /rock-scanner         RockScannerEngine  — Rock sample scanner
├── /land-intel           LandIntel.jsx      — Land intelligence
├── /agriculture          Agriculture.jsx    — Agricultural intelligence
└── /carbon               CarbonReport.jsx   — Carbon/property intelligence
```

#### Field & Equipment
```
├── /field                FieldIntelligence  — Field observation + GPS
├── /twin                 DigitalTwin3D.jsx  — 3D mine model (demo default)
├── /chain                EvidenceChain.jsx  — Hash-chained audit log
└── /devices              DeviceDashboard    — IoT device manager
```

#### Commerce
```
├── /deals                Deals.jsx          — Commodity RFQ + order tracking
├── /admin/deals          AdminDeals.jsx     — Deal administration
├── /marketplace/create   MarketplaceCreate  — Create listing
└── /marketplace/order/:id OrderTracking     — Order status
```

#### Investment & Projects
```
├── /investment           Investment.jsx     — SIMULATED investment portal
├── /projects             MiningProjects     — Project tracker (14-stage)
│   ├── /projects/new     ProposeProject     — Propose project
│   └── /projects/:id     ProjectDetail      — Project detail
├── /community            Community.jsx      — Community forum
└── /resources            Resources.jsx      — Resource library
```

### Unrouted Pages (built, not wired)
```
[DEAD CODE]
├── XeltisAI.jsx          — Multi-modal AI assistant (complete, unrouted)
├── GeoAI.jsx             — Google Maps + AI (complete, unrouted)
└── NI43101.jsx           — NI 43-101 (complete, only accessible as modal from /map)
```

---

## 3. Android App Navigation

```
Nova7 by Xeltis (org.xeltis.app)
│
├── [Auth Stack]
│   ├── LoginScreen
│   └── RegisterScreen
│
└── [App Stack — Bottom Tabs]
    ├── [Tab] Community       → CommunityScreen
    ├── [Tab] Marketplace     → MarketplaceScreen
    ├── [Tab] Dashboard       → DashboardScreen
    ├── [Tab] Analyze
    │   ├── MapScreen
    │   ├── AnalyzeScreen
    │   └── ResultScreen
    ├── [Avatar] Profile      → ProfileScreen
    ├── Reports               → ReportsScreen
    ├── Projects              → ProjectsScreen
    │   └── ProjectDetailScreen
    └── Orders                → OrderTrackingScreen
```

---

## 4. Navigation Discoverability Assessment

### How Users Access the 39 Engines

| Engine Group | Discovery Path | Discoverability |
|---|---|---|
| Core scan (/api/analyze) | /map — first page after login | Excellent |
| JORC report | /jorc — in sidebar navigation | Good |
| NI 43-101 report | /map → scan history → modal | Poor — hidden in workflow |
| XELTIS STANDARD | /xeltis-standard — if user knows URL | Medium |
| Defense, CUAS, Disaster | /defense, /cuas, /disaster | Poor — no sidebar link |
| Field, Twin, Chain, Devices | /field, /twin, /chain, /devices | Poor — no sidebar link |
| Agriculture, Land Intel, Stockpile | /agriculture, /land-intel, /stockpile | Poor |
| XeltisAI | No route — completely hidden | None |
| GeoAI | No route — completely hidden | None |
| Operations, Carbon | /operations, /carbon | Poor |
| Deals | /deals | Medium (in sidebar?) |
| Investment | /investment | Poor (simulated data) |

**Critical finding:** The majority of the 39 engines are navigable only by typing the URL directly. No menu, dashboard, or index page presents them to new users. After login, users see the map — but no onboarding flow, no feature discovery, and no navigation to any engine other than what happens to be in the sidebar.

### Missing Navigation Elements

| Element | Present | Notes |
|---|---|---|
| Global menu / app index | ❌ | No "all features" page |
| Breadcrumbs | ❌ | No breadcrumb on any page |
| Search | ❌ | No global search |
| Recent activity | Partial | Dashboard shows scan history |
| Saved/bookmarked assessments | Partial | Scan history in Dashboard |
| Project-based navigation | Partial | /projects exists |
| Onboarding / guided first run | ❌ | No onboarding flow |
| Contextual help | ❌ | No tooltips on scientific terms |
| Engine index / feature catalogue | ❌ | No "what can I do?" page |
| Notification system | ❌ | No global notifications |
