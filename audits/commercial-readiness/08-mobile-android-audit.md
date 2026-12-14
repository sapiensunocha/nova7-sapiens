# XELTIS — Mobile & Android Audit
**Audit Date:** 2026-12-14 | **Source:** Code inspection of nova7-android/ directory

---

## 1. Android Application Overview

| Property | Value |
|---|---|
| App name | Nova7 by Xeltis |
| Package ID | org.xeltis.app |
| Framework | Expo SDK 52 / React Native 0.76.9 |
| Current version | 2.4.0 (versionCode 6) |
| EAS project ID | 7567bc90-3bab-4fbe-8500-094ee97a6802 |
| EAS owner | sndatabaye |
| Auth persistence | expo-secure-store |

---

## 2. Screens Implemented

| Screen | File | Function |
|---|---|---|
| Login | auth/LoginScreen.js | Supabase email/password auth |
| Register | auth/RegisterScreen.js | Account creation |
| Map | app/MapScreen.js | Leaflet map (via WebView) |
| Analyze | app/AnalyzeScreen.js | Coordinate/polygon input + scan trigger |
| Result | app/ResultScreen.js | Scan result display |
| Dashboard | app/DashboardScreen.js | Analytics overview |
| Community | app/CommunityScreen.js | Community feed (new) |
| Marketplace | app/MarketplaceScreen.js | Commodity marketplace |
| Profile | app/ProfileScreen.js | User profile |
| Reports | app/ReportsScreen.js | Report history and generation |
| Projects | app/ProjectsScreen.js | Mining project tracker |
| Project Detail | app/ProjectDetailScreen.js | Individual project view |
| Order Tracking | app/OrderTrackingScreen.js | Commodity order status |

**Navigation:** React Navigation bottom tabs. Primary tabs: Community, Marketplace, Dashboard, Analyze. Profile accessed via avatar press.

---

## 3. API Connectivity

- API service: `src/services/api.js`
- Backend: `https://nova7-backend-382117221028.us-central1.run.app` (production)
- 12 endpoints called
- Offline capability: `offlineAnalysis.js` with embedded DRC geology DB (`drcGeologyDB.js`)
- Auth: Supabase JS client (`@supabase/supabase-js`)

---

## 4. Build Artifacts

| File | Description |
|---|---|
| nova7_v6_sdk36.aab | Android App Bundle (v6) |
| nova7_v7_sdk36_16kb.aab | 16KB page-aligned AAB for Android 15+ |
| nova7_v9.aab | Latest build |

Three AAB files present confirm multiple successful builds have been produced.

---

## 5. EAS Build Configuration

| Profile | Type | Target |
|---|---|---|
| preview | APK internal | Side-loading / internal testing |
| apk | Release APK | Direct distribution |
| production | AAB (app-bundle) | Google Play Store submission |

Submit config: Google Play internal track, using `play-store-key.json`.

---

## 6. Play Store Assets (in assets/)

| Asset | Present | Notes |
|---|---|---|
| icon.png | ✅ | App icon |
| adaptive-icon.png | ✅ | Android adaptive icon |
| play-store-icon.png | ✅ | Play Store listing icon |
| splash.png | ✅ | Splash screen |
| feature-graphic.png | ✅ | 1024×500 feature graphic |
| feature-graphic-raw.png | ✅ | Raw version |
| screenshot-1.png | ✅ | Store listing screenshot |
| screenshot-2.png | ✅ | Store listing screenshot |
| screenshot-login.png | ✅ | Login screen |
| screenshot-map.png | ✅ | Map screen |
| Raw variants | ✅ | Home, register, training, login, map |

Store listing assets are prepared. No store listing description text is committed to the repo.

---

## 7. Publication Status

| Channel | Status | Evidence |
|---|---|---|
| Google Play Store (public) | **UNCONFIRMED** | Cannot verify without Play Console access |
| Google Play Store (internal track) | Likely submitted | EAS config targets `internal` track |
| GitHub Release (sapiensxeltis/NOVA7X) | Referenced in BUILD_ANDROID.md | Not verified |

**Important:** The repo contains `play-store-key.json` (Google Play service account key). **This credential file should not be committed to version control.** It should be stored in EAS Secrets or a secrets manager.

---

## 8. Documentation Drift

BUILD_ANDROID.md references v2.1.0 while app.json shows v2.4.0. The markdown documentation is 3 minor versions behind. This creates confusion for developers building from docs.

---

## 9. Web App Mobile Responsiveness

Based on Playwright E2E screenshots captured at mobile viewport:

| Screenshot | File | Notes |
|---|---|---|
| Mobile home | 50-mobile-home.png | Captured |
| Mobile map | 51-mobile-map.png | Captured |
| Mobile pricing | 52-mobile-pricing.png | Captured |

Desktop screenshots captured for: home, login, register, pricing, marketplace, survey, map, dashboard, jorc, field, twin, devices, projects, carbon, defense, stockpile, agriculture, training (22 screens total).

**Mobile coverage gap:** No mobile screenshots exist for JORC, NI43101, SmartGridMap analysis panels, Digital Twin, Evidence Chain, Field Intelligence, or any deep workflow page. Mobile functionality of the core analysis workflow is not confirmed.

---

## 10. Responsive Design Assessment (Web App)

| Feature | Status | Notes |
|---|---|---|
| Sidebar collapse < 1024px | IMPLEMENTED | Fixed top bar replaces sidebar |
| Core map interface mobile | UNVERIFIED | No mobile screenshot of active scan |
| JORC/NI43101 report mobile | UNVERIFIED | No mobile screenshot |
| PDF export mobile | LIKELY BROKEN | html2canvas + jsPDF is not optimised for mobile viewport |
| Pricing page mobile | CAPTURED | 52-mobile-pricing.png exists |
| Registration form mobile | UNVERIFIED | 4-section form with 12+ fields — likely cramped |

---

## 11. PWA Capability

No PWA manifest (`manifest.json` or `manifest.webmanifest`) found in `xeltis-web/public/`. The app is not installable as a PWA on mobile browsers. No service worker registered.

---

## 12. Prioritised Recommendations

| Priority | Issue | Effort |
|---|---|---|
| P0 | Move `play-store-key.json` to EAS Secrets — remove from repo | Low |
| P0 | Verify Play Store publication status — confirm public vs internal track | Low (admin task) |
| P1 | Capture mobile E2E screenshots for all analysis workflow pages | Medium |
| P1 | Test JORC/NI43101 PDF export on mobile — likely needs viewport fix | Medium |
| P1 | Update BUILD_ANDROID.md to v2.4.0 | Low |
| P1 | Add PWA manifest for mobile browser installability | Low |
| P2 | Add `prefers-reduced-motion` to React Native animations | Low |
| P2 | Extend offline DRC geology DB to cover more geographies | High |
| P3 | Store listing description: write copy and commit to repo for version control | Low |
