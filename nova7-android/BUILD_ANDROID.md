# Nova7 Mining — Android Build Guide

## Prerequisites

Install once:
```bash
npm install -g eas-cli
```

## 1. Install Dependencies

```bash
cd nova7-android
npm install
```

## 2. Build the APK (v2.1.0)

Login to EAS first:
```bash
eas login    # use account: sndatabaye
```

Build APK directly installable on any Android:
```bash
eas build --platform android --profile apk
```

- EAS will ask to **Generate new keystore** — confirm yes on first run
- Build runs in the cloud (10–15 min)
- You get a direct download link for the `.apk` file

Install on any Android: Settings → Install unknown apps → allow → tap the APK

## 3. Publish as GitHub Release

After downloading the APK from EAS:

1. Go to: https://github.com/sapiensxeltis/NOVA7X/releases/new  
2. Tag: `v2.1.0`
3. Title: `Nova7 Mining v2.1.0 — Community tab, English UI, Real Profiles`
4. Upload the APK and name it: `Nova7-Android-v2.1.0.apk`
5. Publish — the web login page already links to this URL

## 4. Build for Play Store (AAB)

```bash
eas build --platform android --profile production
```

## 5. Local Dev

```bash
npx expo start     # then press 'a' for Android emulator or scan QR with Expo Go
```

---

## What's new in v2.1.0

| Area | Change |
|------|--------|
| Login screen | All French text → English, forgot password improved, offline notice |
| Register screen | Full English, role picker (Mining Engineer, Geologist, Investor, etc.) |
| Profile screen | Fetches real data from `user_profiles_extended` (avatar, role, verified badge, location, bio) |
| Dashboard | Fetches `display_name` from DB instead of auth metadata |
| Marketplace | Fixed FK query → `marketplace_listings_seller_profile_fkey` on `user_profiles_extended` |
| Community tab | New full-featured post feed with likes, category chips, compose box, offline-aware |
| Navigation | Community replaces Profile in bottom tab; Profile accessible via avatar press |
| Offline mode | Full cached scans, offline banner, queue sync on reconnect, DRC geology DB |
| Version | `2.0.0` → `2.1.0` |

---

## App Architecture

```
App.js                           → Entry, wraps NetworkProvider + AuthProvider
src/
  context/
    AuthContext.js               → Supabase auth (session in SecureStore)
    NetworkContext.js            → Online/offline detection
  navigation/index.js            → Stack + Tab navigation
  services/
    api.js                       → 12 backend engine API calls
    offlineCache.js              → SecureStore scan cache + sync queue
    offlineAnalysis.js           → Offline mineral analysis (DRC DB)
    drcOfflineData.js            → Embedded DRC geology database
    marketplace.js               → Marketplace API helpers
  config/theme.js                → Colors, spacing, radius
  screens/
    auth/LoginScreen.js          → Sign in (English)
    auth/RegisterScreen.js       → Create account with role picker (English)
    app/MapScreen.js             → Leaflet map + location analysis
    app/AnalyzeScreen.js         → Engine picker + coordinate form
    app/ResultScreen.js          → Analysis result viewer
    app/DashboardScreen.js       → Stats + scan history (real profile data)
    app/CommunityScreen.js       → Community post feed (NEW)
    app/MarketplaceScreen.js     → Mineral listings (FK fixed)
    app/ProfileScreen.js         → Real profile from Supabase + offline info
    app/ReportsScreen.js         → Report list
    app/ProjectsScreen.js        → Mining projects
    app/ProjectDetailScreen.js   → Project details
    app/OrderTrackingScreen.js   → Order status
  components/
    LoadingScreen.js             → Animated splash
    OfflineBanner.js             → Offline status bar
    ScanningOverlay.js           → Scan animation
```

---

## Backend (Google Cloud Run)

API base: `https://nova7-backend-382117221028.us-central1.run.app`

| Engine | Endpoint |
|--------|----------|
| Mining Intelligence | POST /api/analyze |
| JORC Report | POST /api/generate_jorc_report |
| Environmental Intel | POST /api/generate_green_report |
| Disaster Risk | POST /api/analyze_disaster |
| Earth Intelligence | POST /api/earth_intelligence |
| Land & Property | POST /api/property_intelligence |
| Mining Cadastre | POST /api/cadastre |
| Stockpile Monitor | POST /api/stockpile_intelligence |
| Operations Hub | POST /api/generate_operations_report |
| Infrastructure Risk | POST /api/generate_infrastructure_report |
| Strategic Intel | POST /api/generate_strategic_report |
| Agriculture Intelligence | POST /api/agriculture_intelligence |

---

## Troubleshooting

| Issue | Fix |
|-------|-----|
| Map not loading | Needs internet for Leaflet CDN tiles |
| Analysis timeout | LLM calls take 30–90s — normal |
| Login fails "Email not confirmed" | Check email inbox and click the link |
| Marketplace shows FK error | DB constraint `marketplace_listings_seller_profile_fkey` must exist |
| Community shows 404 | `community_posts` table + `community_posts_user_profile_fkey` FK must exist |
| Build fails | Run `npm install` then retry |
| EAS keystore error | Run `eas build` without `--non-interactive` to set up keystore once |
