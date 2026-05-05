# Nova7 Mining — Android Build Guide

## Prerequisites

Install once:
```bash
npm install -g expo-cli eas-cli
```

## 1. Install Dependencies

```bash
cd nova7-android
npm install
```

## 2. Run on Your Device / Emulator (Development)

```bash
# Start Expo dev server
npx expo start

# Then press 'a' to open on Android emulator
# Or scan the QR code with the Expo Go app on your phone
```

## 3. Build a shareable APK (no store needed)

Login to EAS first (one-time):
```bash
eas login
```

Build APK directly installable on any Android:
```bash
eas build --platform android --profile apk
```

- This uploads the build to Expo's cloud servers (~10-15 min)
- You get a download link for the `.apk` file
- Install it on any Android phone: Settings → Install unknown apps → allow → tap the APK

## 4. Build for Google Play Store (AAB)

```bash
eas build --platform android --profile production
```

This produces an `.aab` (Android App Bundle) ready for Play Store submission.

## 5. Local Development Without Cloud Build

If you want to build locally (requires Android Studio + Android SDK):
```bash
npx expo run:android
```

## App Architecture

```
App.js              → Entry point, wraps AuthProvider
src/
  context/AuthContext.js   → Supabase auth (session persisted in SecureStore)
  navigation/index.js      → Stack + Tab navigation structure
  services/api.js          → All 8 backend engine API calls
  config/theme.js          → Colors, spacing, radius constants
  screens/
    auth/LoginScreen.js    → Login
    auth/RegisterScreen.js → Register
    app/MapScreen.js       → Leaflet map + layer control + analyze flow
    app/AnalyzeScreen.js   → Engine grid + coordinate form
    app/ResultScreen.js    → Analysis result viewer
    app/DashboardScreen.js → User stats + scan history
    app/ReportsScreen.js   → Filterable report list
    app/ProfileScreen.js   → User profile + settings + sign out
  components/
    LoadingScreen.js       → Animated splash/loader
```

## Backend

All API calls go to: `https://nova7-backend-986524078856.us-central1.run.app`

The 8 engines available:
| Engine       | Endpoint                        |
|--------------|---------------------------------|
| Mining       | POST /api/analyze               |
| JORC         | POST /api/generate_jorc_report  |
| Carbon & ESG | POST /api/generate_carbon_report|
| Operations   | POST /api/generate_operations_report |
| Infrastructure | POST /api/generate_infrastructure_report |
| Disaster     | POST /api/disaster_assessment   |
| Strategic    | POST /api/generate_strategic_report |
| Green Intel  | POST /api/generate_green_report |

## User Flow

1. Open app → Login / Register (Supabase auth)
2. **Map tab** → Tap location on map → "Analyze Location" → pick engine → result shown
3. **Analyze tab** → Pick engine → enter coordinates → run → result shown
4. Results auto-saved to Supabase `user_scans` table
5. **Dashboard** → See stats + recent scans
6. **Reports** → Browse + filter all saved analyses
7. **Profile** → Account info + sign out

## Troubleshooting

| Issue | Fix |
|-------|-----|
| Map not loading | Check internet connection; CDN Leaflet needs network |
| Analysis timeout | Backend LLM calls take 30-60s; normal |
| Login fails | Verify Supabase project is active |
| Build fails | Run `npm install` then try again |
