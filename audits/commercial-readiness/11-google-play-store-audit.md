# XELTIS — Google Play Store Optimisation Audit
**Audit Date:** 2026-12-14 | **Source:** nova7-android/ directory inspection

---

## 1. App Identity

| Property | Value |
|---|---|
| App name | Nova7 by Xeltis |
| Package ID | org.xeltis.app |
| Framework | Expo SDK 52 / React Native 0.76.9 |
| Current version | 2.4.0 (versionCode 6) |
| EAS project | 7567bc90-3bab-4fbe-8500-094ee97a6802 |
| Developer account | sndatabaye |

---

## 2. Publication Status

**Cannot be verified** without Google Play Console access. Evidence from the repository:
- Three AAB builds exist (`nova7_v6_sdk36.aab`, `nova7_v7_sdk36_16kb.aab`, `nova7_v9.aab`)
- EAS configuration targets the Play Store `internal` track for automated submission
- `play-store-key.json` (service account) is present
- BUILD_ANDROID.md references a GitHub Release at `sapiensxeltis/NOVA7X`

**Assumed status:** Submitted to internal track. Public (production/open testing) release unconfirmed.

---

## 3. Store Assets Inventory

| Asset | Present | Specification | Quality |
|---|---|---|---|
| App icon (512×512) | ✅ play-store-icon.png | 512×512 required | Unknown (need to verify dimensions) |
| Adaptive icon | ✅ adaptive-icon.png | Required for Android 8+ | Present |
| Splash screen | ✅ splash.png | Present | Present |
| Feature graphic (1024×500) | ✅ feature-graphic.png | Correct spec | Present |
| Phone screenshots | ✅ screenshot-1.png, screenshot-2.png | Min 2 required | Present |
| Login screenshot | ✅ screenshot-login.png | Present | Present |
| Map screenshot | ✅ screenshot-map.png | Present | Present |
| Promotional video | ❌ | Optional | Missing |
| 10-inch tablet screenshots | ❌ | Recommended | Missing |
| 7-inch tablet screenshots | ❌ | Optional | Missing |

---

## 4. Store Listing Content (Estimated — not committed to repo)

**App name:** "Nova7 by Xeltis"
- Length: 14 characters (Play Store allows up to 50 characters)
- **Opportunity:** Add a keyword-rich subtitle, e.g., "Nova7 by Xeltis — AI Mineral Intelligence"

**Short description** (80 chars max): Not committed to repo — unknown.

**Full description** (4,000 chars max): Not committed to repo — unknown.

**Category recommendation:** Science / Business / Productivity
- Primary: Productivity (business tool)
- Secondary tag: Science (geological analysis)

---

## 5. Keyword Discoverability on Play Store

Play Store search relevance depends on the app name, short description, and full description. Based on the app's capabilities, recommended keywords to include:

**High value for discovery:**
- mineral exploration
- satellite geology
- JORC report
- NI 43-101
- mining AI
- geological survey
- Africa mining
- prospectivity mapping
- field intelligence
- digital twin mine

**Current name "Nova7 by Xeltis"** contains no keywords. Users searching "mineral exploration app" or "geology satellite" will not find this app by name alone.

---

## 6. Android Compatibility

| Property | Value | Assessment |
|---|---|---|
| Min SDK | Expo SDK 52 default (~Android 6.0 / API 23) | Covers ~99% of active devices |
| Target SDK | Latest (Android 15) | Required by Play Store policy |
| 16KB page alignment | ✅ `nova7_v7_sdk36_16kb.aab` exists | Ready for Android 15 |
| 64-bit support | ✅ React Native 0.76 | Required since Aug 2019 |
| Adaptive icon | ✅ | Required for Android 8+ |

---

## 7. Privacy & Data Safety

**Privacy policy:** `PrivacyPolicy.jsx` exists at `app.xeltis.org/privacy-policy`. A URL to this policy should be declared in the Play Console.

**Data safety declarations required by Play Store:**
| Data type | Collected? | Declared? |
|---|---|---|
| Location (GPS) | Yes (FieldIntelligence) | Unknown |
| Personal info (name, email) | Yes (registration) | Unknown |
| Photos/files | Yes (field observations) | Unknown |
| Financial data | Yes (payment info via Stripe) | Unknown |
| Analytics/identifiers | Yes (user ID) | Unknown |

Data safety declarations in Play Console must match actual app behaviour. If not declared, the app risks suspension.

---

## 8. Deep Linking

No deep link configuration (`intentFilters` / App Links) is visible in the reviewed `eas.json` or `app.json`. Deep links from `app.xeltis.org` to the native app (e.g., shared scan results) are not configured.

---

## 9. Crash & ANR Reporting

No crash reporting SDK (Firebase Crashlytics, Sentry, Bugsnag) referenced in `package.json`. Expo provides basic error reporting via EAS, but proactive crash monitoring requires explicit integration.

---

## 10. Website-to-App Navigation

No "Get it on Google Play" badge or link found on `app.xeltis.org` or `xeltis.org`. Users who are using the web app cannot be directed to the native Android app.

---

## 11. Optimisation Recommendations

| Priority | Recommendation | Effort |
|---|---|---|
| P0 | Move `play-store-key.json` to EAS Secrets — remove from repo | Low |
| P0 | Confirm publication status in Play Console | Low (admin) |
| P0 | Declare all data safety items in Play Console | Low (admin) |
| P1 | Rename app to include keywords: "Nova7 — AI Mineral Explorer" | Low |
| P1 | Write a keyword-rich short description (80 chars) | Low |
| P1 | Write a comprehensive full description (4,000 chars) using target keywords | Low |
| P1 | Add tablet screenshots (10-inch) | Medium |
| P1 | Add "Get it on Google Play" badge to app.xeltis.org | Low |
| P1 | Integrate crash reporting (Sentry or Firebase Crashlytics) | Medium |
| P1 | Configure App Links / deep linking for shared scan URLs | Medium |
| P2 | Create a 30-second promotional video (screen recording + voice-over) | Medium |
| P2 | Localise store listing to French (DRC/Congo market) | Low |
| P2 | Localise store listing to Portuguese (Mozambique/Angola) | Low |
| P3 | Localise store listing to Swahili (Tanzania/East Africa) | Low |
| P3 | Add in-app review prompts after successful scan completion | Low |
