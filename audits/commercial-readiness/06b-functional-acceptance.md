# XELTIS — Functional Frontend Acceptance Audit
**Audit Date:** 2026-12-14 | **Method:** Source code analysis + E2E screenshot evidence

---

## Assessment Method

This audit is based on:
1. Source code inspection (actual API calls, data flows)
2. Playwright E2E screenshots (22 captured)
3. Backend engine analysis
4. Known issues from development history

**Limitation:** No live browser session available. Dynamic behaviour (actual network responses, error states, real-time results) cannot be directly observed. Findings are classified as VERIFIED (code + screenshot), INFERRED (code analysis), or UNVERIFIED.

---

## 1. Authentication

| Flow | Status | Evidence |
|---|---|---|
| Registration | ✅ VERIFIED | Register.jsx → Supabase `auth.signUp()`; screenshot 03-register.png |
| Email verification | ✅ INFERRED | EmailVerification.jsx exists; Supabase sends confirmation email |
| Login | ✅ VERIFIED | Login.jsx → Supabase `auth.signInWithPassword()`; screenshot 02-login.png |
| Forgot password | ✅ INFERRED | ForgotPassword.jsx calls `auth.resetPasswordForEmail()` |
| Session persistence | ✅ INFERRED | `supabase.auth.getSession()` on app mount |
| Logout | ✅ INFERRED | `auth.signOut()` referenced in multiple pages |

---

## 2. Point Assessment (Core Scan)

| Step | Status | Evidence |
|---|---|---|
| Map renders with satellite layer | ✅ VERIFIED | Screenshot 10-map.png shows Leaflet map |
| Click to place marker | ✅ INFERRED | Leaflet click handler in SmartGridMap |
| Coordinate input (manual) | ✅ INFERRED | Coordinate input fields in SmartGridMap |
| Mineral selector | ✅ INFERRED | Mineral dropdown referenced in component |
| POST /api/analyze | ✅ INFERRED | Direct fetch call in SmartGridMap |
| Scan result display | ✅ INFERRED | Result panel renders indicators |
| ML prospectivity score | ⚠️ PARTIAL | Backend returns ML_Prospectivity_Score; requires venv312 backend |
| Scan history saved | ✅ INFERRED | Supabase `search_history` table write |

---

## 3. Polygon Assessment

| Step | Status | Evidence |
|---|---|---|
| Draw polygon on map | ✅ INFERRED | leaflet-draw integrated |
| Polygon scan trigger | ✅ INFERRED | POST /api/analyze with polygon parameter |
| Area calculation | ✅ INFERRED | Haversine-based area in component |
| Polygon result display | ✅ INFERRED | Same result panel as point |

---

## 4. Scientific Indicators

| Indicator | Returned by backend | Displayed to user |
|---|---|---|
| Iron Oxide Index | ✅ | ✅ |
| Hydroxyl Index | ✅ | ✅ |
| Silica Index | ✅ | ✅ |
| SAR Structure Index | ✅ | ✅ |
| Thermal Anomaly | ✅ | ✅ |
| NDVI Anomaly | ✅ | ✅ |
| Lineament Density | ✅ | ✅ |
| TRI, TPI, Slope, Elevation | ✅ | ✅ |
| TWI (new) | ✅ (after backend restart) | ✅ |
| Curvature, Northness | ✅ (after backend restart) | ✅ |
| WC_Tree_Fraction etc. | ✅ (after backend restart) | ✅ |
| ML_Prospectivity_Score | ✅ (requires venv312) | ✅ |
| WORLDCOVER_URBAN interference | ✅ | ⚠️ Advisory only |
| Confidence (ECI) | ✅ | ✅ |

---

## 5. JORC Report Generation

| Step | Status | Evidence |
|---|---|---|
| Access /jorc | ✅ VERIFIED | Screenshot 12-jorc.png |
| POST /api/generate_jorc_report | ✅ INFERRED | Fetch call in JORC.jsx |
| AI-generated sections (Claude/Groq) | ✅ INFERRED | jorc_reporter.py confirmed real AI calls |
| 23-section report structure | ✅ INFERRED | Backend generates full JORC structure |
| Spectral index charts | ✅ INFERRED | Chart.js rendering in JORC.jsx |
| PDF export (html2canvas + jsPDF) | ✅ INFERRED | jsPDF code present |
| ML score in report | ✅ INFERRED | jorc_reporter.py includes ML evidence class |
| WorldCover interference flags | ✅ INFERRED | WC fields passed to jorc_reporter.py |

---

## 6. NI 43-101 Report Generation

| Step | Status | Evidence |
|---|---|---|
| Access NI43101 | ⚠️ Modal only | No /ni43101 route — only via /map scan history |
| POST /api/generate_ni43101_report | ✅ INFERRED | Fetch call in NI43101.jsx |
| Full report generation | ✅ INFERRED | ni43101_reporter.py confirmed |
| PDF export | ✅ INFERRED | Same pattern as JORC |
| Direct URL sharing | ❌ MISSING | No standalone route |

---

## 7. XELTIS STANDARD Report

| Step | Status | Evidence |
|---|---|---|
| Access /xeltis-standard | ✅ INFERRED | Route exists in App.jsx |
| 3-step pipeline | ✅ INFERRED | XeltisStandard.jsx uses scan → generate_all → retrieve |
| 20-pillar assessment | ✅ INFERRED | xeltis_standard.py confirmed (677 criteria) |
| hardcoded test email | ⚠️ BUG | `email: 'test@xeltis.org'` default |

---

## 8. PDF and Word Exports

| Feature | Status | Notes |
|---|---|---|
| JORC PDF | ✅ INFERRED | jsPDF in JORC.jsx |
| NI43101 PDF | ✅ INFERRED | jsPDF in NI43101.jsx |
| XELTIS STANDARD PDF | ✅ INFERRED | xeltis_export.py (WeasyPrint/LibreOffice) |
| Word/DOCX export | ✅ INFERRED | /api/ai/generate-docx endpoint exists |
| PowerPoint export | ✅ INFERRED | /api/ai/generate-pptx endpoint exists |

---

## 9. Payments and Subscriptions

| Flow | Status | Evidence |
|---|---|---|
| Stripe checkout session creation | ✅ Backend complete | /api/payments/create-checkout |
| Webhook handling | ✅ Backend complete | /api/payments/webhook with sig verification |
| Subscription status check | ✅ Backend complete | /api/payments/subscription-status |
| Frontend CTA → checkout | ❌ MISSING | Zero frontend pages call create-checkout |
| Self-serve subscription | ❌ BROKEN | Requires email contact |

---

## 10. AI Assistant

| Feature | Status | Evidence |
|---|---|---|
| XeltisAI chat page | ✅ Built | XeltisAI.jsx — complete implementation |
| Multi-modal chat | ✅ INFERRED | File upload, voice input (Web Speech API) |
| Document generation (DOCX, PPT) | ✅ INFERRED | API calls in XeltisAI.jsx |
| Email sending | ✅ INFERRED | /api/ai/send-email |
| Deploy custom AI | ✅ INFERRED | Supabase `deployed_ais` table |
| **Accessible from navigation** | ❌ UNROUTED | No route in App.jsx |

---

## 11. Field Exploration

| Feature | Status | Evidence |
|---|---|---|
| Access /field | ✅ VERIFIED | Screenshot 13-field.png |
| GPS location capture | ✅ INFERRED | navigator.geolocation.watchPosition |
| Record observation | ✅ INFERRED | POST /api/field/observations |
| Upload photo | ✅ INFERRED | File upload in FieldIntelligence.jsx |
| Offline state detection | ✅ INFERRED | Online/offline event handler |
| Distance to waypoint | ✅ INFERRED | Haversine calculation |

---

## 12. Scientific Equipment Connectivity

| Feature | Status | Evidence |
|---|---|---|
| Access /devices | ✅ VERIFIED | Screenshot 16-devices.png |
| Adapter status polling | ✅ INFERRED | 5-second poll in DeviceDashboard |
| BLE/MQTT/OPC-UA/Modbus | ⚠️ SKELETON | Libraries in requirements.txt; no hardware drivers |
| XRF spectrometer connect | ❌ NOT AVAILABLE | xeltis_connect.py is registry only |
| Lab file upload | ✅ INFERRED | POST /api/adapters/lab-upload |
| Manual reading entry | ✅ INFERRED | POST /api/adapters/validate |

---

## 13. Underground Intelligence

| Feature | Status | Notes |
|---|---|---|
| Gas monitoring | ⚠️ SIMULATED | SIMULATION_MODE=True in xeltis_underground.py |
| Positioning (UWB/IMU/LiDAR) | ⚠️ SIMULATED | Returns simulated coordinates |
| Gas thresholds | ✅ Real standards | ACGIH/OSHA/MSHA values are correct |
| Physical sensors | ❌ Not connected | No hardware |

---

## 14. Digital Twin

| Feature | Status | Evidence |
|---|---|---|
| Access /twin | ✅ VERIFIED | Screenshot 14-twin.png |
| Three.js 3D scene | ✅ INFERRED | OrbitControls, voxel rendering |
| Demo scene (default) | ✅ INFERRED | `buildDemoScene()` runs on load (`isDemo=true`) |
| Real project data | ⚠️ PARTIAL | Only loads after user enters project ID |
| IDW block interpolation | ✅ INFERRED | xeltis_twin.py confirmed |

---

## 15. Risk Assessment / Defense

| Feature | Status | Notes |
|---|---|---|
| Access /defense | ✅ VERIFIED | Screenshot 19-defense.png |
| Defense report generation | ⚠️ PARTIAL | defense_reporter.py uses AI, may retain gold-centric assumptions |
| /cuas | ✅ INFERRED | cuas_engine.py loaded |

---

## 16. Traceability and Evidence Management

| Feature | Status | Evidence |
|---|---|---|
| Access /chain | ✅ VERIFIED | Screenshot 15-chain.png |
| SHA-256 hash chain | ✅ INFERRED | xeltis_chain.py confirmed real implementation |
| Chain verification | ✅ INFERRED | /api/chain/verify/{id} |
| CSV export | ✅ INFERRED | EvidenceChain.jsx |
| "NOT a blockchain" disclosure | ✅ | IS_DISTRIBUTED_BLOCKCHAIN=False — honest |
| /api/trace (traceability) | ✅ INFERRED | xeltis_trace.py confirmed |
| Traceability UI page | ❌ MISSING | No frontend page for /api/trace |

---

## 17. Browser Errors and Known Issues

| Issue | Location | Severity |
|---|---|---|
| Hardcoded legacy access codes in JS bundle | SmartGridMap.jsx line 49 | CRITICAL |
| `email: 'test@xeltis.org'` default in XELTIS STANDARD | XeltisStandard.jsx | HIGH |
| XeltisAI unrouted | App.jsx | HIGH |
| GeoAI unrouted | App.jsx | HIGH |
| NI43101 no standalone route | App.jsx | HIGH |
| Investment page shows hardcoded demo data | Investment.jsx | HIGH |
| Pricing CTAs are dead buttons | Pricing.jsx | CRITICAL |
| Three.js loaded globally (not lazy) | index.html | MEDIUM |
| Chart.js double-loaded (CDN + npm) | index.html + package.json | MEDIUM |
| Sidebar.jsx links to .html files (not React Router) | Sidebar.jsx | MEDIUM |
| SmartGridMap.jsx.bak in source tree | src/pages/ | LOW |
| App init message in French | App.jsx | LOW |

---

## 18. Simulated vs Physically Validated Features

| Feature | Classification |
|---|---|
| Satellite scan (/api/analyze) | Real — Google Earth Engine |
| JORC/NI43-101 AI report | Real — Claude/Groq AI, but E0 screening only |
| ML prospectivity score | Real — but PILOT_E0, uncalibrated |
| SHA-256 evidence chain | Real — but not distributed blockchain |
| Field GPS observations | Real |
| Financial IRR/Monte Carlo | Real computation — illustrative inputs |
| Digital Twin | Real Three.js + IDW — demo default |
| Device connectivity | Skeleton — no hardware |
| Underground positioning | DECLARED SIMULATION |
| Investment portal data | HARDCODED MOCK |
| Commodity prices | Real API (ScraperAPI) |
| Payment checkout | Real backend — frontend disconnected |
