# Production Deployment Status

**Generated:** 2026-12-25  
**Verified by:** Live HTTP checks + gcloud CLI

---

## Live Platform

| Service | URL | Status |
|---------|-----|--------|
| Frontend | https://xeltis-frontend-382117221028.us-central1.run.app | ✅ LIVE |
| Frontend (domain) | https://app.xeltis.org | ✅ LIVE |
| Backend | https://nova7-backend-382117221028.us-central1.run.app | ✅ LIVE |
| Backend health | /health → `{"cloud_ready":true,"engines_active":48}` | ✅ 48 engines |

---

## Backend Deployment

| Field | Value |
|-------|-------|
| Revision | nova7-backend-00120-5ds |
| Deployed | 2026-12-19T09:49:38 UTC |
| Source commit | Last code change before deploy was `45086631` (Dec 19 04:35 EST) |
| Project | white-setting-405903 |
| Region | us-central1 |
| Min instances | 1 (always warm) |
| Engines active | 48 |

**What is deployed:** Everything up to and including the Representatives CV download (Dec 19 commit `45086631`). This IS the same as local `main`.

**What is NOT deployed:**
- The Android v3.0.0 changes (feature/android-v3-assets — mobile app only, doesn't affect backend directly)
- Any remaining items from the Dec 17 outstanding list (items 19–23)

---

## Frontend Deployment

Frontend title: `NOVA7 — AI Mineral Intelligence Platform | JORC & NI 43-101 Reports | XELTIS`  
Status: ✅ Serving correctly

---

## Infrastructure

| Component | Provider | Status |
|-----------|---------|--------|
| Hosting | Google Cloud Run | ✅ |
| GCP Project | white-setting-405903 | ✅ |
| Database | Supabase (weabfpujnqiefcoypybf.supabase.co) | ✅ (assumed from config) |
| Auth | Supabase Auth | ✅ |
| Secrets | GCP Secret Manager | ✅ |
| Earth Engine | Google Earth Engine | ✅ (EE credentials in Secret Manager) |
| Heroku | damp-fjord-30914 | ⚠️ Exists — older version; not main platform |

---

## Deployment Gap Analysis

| Item | Local | Committed | Pushed | Deployed |
|------|-------|-----------|--------|---------|
| Representatives system | ✅ | ✅ | ❌ (not pushed to GitHub) | ✅ (deployed Dec 19 from local) |
| NDA system | ✅ | ✅ | ❌ | ✅ |
| ML Ensemble_Top3 | ✅ | ✅ | ❌ | ✅ |
| Malawi validation docs | ✅ | ✅ | ❌ | N/A (docs only) |
| Android v3.0.0 | ✅ | ✅ (feature branch) | ❌ | ❌ (mobile app — needs Play Store) |
| Platform assets (screenshots, logos) | ✅ | ✅ (feature branch) | ❌ | ❌ |

---

## Production Health Check (2026-12-25)

```
Backend /health → {"cloud_ready":true,"engines_active":48,"status":"Xeltis Master Engine Online"}
Frontend / → HTTP 200 — NOVA7 AI Mineral Intelligence Platform
Backend / → 404 (root not mapped — expected)
```

The platform is operational. No critical errors detected from health checks.

---

## Deployment Command (when ready)

```bash
# From local main (after merging feature/android-v3-assets)
git checkout main
git merge feature/android-v3-assets
./deploy.sh backend   # deploys nova7-backend
./deploy.sh frontend  # deploys xeltis-frontend
```
