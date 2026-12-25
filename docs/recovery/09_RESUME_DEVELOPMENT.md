# Resume Development Guide

**Generated:** 2026-12-25  
**Purpose:** Exact commands to resume development after shutdown or on another machine.

---

## Environment Requirements

| Requirement | Version | Notes |
|------------|---------|-------|
| Python | 3.12 (preferred) or 3.11 | Use venv312 (homebrew) |
| Node.js | v18+ | For frontend |
| npm | v9+ | Frontend package manager |
| gcloud CLI | Latest | For Cloud Run deployment |
| Supabase CLI | Latest | For migrations |
| git | Any | |
| GCP account | michael@worlddisastercenter.org | For deployment |

---

## Clone and Set Up (new machine)

```bash
# 1. Clone
git clone https://github.com/sapiensunocha/nova7-sapiens.git
cd nova7-sapiens

# IMPORTANT: origin/main is 443 commits behind local main.
# After pushing the backup (see step below), clone will give you all commits.
# Until then, you must use the local machine or restore from backup.

# 2. Backend environment
python3.12 -m venv venv312
source venv312/bin/activate
pip install -r requirements.txt

# 3. Frontend environment
cd xeltis-web
npm install
cd ..

# 4. Environment variables (get values from GCP Secret Manager)
# DO NOT commit these. Use Secret Manager in production.
# For local dev, create xeltis-web/.env.local with:
# VITE_SUPABASE_URL=https://weabfpujnqiefcoypybf.supabase.co
# VITE_SUPABASE_ANON_KEY=<from Secret Manager>
# VITE_API_URL=http://localhost:8080

# 5. Backend secrets for local dev (DO NOT commit)
# EE_CREDENTIALS — Google Earth Engine service account JSON (base64)
# GEMINI_API_KEY, GROQ_API_KEY — AI providers
# SUPABASE_SERVICE_ROLE_KEY — Supabase service role
# See deploy.sh for the full list of required secrets
```

---

## Start Local Development

```bash
# Backend
source venv312/bin/activate
python app.py
# Backend runs on http://localhost:8080

# Frontend (new terminal)
cd xeltis-web
npm run dev
# Frontend runs on http://localhost:5173
```

Or use the convenience script if it exists:
```bash
./start-backend.sh   # auto-selects venv312 or venv311
```

---

## First Action After Resuming

**PUSH LOCAL WORK TO GITHUB FIRST:**
```bash
# Back up all local commits (SAFE — doesn't touch origin/main)
git push origin main:local-main-backup-20261225
git push origin feature/android-v3-assets
```

Then continue development:
```bash
# Check outstanding tasks
cat docs/recovery/08_OUTSTANDING_TASKS.md

# Highest priority: verify user_trials table
# Apply supabase/migrations/20261216_user_trials.sql in Supabase Dashboard

# Then merge android feature branch
git checkout main
git merge feature/android-v3-assets
git push origin main:local-main-backup-$(date +%Y%m%d)
```

---

## Key File Locations

| Purpose | File |
|---------|------|
| Backend entry point | `app.py` |
| Scientific core | `gold.py` (190KB) |
| Geo intelligence | `geo_intelligence.py` |
| ML prospectivity | `prospectivity_ml.py` |
| Commodity registry | `commodity_registry.py` |
| JORC reporter | `jorc_reporter.py` |
| NI 43-101 reporter | `ni43101_reporter.py` |
| XELTIS STANDARD | `xeltis_standard.py` |
| Representative engine | `representative_engine.py` |
| Frontend map | `xeltis-web/src/pages/SmartGridMap.jsx` |
| Frontend JORC | `xeltis-web/src/pages/JORC.jsx` |
| Frontend NI43-101 | `xeltis-web/src/pages/NI43101.jsx` |
| Developer portal | `xeltis-web/src/pages/XeltisAPI.jsx` |
| Implementation status | `docs/IMPLEMENTATION_MATRIX.md` |
| Malawi requirements | `docs/customer-validation/malawi-apl0325/` |
| This recovery package | `docs/recovery/` |

---

## Deploy Commands

```bash
# Always deploy from main only
git checkout main
./deploy.sh backend    # nova7-backend
./deploy.sh frontend   # xeltis-frontend
./deploy.sh all        # both
```

---

## Branch Strategy

```
main   ← production (merge here before deploying)
dev    ← staging/integration
feature/<name>  ← one branch per feature
```

Rule: never commit directly to main. Work on feature/* → merge to dev → test → merge to main → deploy.

---

## Telling a New Claude Session What To Do

Paste this into the first message:
```
I'm resuming XELTIS AI development. Read docs/recovery/ to understand the full project context.
Most critical: docs/recovery/00_MASTER_RECOVERY_INDEX.md, then 05_LOCAL_REMOTE_COMPARISON.md (git push needed), then 08_OUTSTANDING_TASKS.md for what to do next.
Current branch: feature/android-v3-assets. Local main is 443 commits ahead of GitHub — push backup first.
```

---

## Supabase Project

| Field | Value |
|-------|-------|
| Project ref | weabfpujnqiefcoypybf |
| Dashboard | https://app.supabase.com/project/weabfpujnqiefcoypybf |
| URL | https://weabfpujnqiefcoypybf.supabase.co |
| Pending migration | supabase/migrations/20261216_user_trials.sql |
