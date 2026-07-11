# Nova7 Mining — Claude Code Rules

## Branch Strategy

```
main   ← production only (what runs on Cloud Run)
dev    ← integration/staging (tested locally, not yet released)
feature/<name>  ← one branch per feature or fix
```

### Rules (non-negotiable)
- **Never commit directly to `main`**. All work goes on a `feature/` branch first.
- **Never deploy from `main` manually** — use `./deploy.sh` which enforces branch checks.
- Merge path: `feature/xxx` → `dev` (test) → `main` (deploy).
- A feature branch is merged to `dev` only after it works end-to-end in the browser.
- `dev` is merged to `main` only when the full test checklist passes (see below).

### Test checklist before merging dev → main
- [ ] Scan runs and returns results for a single point
- [ ] Scan runs and returns results for a multi-point polygon
- [ ] JORC report generates with real spectral values (Iron/Silica non-zero)
- [ ] NI 43-101 report generates with ECI reflecting actual scan data
- [ ] PDF export captures the full report
- [ ] No console errors in the browser

## Deploy
Always use `./deploy.sh` from the repo root. It refuses to deploy from any branch except `main`.

```bash
./deploy.sh backend    # deploys nova7-backend
./deploy.sh frontend   # deploys xeltis-frontend
./deploy.sh all        # deploys both
```

## Project URLs
- Frontend: https://xeltis-frontend-382117221028.us-central1.run.app
- Backend:  https://nova7-backend-382117221028.us-central1.run.app
- GCP Project: white-setting-405903
- GCP Account: michael@worlddisastercenter.org

## Key files
- Backend entry: `app.py`
- NI 43-101 reporter: `ni43101_reporter.py`
- JORC reporter: `jorc_reporter.py`
- Frontend map: `xeltis-web/src/pages/SmartGridMap.jsx`
- NI 43-101 UI: `xeltis-web/src/pages/NI43101.jsx`
- JORC UI: `xeltis-web/src/pages/JORC.jsx`

## Important data pipeline
Scan result structure from `/api/analyze`:
```
data.analysis.Confidence          → overall MCDA confidence %
data.analysis.Indicators.Iron     → Fe-oxide spectral index
data.analysis.Indicators.Silica   → silicification index
data.analysis.Indicators.Structure → SAR structural complexity
data.analysis.Indicators.Active_Tuning_Profile
data.analysis.Indicators.Deposit_Type
data.analysis.Depth_Estimate.Depth_m
data.analysis.Depth_Estimate.Estimated_Tonnes
```
NI43101.jsx and JORC.jsx must read from `.Indicators.*` not directly from `.analysis.*`.
