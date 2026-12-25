# XELTIS AI — Master Recovery Index

**Generated:** 2026-12-25  
**Purpose:** Complete recovery guide — allows a new Claude Code session to resume without prior conversation context.

---

## Document Index

| File | Contents |
|------|----------|
| [01_ORIGINAL_INSTRUCTIONS.md](01_ORIGINAL_INSTRUCTIONS.md) | Recovered engineering directives and their sources |
| [02_LAST_SESSION_CHECKPOINT.md](02_LAST_SESSION_CHECKPOINT.md) | Exact state when last session stopped |
| [03_IMPLEMENTATION_STATUS.md](03_IMPLEMENTATION_STATUS.md) | Full feature implementation status |
| [04_MALAWI_REQUIREMENTS.md](04_MALAWI_REQUIREMENTS.md) | Yami Gemstone Lab / APL0325 requirements and status |
| [05_LOCAL_REMOTE_COMPARISON.md](05_LOCAL_REMOTE_COMPARISON.md) | Git repository divergence analysis — CRITICAL |
| [06_PRODUCTION_DEPLOYMENT_STATUS.md](06_PRODUCTION_DEPLOYMENT_STATUS.md) | Live platform verification |
| [07_TEST_AND_VALIDATION_STATUS.md](07_TEST_AND_VALIDATION_STATUS.md) | Test results and scientific validation |
| [08_OUTSTANDING_TASKS.md](08_OUTSTANDING_TASKS.md) | Prioritised outstanding work |
| [09_RESUME_DEVELOPMENT.md](09_RESUME_DEVELOPMENT.md) | Exact commands to resume development |
| [10_SAFE_SHUTDOWN_REPORT.md](10_SAFE_SHUTDOWN_REPORT.md) | Final shutdown verification |

---

## Critical Alert

**443 local commits on `main` have NEVER been pushed to GitHub (origin).**  
GitHub `origin/main` is at commit `fbd16548` (old CORS fix).  
Local `main` is at commit `45086631` (Dec 19 — Representatives CV).  
**All development work since the early project phase exists only on this machine.**

See [05_LOCAL_REMOTE_COMPARISON.md](05_LOCAL_REMOTE_COMPARISON.md) for the full analysis and push instructions.

---

## Quick Orientation

- **Platform:** XELTIS AI — AI mineral intelligence (satellite + field + reporting)
- **Frontend:** https://app.xeltis.org (Cloud Run — deployed Dec 19 2026)
- **Backend:** https://nova7-backend-382117221028.us-central1.run.app (48 engines active)
- **GitHub:** https://github.com/sapiensunocha/nova7-sapiens (WARNING: 443 commits behind local)
- **GCP Project:** white-setting-405903
- **Backend revision:** nova7-backend-00120-5ds (deployed 2026-12-19T09:49)
- **ML model:** Ensemble_Top3 — LOCBO ROC-AUC 0.826, holdout 0.897 — DEPLOYED
- **Malawi readiness:** 54/100 (scorecard as of Dec 17)
- **Active branch:** feature/android-v3-assets (8 commits, NOT merged to main)
- **Local branches:** 35+ feature branches — see `git branch -avv`
