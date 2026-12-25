# Outstanding Tasks — Prioritised

**Generated:** 2026-12-25

---

## Priority 1 — CRITICAL (do first, before next customer session)

### P1.1 — Push local codebase to GitHub
**Risk:** 443 commits exist only on this computer. Any disk failure = total loss.
```bash
git push origin main:local-main-backup-20261225
git push origin feature/android-v3-assets
```

### P1.2 — Verify user_trials Supabase table
**Risk:** Free trial system non-functional without it. First paid customer blocked.
```sql
-- Paste into Supabase SQL Editor (project: weabfpujnqiefcoypybf)
-- File: supabase/migrations/20261216_user_trials.sql
```
Then test: `curl -H "Authorization: Bearer <token>" https://nova7-backend-382117221028.us-central1.run.app/api/trial-status`

### P1.3 — Merge feature/android-v3-assets → main → deploy
```bash
git checkout main
git merge feature/android-v3-assets
# Test locally first
./deploy.sh frontend  # (backend unchanged — android doesn't affect backend)
```

---

## Priority 2 — HIGH (before APL0325 polygon delivery)

### P2.1 — Receive APL0325 polygon from Yami Gemstone Lab
**Action:** Contact customer. Request GeoJSON or KML file of their 258.73 km² concession.  
**Impact:** Unlocks full analysis (raises readiness from 54 → ~78/100).

### P2.2 — Run Malawi baseline scan on valid land point
**Current issue:** Baseline scan landed on water (Lake Malawi). Need inland point.  
**Recommended point:** APL0325-B1: lat=-14.26, lng=35.27 (central concession estimate)
```bash
curl -X POST https://nova7-backend-382117221028.us-central1.run.app/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"lat":-14.26,"lng":35.27,"target_mineral":"gold"}'
```

### P2.3 — Browser test new production routes
Test these in production browser:
- https://app.xeltis.org/developer
- https://app.xeltis.org/api-docs
- https://app.xeltis.org/map-catalogue
- https://app.xeltis.org/maps

---

## Priority 3 — MEDIUM (before enterprise launch)

### P3.1 — Verify EE credential rotation
Earth Engine credentials may need rotation. Check with the GCP credential owner.

### P3.2 — Phased programme / equipment UI integration
Backend endpoints deployed (`/api/project/:id/programme`, `/api/project/:id/equipment`).  
Frontend UI integration not yet built into SmartGridMap or project page.

### P3.3 — Generate priority maps M01–M08
Maps are catalogued but most not yet generated. M01–M08 (most commercially important) should be generated first.

### P3.4 — Supabase RLS formal security audit
Row-level security policies exist but have not been formally audited. Should be reviewed before enterprise customer onboarding.

### P3.5 — user_trials quota enforcement edge cases
- Failed scan: does it charge the quota? Not verified.
- Concurrent scans: not protected against race conditions.

---

## Priority 4 — LOW (longer-term roadmap)

| Task | Notes |
|------|-------|
| OpenAPI spec generation | Manual docs work for now |
| Commodity-specific ML models | HMS, kimberlite, REE models separate from gold |
| SDK (actual implementation) | Currently marked "planned" only |
| Drone integration | Architecture defined; not implemented |
| Connect Box end-to-end test | Simulators exist; real hardware test pending |
| GIS export (shapefile/GeoTIFF) | Code exists; not tested |
| ProjectIntelligence UI | Backend exists; frontend not built |
| Android Play Store release | v3.0.0 committed; needs Play Store submission |
| Calibrated ML probabilities | Current probabilities uncalibrated |
| Africa false positive characterization | Only 12 holdout negatives — insufficient |

---

## Post-APL0325 Polygon Checklist

When the polygon arrives from Yami Gemstone Lab:

1. Store polygon securely (do not commit to public docs)
2. Run estimate: `POST /api/concession/estimate` with polygon GeoJSON
3. Verify tile count (~26 tiles expected for 258.73 km²)
4. Run full analysis: `POST /api/concession/analyze`
5. Generate JORC report with real data
6. Generate NI 43-101 report with real data
7. Generate XELTIS STANDARD assessment
8. Export GIS data
9. Prepare investor package
10. Mark A01, A02, A26, A27, A28 as PASSED in acceptance matrix
