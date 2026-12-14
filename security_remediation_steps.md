# Security Remediation Steps — XELTIS / Nova7 Mining

**Classification:** Internal — Security Sensitive  
**Last Updated:** 2026-12-12  
**Status:** PARTIALLY COMPLETE — GCP key revocation BLOCKED (see below)

---

## 1. Exposed Credentials Inventory

The following credentials were committed to git history across 354 commits (162 total findings by gitleaks).

### Critical — GCP Service Account Private Key (ACTIVE, UNREVOKED)

| Field | Value |
|-------|-------|
| Service Account | `earth-engine-service-account@jovial-style-470913-i9.iam.gserviceaccount.com` |
| Key ID | `2fa18b2326a266ab42c57fc9289156953fdc8d80` |
| GCP Project | `jovial-style-470913-i9` |
| Exposed Since | Initial repository commit |
| Status | **ACTIVE — NOT YET REVOKED** |
| Revocation blocked by | `iam.serviceAccountKeys.delete` permission denied for all available CLI accounts |
| Impact | Full Earth Engine API access under this service account |

**Required manual action — cannot be automated:**
1. Log into GCP Console: https://console.cloud.google.com
2. Project: `jovial-style-470913-i9`
3. Navigate: IAM & Admin → Service Accounts → `earth-engine-service-account@...`
4. Click: Keys tab → Find key ending in `...2a2` → Delete
5. Confirm deletion
6. Create new key → Store in Google Secret Manager (NOT in source)
7. Update Cloud Run env var `EE_CREDENTIALS` with new key
8. Redeploy backend

**Who must act:** Owner of GCP project `jovial-style-470913-i9`

### High — Supabase Service Role JWT

| Field | Value |
|-------|-------|
| Credential type | Supabase service role JWT |
| Supabase project | `weabfpujnqiefcoypybf` |
| Exposed in | `seed_madini.mjs`, `seed_madini_covers.mjs`, `SurveyDashboard.jsx`, git history |
| Status | **Frontend exposure FIXED** (JWTs replaced with env vars in source) |
| Git history | Still present in prior commits |
| Impact | Bypasses Row Level Security on all Supabase tables |

**Immediate action required:**
1. Log into Supabase dashboard for project `weabfpujnqiefcoypybf`
2. Settings → API → Service Role key → Rotate (generates new key)
3. Update `SUPABASE_SERVICE_ROLE_KEY` environment variable everywhere it is used
4. Do NOT put the new key in any source file

### High — Zoom OAuth Credentials

| Credentials | `ZOOM_CLIENT_ID`, `ZOOM_CLIENT_SEC`, `ZOOM_ACCOUNT_ID`, `ZOOM_HOOK_SECRET` |
|-------------|-------------|
| Status | FIXED in source (empty string defaults) |
| Git history | Still present in prior commits |
| Action | Rotate via Zoom Marketplace app settings |

### Medium — Resend API Key

| Credential | `RESEND_API_KEY_REDACTED` |
|------------|------------------------------------------|
| Status | FIXED in source (empty string defaults) |
| Git history | Still present |
| Action | Revoke in Resend dashboard → Settings → API Keys |

### Medium — ScraperAPI Key

| Credential | `bfb6c131cdaf35ab77300aeda06c47a5` |
|------------|-------------------------------------|
| Status | FIXED in source (empty string defaults) |
| Git history | Still present |
| Action | Revoke in ScraperAPI dashboard → Settings |

### Medium — Skyhol API Key

| Credential | `XLTMKT-94AFAB79-A33C-47D0-8141-90A0AC089CC6` |
|------------|------------------------------------------------|
| Status | FIXED in source (empty string defaults) |
| Git history | Still present |
| Action | Contact Skyhol to revoke and reissue |

### Low — Google Maps Browser Key

| Credential | `AIzaSyDF1CiUWYi9deNf5UX0Incd0sp3gll_UGY` |
|------------|----------------------------------------------|
| Status | FIXED in source (moved to `VITE_GOOGLE_MAPS_KEY` env var) |
| Note | Browser-restricted keys are designed to be public in client code, but should still be rotated if exposed |
| Action | Restrict key to specific referrers in GCP Console → APIs & Services → Credentials |

---

## 2. Git History Remediation

### Current state

```
162 credential findings across 354 commits
Tool: gitleaks detect --no-git (working tree clean as of 2026-12-12)
Git history: NOT yet cleaned
```

### Procedure (DO NOT EXECUTE without explicit authorization)

**Prerequisites:**
1. All collaborators must be warned — history rewrite will require force-push
2. Create a backup: `git bundle create nova7_backup_$(date +%Y%m%d).bundle --all`
3. All open branches and PRs must be rebased after rewrite

**Step 1 — Install BFG:**
```bash
brew install bfg
```

**Step 2 — Mirror clone:**
```bash
git clone --mirror git@github.com:ORG/nova7-mining.git nova7-mirror.git
cd nova7-mirror.git
```

**Step 3 — Remove specific files from history:**
```bash
bfg --delete-files "ee_creds.json"
bfg --delete-files "ee_creds_base64.txt"
bfg --delete-files "jovial-*.json"
bfg --delete-files "play-store-key.json"
```

**Step 4 — Replace secret strings (do NOT print them here):**
```bash
# Create replacements.txt with one entry per line: SECRET_VALUE==>REDACTED
bfg --replace-text replacements.txt
```

**Step 5 — Clean and push:**
```bash
git reflog expire --expire=now --all
git gc --prune=now --aggressive
git push --force
```

**Step 6 — Collaborator recovery:**
```bash
# Every collaborator must run:
git fetch --all
git checkout main
git reset --hard origin/main
```

**AUTHORIZATION REQUIRED:** This rewrite will alter every commit SHA in the repository. All existing pull requests, CI references, and release tags will reference orphaned commits. Confirm before proceeding.

---

## 3. Environment Variables Required for Production

The following environment variables must be set in Cloud Run (NOT in source code):

| Variable | Service | Required for |
|----------|---------|-------------|
| `EE_CREDENTIALS` | Cloud Run (backend) | Earth Engine satellite data |
| `GROQ_API_KEY` / `GROK_API_KEY_2` | Cloud Run | AI summaries |
| `ANTHROPIC_API_KEY` | Cloud Run | Claude AI features |
| `SUPABASE_URL` | Cloud Run | Database |
| `SUPABASE_SERVICE_ROLE_KEY` | Cloud Run | Admin DB operations |
| `STRIPE_SECRET_KEY` | Cloud Run | Payments |
| `STRIPE_WEBHOOK_SECRET` | Cloud Run | Stripe webhooks |
| `RESEND_API_KEY` | Cloud Run | Email delivery |
| `ZOOM_ACCOUNT_ID` | Cloud Run | Meeting transcripts |
| `ZOOM_CLIENT_ID` | Cloud Run | Zoom OAuth |
| `ZOOM_CLIENT_SEC` | Cloud Run | Zoom OAuth |
| `ZOOM_HOOK_SECRET` | Cloud Run | Zoom webhooks |
| `SCRAPERAPI_KEY` | Cloud Run | Commodity price scraping |
| `SKYHOL_API_KEY` | Cloud Run | Delivery integration |
| `GOOGLE_MAPS_KEY` (server-side) | Cloud Run | Map tiles |
| `VITE_GOOGLE_MAPS_KEY` | Frontend build | Google Maps in browser |
| `EXPO_PUBLIC_SUPABASE_ANON_KEY` | Android build | Mobile auth |
| `EXPO_PUBLIC_SUPABASE_URL` | Android build | Mobile DB |
| `SUPABASE_SERVICE_ROLE_KEY` | Seed scripts only | LMS seeding (never in app) |

### Setting env vars in Cloud Run (gcloud CLI):

```bash
gcloud run services update nova7-backend \
  --region us-central1 \
  --update-env-vars "RESEND_API_KEY=re_..." \
  --project white-setting-405903
```

**Never set env vars by editing source files or docker files.**

---

## 4. Pre-Deployment Security Checklist

Before deploying to production:

- [ ] GCP Earth Engine service account key revoked and replaced via Secret Manager
- [ ] Supabase service role key rotated
- [ ] Zoom credentials rotated
- [ ] Resend API key rotated
- [ ] ScraperAPI key rotated
- [ ] All env vars set in Cloud Run via gcloud CLI or Secret Manager
- [ ] `gitleaks protect --staged` pre-commit hook active on all developer machines
- [ ] Git history rewrite authorized, executed, and all collaborators rebased
- [ ] Supabase service role key confirmed absent from all frontend/mobile bundles
- [ ] No hardcoded API key defaults in any Python/JS/MJS source file (gitleaks clean)
- [ ] `.env` files confirmed gitignored
- [ ] Android play-store-key.json confirmed gitignored

---

## 5. Remaining Risk Assessment

| Item | Risk | Residual risk after source fix | Notes |
|------|------|-------------------------------|-------|
| EE private key in git history | CRITICAL | HIGH until history rewrite + key revocation | Most urgent item |
| Supabase service role JWT in git history | HIGH | MEDIUM until history rewrite + key rotation | Rotate key immediately |
| Zoom credentials in git history | HIGH | MEDIUM | Rotate via Zoom Marketplace |
| Resend key in git history | MEDIUM | LOW after rotation | Key likely already rate-limited by now |
| Scraperapi key in git history | MEDIUM | LOW after rotation | Commercial scraping key |
| Google Maps browser key | LOW | LOW (browser keys are restrictable) | Add HTTP referrer restriction |
| Android play-store-key.json on disk | HIGH | LOW (gitignored, not shared) | Store in a password manager |
