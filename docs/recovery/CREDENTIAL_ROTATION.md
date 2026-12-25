# Credential Rotation Required

**Generated:** 2026-12-25  
**Priority:** IMMEDIATE — before resuming production use  
**Classification:** INTERNAL — do not commit credential values

---

## Why Rotation Is Required

The root `.env` file was tracked in git across 12 historical commits.  
Although git history has been sanitized (credentials removed via git-filter-repo),  
the **local backup bundle** (`Desktop/xeltis-ai-FULL-HISTORY-20261225.bundle`) retains the original history.  
Any copy of the repo made before this sanitization also retains them.

Rotate all keys below as a precaution. Production services will not be disrupted — all  
secrets are served via GCP Secret Manager; rotation updates the Secret Manager value only.

---

## Credentials to Rotate (names only — no values)

| Service | Secret Manager Key | Action |
|---------|-------------------|--------|
| Stripe LIVE secret key | `stripe-secret-key` | Rotate in Stripe Dashboard → Developers → API keys |
| Stripe LIVE webhook secret | `stripe-webhook-secret` | Rotate in Stripe Dashboard → Webhooks |
| Stripe publishable key | (frontend only — lower risk) | Rotate if concerned |
| Resend API key | (not in Secret Manager — update app.py) | Rotate in Resend Dashboard |
| Anthropic API key | (not in Secret Manager — update app.py if used) | Rotate in Anthropic Console |
| Groq API key | `groq-api-key` | Rotate in Groq Console |
| Google Gemini API key | `gemini-api-key` | Rotate in Google AI Studio |
| Supabase service role key | `supabase-service-role-key` | Rotate in Supabase Dashboard → Settings → API |
| Supabase anon key | `supabase-anon-key` | Rotate in Supabase Dashboard → Settings → API |
| Earth Engine credentials | `ee-credentials` | Rotate service account key in GCP IAM |
| Alchemy RPC key | `vite-alchemy-rpc` | Rotate in Alchemy Dashboard |

---

## How to Rotate (GCP Secret Manager)

```bash
# Update a secret value in Secret Manager (example for Stripe)
echo -n "sk_live_NEW_KEY_HERE" | gcloud secrets versions add stripe-secret-key \
  --data-file=- --project=white-setting-405903

# Cloud Run picks up the new version on next request (no redeploy needed)
```

---

## Local .env File

The local `.env` at `/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/.env` still contains  
the old key values and is used for local development only.  
After rotating each key, update the corresponding value in `.env` for local use.  
Never commit `.env` — it is in `.gitignore` and no longer tracked.

---

## Local Backup Bundle

Location: `/Users/sapiensndatabaye/Desktop/xeltis-ai-FULL-HISTORY-20261225.bundle`  
Size: 338 MB  
SHA256: `acb0f5757d179ac4412957e731df4b4340833e90eb6aaa989f336e2a2af90779`

This bundle contains the **unsanitized** history (credentials present).  
Move it to encrypted storage (encrypted disk image, encrypted USB, or encrypted cloud backup).  
Do not share this file or leave it on an unencrypted volume.

**To restore from bundle (if needed):**
```bash
git clone xeltis-ai-FULL-HISTORY-20261225.bundle xeltis-restored
cd xeltis-restored
git checkout main
```
