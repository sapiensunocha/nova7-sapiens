# Free Trial System Validation

**Document:** 10_free_trial_validation.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17

---

## 1. Trial System Specification

| Parameter | Value |
|---|---|
| Trial duration | 14 calendar days from first scan |
| Included scans | 3 total (single-point only) |
| Reset policy | No reset — 3 scans total per account |
| Polygon/large scans | NOT included in trial |
| Report generation | Included (all 3 scans) |
| GIS export | Included |
| Auto-activation | On first scan (no manual activation required) |

---

## 2. Database Architecture

### user_trials Table

```sql
CREATE TABLE IF NOT EXISTS user_trials (
    email TEXT PRIMARY KEY,
    trial_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

**Current status: ❌ NOT CREATED in Supabase production**

All connection methods attempted:
- REST API (service role key) → cannot execute DDL
- Supabase CLI push → migration history mismatch with remote
- psql direct → "tenant not found" authentication error

**Resolution required:** Execute migration manually via Supabase Dashboard → SQL Editor:
```sql
CREATE TABLE IF NOT EXISTS user_trials (
    email TEXT PRIMARY KEY,
    trial_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS user_trials_email_idx ON user_trials (email);
```

### scan_credits Table (existing)

Tracks cumulative scan usage per user. Used by `_check_scan_access()` to count total scans.

---

## 3. Server-Side Enforcement (`gold.py`)

The `_check_scan_access(email)` function:

1. Queries `user_trials` for the email → `trial_started_at`
2. If no record → inserts now (first access; trial starts)
3. Computes `days_elapsed = now - trial_started_at`
4. Queries `scan_credits` for total scans used
5. Evaluates:
   - `trial_active = days_elapsed <= 14`
   - `scans_remaining = max(0, 3 - scans_used)`
   - `has_access = trial_active AND scans_remaining > 0`
6. If `has_access = False`:
   - `days_elapsed > 14` → HTTP 402, reason: `trial_expired`
   - `scans_used >= 3` → HTTP 402, reason: `quota_exceeded`

---

## 4. Frontend Trial Status Bar (SmartGridMap.jsx)

The `TrialStatusBar` component displays:
- Days remaining in trial (amber gradient)
- Scan usage dots (3 dots; filled = used)
- Upgrade CTA button linking to /pricing

Triggers:
- Fetches `GET /api/trial-status` on auth session load
- Refreshes after each successful scan
- Changes colour: amber (active) → red (expired/quota)

---

## 5. API Endpoints

| Endpoint | Description |
|---|---|
| `GET /api/trial-status` | Returns trial state for authenticated user |
| (embedded in `/api/analyze`) | `_check_scan_access()` called before every scan |

**Trial status response:**
```json
{
  "email": "user@example.com",
  "trial_active": true,
  "trial_started_at": "2026-12-15T09:23:00Z",
  "days_elapsed": 2,
  "days_remaining": 12,
  "scans_used": 1,
  "scans_remaining": 2,
  "has_access": true
}
```

---

## 6. Validation Test Matrix

| Test | Requirement | Status |
|---|---|---|
| T-TR-01 | First scan triggers trial start record | ❌ Blocked (table missing) |
| T-TR-02 | Trial status bar visible after login | ⚠️ Code written; table missing |
| T-TR-03 | Scan 1 of 3 decrements counter | ❌ Blocked |
| T-TR-04 | After 3 scans: 402 quota_exceeded | ❌ Blocked |
| T-TR-05 | After 15 days: 402 trial_expired | ❌ Blocked |
| T-TR-06 | Trial status endpoint returns correct JSON | ❌ Blocked |
| T-TR-07 | Polygon scan returns 402 (not included in trial) | ⚠️ Logic written |
| T-TR-08 | Upgrade CTA links to /pricing | ⚠️ Written; not tested |

**All trial tests blocked until `user_trials` table is created in Supabase.**

---

## 7. Yami Gemstone Lab Trial Eligibility

| Factor | Status |
|---|---|
| Account registered on app.xeltis.org | ✅ Confirmed |
| Trial not yet activated | ✅ No scans run on their account |
| Free trial applies to single-point scans | ✅ |
| Full 258.73 km² concession analysis | ❌ Requires paid polygon scan credit |
| Recommended entry point | Trial scan at APL0325-B1 (-14.26, 35.27) |
