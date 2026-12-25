# Test and Validation Status

**Generated:** 2026-12-25

---

## API Acceptance Tests (Most Recent Run: 2026-12-17)

| Metric | Value |
|--------|-------|
| Total tests | 81 |
| Passed | 81 |
| Failed | 0 |
| Pass rate | 100% |

**Timeouts applied:**
- Single point scan: 60s
- Polygon scan: 120s
- Property analysis: 45s
- Deduplication: RUN_ID header

---

## ML Model Scientific Validation

| Model | Metric | Value | Status |
|-------|--------|-------|--------|
| MCDA baseline | ROC-AUC | 0.490 | ⚠️ Near-random — documented limitation |
| Logistic Regression | ROC-AUC | 0.633 | ⚠️ Acceptable — not deployed |
| Ensemble_Top3 (LOCBO CV) | ROC-AUC | 0.826 | ✅ Genuine geographic holdout |
| Ensemble_Top3 (holdout) | ROC-AUC | 0.897 | ✅ 152-record holdout, never used in tuning |

**Data leakage risk:** LOCBO uses 5 continental blocks. Spatial leakage within continents possible. Formally flagged as limitation.

**Training set:** 598 records (gold mine locations)  
**Holdout:** 152 records  
**Geographic coverage:** Global, gold-mine-biased  
**Commodity bias:** Gold model only — multi-commodity validation pending

---

## Global 10-Country Acceptance Tests (2026-12-17)

| Country | Lat | Lng | Confidence | ML Score | ML Class | Result |
|---------|-----|-----|-----------|---------|---------|--------|
| Malawi | -13.98 | 35.27 | 67% | 94 | Priority Target | ✅ |
| Guinea | 9.0 | -11.0 | 18% | 65 | Strong Anomaly | ✅ |
| DRC Katanga | -10.73 | 25.47 | 59% | 88 | Priority Target | ✅ |
| Ghana Obuasi | 6.2 | -1.68 | 62% | 87 | Priority Target | ✅ |
| Australia WA | -29.0 | 117.5 | 69% | 56 | Moderate Anomaly | ✅ |
| Canada Ontario | 48.4 | -81.3 | 20% | 58 | Moderate Anomaly | ✅ |
| Chile Atacama | -24.5 | -69.0 | 25% | 88 | Priority Target | ✅ |
| Brazil Para | -6.1 | -50.0 | 23% | 69 | Strong Anomaly | ✅ |
| Indonesia Sulawesi | -3.7 | 122.5 | 12% | 62 | Strong Anomaly | ✅ |
| USA Nevada | 40.5 | -116.5 | 34% | 79 | Priority Target | ✅ |

**Result: 10/10 PASS with ML scores active**

---

## Performance Benchmarks (2026-12-17)

| Metric | Value | Target | Status |
|--------|-------|--------|--------|
| Warm P95 response | 32.7s | < 60s | ✅ |
| Cold P95 response | 59.8s | < 120s | ✅ |
| EE cache | Active | — | ✅ |
| Parallelization | 3 threads | — | ✅ |
| 258.73 km² concession | ~3 min (4 tiles) | — | ✅ (architecture — not tested on real polygon) |

---

## E2E Playwright Tests

Screenshots captured (committed to feature/android-v3-assets):
- 17 desktop screenshots updated
- 3 mobile screenshots added (50-52)
- 72 production screenshots at 6 breakpoints (390/768/1024/1280/1440/1920) for 12 pages

**Last run:** 2026-12-22 (session 3)

---

## Security Tests

| Item | Status |
|------|--------|
| Cross-user trial-status leakage | ✅ Fixed Dec 17 |
| JWT email verification | ✅ Fixed Dec 17 |
| Credential exposure in public docs | ✅ Fixed Dec 17 |
| Supabase RLS policies | ⚠️ Exist — formal audit pending |
| EE credential rotation | ⚠️ Flagged — not verified |

---

## Outstanding Tests Not Run

| Test | Priority |
|------|--------|
| user_trials table end-to-end trial flow | HIGH — blocks first paid customer |
| Browser tests: /developer, /api-docs, /map-catalogue, /maps | MEDIUM |
| Connect Box MQTT/Modbus end-to-end | LOW |
| Commodity-specific model validation (non-gold) | LOW |
| Large concession real-polygon test (APL0325) | BLOCKED (polygon pending) |
