# Performance Benchmarks

**Document:** 15_performance_benchmarks.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17

---

## 1. Single-Point Scan Performance

| Metric | Value | Target | Status |
|---|---|---|---|
| Warm P95 latency | 32.7 s | < 60 s | ✅ |
| Cold start P95 | 59.8 s | < 120 s | ✅ |
| Malawi Scan 1 (water) | 16 s | — | ✅ (fast due to water landcover early exit) |
| GEE API cache hit | 2yr window | — | ✅ |
| Parallelization | 3-thread EE queries | — | ✅ |

**Reference:** memory/project_performance.md

---

## 2. Concession Processing Benchmarks

Theoretical estimates from `benchmark_areas()` in `concession_processor.py`:

| Area (km²) | Level | Tiles | Est. Duration | Parallelized |
|---|---|---|---|---|
| 1 | regional_screening | 1 | ~15 s | N/A |
| 1 | exploration_intelligence | 1 | ~45 s | N/A |
| 50 | regional_screening | 5 | ~75 s | ✅ 3 threads |
| 50 | exploration_intelligence | 8 | ~6 min | ✅ 3 threads |
| 100 | exploration_intelligence | 15 | ~11 min | ✅ 3 threads |
| **258.73** | **regional_screening** | **26** | **~6–13 min** | ✅ 3 threads |
| **258.73** | **exploration_intelligence** | **26** | **~20–40 min** | ✅ 3 threads |
| 1000 | regional_screening | 100 | ~25 min | ✅ 3 threads |

*Estimates assume GEE warm cache. Cold start or rate limiting can double times.*

---

## 3. Report Generation Performance

| Report Type | Typical Duration | Status |
|---|---|---|
| JORC report (single scan) | 3–8 s | ✅ |
| NI 43-101 report (single scan) | 3–8 s | ✅ |
| XELTIS STANDARD (90 chapters) | 15–45 s | ✅ |
| PDF export | 5–15 s | ✅ |

---

## 4. API Endpoint Response Times

| Endpoint | Typical Response | Notes |
|---|---|---|
| GET /api/trial-status | < 500 ms | Supabase query only |
| POST /api/concession/estimate | < 100 ms | No GEE; pure computation |
| GET /api/concession/benchmark | < 50 ms | Static computation |
| GET /api/commodity/registry | < 50 ms | In-memory dict |
| GET /api/commodity/malawi-matrix | < 50 ms | In-memory dict |

---

## 5. Acceptance Scan Timeout Configuration

| Scan Type | Server Timeout | GEE Timeout |
|---|---|---|
| single | 60 s | 45 s |
| polygon | 120 s | 90 s |
| property | 45 s | 30 s |
| concession_tile | 90 s | 75 s (per tile) |

---

## 6. Cloud Run Configuration

| Parameter | Value |
|---|---|
| Instance type | Cloud Run (us-central1) |
| Memory | 2 GiB |
| CPU | 2 vCPU |
| Max instances | 10 |
| Min instances | 0 (cold starts possible) |
| GCP Project | white-setting-405903 |

---

## 7. GEE Quota Considerations

For the full APL0325 tile run (~26 tiles at exploration_intelligence):

| Concern | Assessment |
|---|---|
| GEE compute units | ~260 CU (10 CU/tile estimate) — well within free tier |
| Rate limiting | Unlikely for 26 sequential tiles; 3-thread parallel may trigger |
| Cloud cover retrieval | 2-year composite window mitigates single-date cloud issues |
| Memory per tile | ~200 MB GEE output per tile → 5.2 GB total (manageable) |
