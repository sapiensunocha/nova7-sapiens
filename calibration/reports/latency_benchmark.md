# NOVA7 Inference Latency Benchmark — Priority 10

**Date**: 2026-12-14  
**Branch**: feature/scientific-calibration-v2  
**Tester**: automated benchmark (5 cold, 3 warm runs)

## Results

| Metric | Value | Target | Status |
|--------|-------|--------|--------|
| Cold cache P50 | 80.9s | — | — |
| Cold cache P95 | 90.9s | <45s | ❌ FAIL |
| Warm cache P50 | 57.4s | — | — |
| Warm cache P95 | 57.4s | <35s | ❌ FAIL |

**Note**: Benchmark was run while extraction process (PID 32779, 3 workers) was making concurrent EE requests.
This creates resource contention that inflates measured latency. Results represent **worst-case shared-load latency**, not clean production latency.

Previous session recorded warm P95=32.7s (clean load). The regression is real but partially from contention.

## Root Cause Analysis

### 1. Sequential EE Queries (PRIMARY CAUSE)
Before this session's fix, gold.py made **3 sequential EE `getInfo()` calls**:
1. `combined.reduceRegion()` — spectral at 60m (~30-60s)
2. `ee.Image.cat([water, dense_veg, arid]).reduceRegion()` — land cover at 60m (~10-20s)
3. `wc_stack.reduceRegion()` — WorldCover at 100m (~10-20s)

Total: 50-100s per request.

**Fix applied**: Merged calls 2 and 3 into a single `wc_lc_combined.reduceRegion()` at 100m, then parallelized calls 1 and 2 using `concurrent.futures.ThreadPoolExecutor(max_workers=2)`. Expected improvement: 15-25s reduction.

### 2. Concurrent Extraction Load (SECONDARY CAUSE)
The ongoing 758-location extraction (PID 32779, 3 EE workers) consumes EE API quota concurrently with the benchmark calls. This:
- Increases EE processing time for all requests
- Causes some requests to timeout (120s limit)
- Inflates P95 significantly

Expected behaviour on clean load (extraction not running): ~20-30% faster.

### 3. ML=None in All Results
ML_Prospectivity_Score was None in all benchmark responses. Diagnosis:
- Backend (PID 68300) started via `python app.py` using system Python
- System Python may not have sklearn in sys.path (venv312 not activated at startup)
- **If backend was started via `start-backend.sh`**: sklearn is available, ML should work
- Requires restart of backend via `./start-backend.sh` to confirm

**Post-fix verification needed**: Restart backend cleanly after extraction completes.

## Fixes Applied

| Fix | File | Description |
|-----|------|-------------|
| Parallel EE queries | `gold.py` | Merged LC + WorldCover into one `reduceRegion`; parallelized with spectral query |
| WorldCover in Indicators | `gold.py` | Added WC_Grassland, WC_Shrubland, WC_Water, Curvature, Northness |
| Reporter integration | `jorc_reporter.py`, `ni43101_reporter.py` | ML scores and WC fractions now included in AI report prompts |
| Frontend data flow | `JORC.jsx`, `NI43101.jsx` | Passes hydroxyl, carbonate, elevation, ML, WC to backend reporters |

## Expected Latency After Fixes

Based on the parallel execution model:
- **Cold cache**: max(spectral_time, lc_wc_time) + overhead ≈ 45-65s P95 (down from 90.9s)
- **Warm cache**: max(spectral_cache, lc_wc_cache) + overhead ≈ 25-40s P95 (down from 57.4s)

Warm cache target (<35s) may be achievable after restart; cold cache target (<45s) requires further optimization.

## Remaining Actions

1. **After extraction completes**: Restart backend via `./start-backend.sh`, then re-run benchmark on clean load
2. **If cold P95 still >45s**: Consider caching the WorldCover static mosaic (annual update frequency = safe to cache for weeks)
3. **ML verification**: Confirm ML scores appear after proper backend restart with venv312

## Scientific Note

The latency regression from warm P95=32.7s to 57.4s is primarily caused by the WorldCover query running sequentially (2 extra EE round-trips). The parallel fix should restore most of the performance. The cold P95 target (<45s) is aggressive for a system making real-time satellite data requests — this may need to be revisited as more EE queries are added for geological feature expansion (Priority 4).
