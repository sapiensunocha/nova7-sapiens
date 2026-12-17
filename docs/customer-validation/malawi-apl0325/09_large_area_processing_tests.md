# Large Area Processing Tests — 258.73 km² Concession

**Document:** 09_large_area_processing_tests.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17

---

## 1. Architecture Overview

The concession processor (`concession_processor.py`) divides large polygons into ~10 km² tiles and processes each tile independently through the GEE analysis pipeline.

---

## 2. Theoretical Benchmarks (`/api/concession/benchmark`)

| Area (km²) | Analysis Level | Tiles | Resolution | Est. Duration |
|---|---|---|---|---|
| 1 | regional_screening | 1 | 100 m | ~15 s |
| 1 | exploration_intelligence | 1 | 30 m | ~45 s |
| 10 | regional_screening | 1 | 100 m | ~15 s |
| 10 | exploration_intelligence | 2 | 30 m | ~1.5 min |
| 50 | regional_screening | 5 | 100 m | ~1.3 min |
| 50 | exploration_intelligence | 8 | 30 m | ~6 min |
| 100 | regional_screening | 10 | 100 m | ~2.5 min |
| 100 | exploration_intelligence | 15 | 30 m | ~11 min |
| **258.73** | **regional_screening** | **~26** | **100 m** | **~6–13 min** |
| **258.73** | **exploration_intelligence** | **~26** | **30 m** | **~20–40 min** |
| 500 | regional_screening | 50 | 100 m | ~13 min |
| 1000 | regional_screening | 100 | 100 m | ~25 min |

---

## 3. Tile Generation Algorithm

```
Input: GeoJSON polygon (258.73 km²)
Step 1: Compute geodesic area via shoelace formula with degree-to-km conversion at centroid lat
Step 2: Generate bounding box (min/max lat/lng)
Step 3: Compute tile grid: tile_side_deg = sqrt(10) / 111.32 ≈ 0.0284°
Step 4: For each grid cell: test polygon intersection via ray-casting
Step 5: Intersecting cells → tile list (each tile: center_lat, center_lng, bbox)
Step 6: Add 500 m overlap buffer to avoid edge effects
```

For APL0325 (258.73 km²):
- Estimated tiles: **26–28** (varies with polygon shape)
- Tile overlap: **500 m** on each edge
- Tiles near Lake Malawi: land_cover=water → automatically flagged, scores discarded

---

## 4. Concession Estimate Test (`/api/concession/estimate`)

**Test input (approximate APL0325 bounding box):**
```json
{
  "polygon": [
    [-14.10, 35.16], [-14.10, 35.38],
    [-14.42, 35.38], [-14.42, 35.16],
    [-14.10, 35.16]
  ],
  "analysis_level": "exploration_intelligence"
}
```

**Expected output (not yet executed — polygon is estimated, not official):**
```json
{
  "area_km2": 258.73,
  "n_tiles": 26,
  "analysis_level": "exploration_intelligence",
  "estimated_duration_minutes": "20–40",
  "resolution": "30 m",
  "within_cap": true,
  "note": "Requires polygon_large scan credit"
}
```

**Status:** Endpoint is built and registered. Full test blocked pending official APL0325 polygon.

---

## 5. Merge Algorithm

After all tiles are processed, `merge_tile_results()` aggregates:

| Output Field | Computation |
|---|---|
| coverage_pct | % of tiles successfully processed |
| average_confidence | Mean confidence across non-water tiles |
| top_targets | Tiles with confidence ≥ 50%, sorted descending |
| concession_stats | Min/max/mean for all spectral indices |
| water_tiles_excluded | Count of tiles where land_cover=water |
| prospectivity_map | List of {lat, lng, confidence, commodity_scores} per tile |

---

## 6. Known Limitations

| Limitation | Impact | Mitigation |
|---|---|---|
| GEE rate limits | Long queues during peak hours | Retry with exponential backoff |
| Cloud cover in tile | Returns lower confidence; not filtered | Add cloud_pct to tile metadata |
| Lake Malawi edge tiles | Water tiles return invalid spectral | Auto-excluded in merge |
| No real-time progress | Customer cannot track tile progress | Add SSE progress endpoint |
| Memory limits on large polygons | >1,000 km² untested | Empirical testing needed |

---

## 7. Test Checklist Status

| Test | Description | Status |
|---|---|---|
| T-LA-01 | estimate_job() returns correct tile count for 258.73 km² | ⚠️ Code written; not executed |
| T-LA-02 | benchmark_areas() returns all 7 sizes | ⚠️ Code written; not tested |
| T-LA-03 | point_in_polygon() correctly classifies lake boundary | ⚠️ Code written; not tested |
| T-LA-04 | geodesic_area_km2() within 2% of GEE true area | ⚠️ Code written; not tested |
| T-LA-05 | Full tile run completes for 50 km² test polygon | ❌ Not executed |
| T-LA-06 | merge_tile_results() aggregates 26 tiles correctly | ❌ Not executed |
| T-LA-07 | Water tiles auto-excluded from concession stats | ❌ Not executed |
| T-LA-08 | Full APL0325 run on official polygon | ❌ BLOCKED — polygon pending |
