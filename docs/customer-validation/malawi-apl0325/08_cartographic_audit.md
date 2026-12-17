# Cartographic Audit — Map Catalogue Assessment

**Document:** 08_cartographic_audit.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17

---

## 1. Required Map Catalogue (M01–M40)

The enterprise directive specifies a 40-map cartographic catalogue. This document audits current generation capability.

---

## 2. Map Generation Capability Audit

### Group A: Spectral / Prospectivity Maps (M01–M10)

| Map ID | Name | Current Status | Generation Method |
|---|---|---|---|
| M01 | Gold Prospectivity Heat Map | ⚠️ Score available; cartographic output not auto-generated | MCDA score → GEE image export |
| M02 | Iron Oxide Index Map | ⚠️ Value computed; map not rendered | GEE B4/B2 image |
| M03 | Hydroxyl / Clay Alteration Map | ⚠️ Value computed | GEE B11/B12 image |
| M04 | Silica / Silicification Map | ⚠️ Value computed | GEE B12/B11 image |
| M05 | Ferrous Iron Index Map | ⚠️ Value computed | GEE B11/B8 image |
| M06 | SAR Structural Complexity Map | ⚠️ Value computed | GEE S1 backscatter |
| M07 | NDVI / Vegetation Cover Map | ⚠️ Value computed | GEE S2 NDVI |
| M08 | Multi-Index Composite (RGB) | ❌ Not generated | Fe-OH-Si false colour |
| M09 | ML Prospectivity Score Map | ❌ Not generated (ML not deployed) | GEE + model inference |
| M10 | Integrated MCDA Score Map | ❌ Not generated | Composite from scores |

### Group B: Terrain / Structural Maps (M11–M20)

| Map ID | Name | Current Status |
|---|---|---|
| M11 | Digital Elevation Model | ⚠️ SRTM data accessed; cartographic render absent |
| M12 | Topographic Position Index (TPI) | ⚠️ Value computed |
| M13 | Terrain Wetness Index (TWI) | ⚠️ Value computed |
| M14 | Slope Map | ❌ Not computed in current pipeline |
| M15 | Aspect Map | ⚠️ Northness computed; full aspect map absent |
| M16 | Hillshade Map | ❌ Not generated |
| M17 | Structural Lineament Map | ❌ Not automated |
| M18 | Drainage Network Map | ⚠️ TWI/MERIT accessed; vector drainage not extracted |
| M19 | Circular Anomaly Map (kimberlite proxy) | ❌ Not implemented |
| M20 | Structural Corridor Map | ❌ Not implemented |

### Group C: Geological Context Maps (M21–M30)

| Map ID | Name | Current Status |
|---|---|---|
| M21 | Regional Geology Map | ❌ Not auto-generated (BGS text only) |
| M22 | USGS MRDS Occurrences Map | ❌ Not visualised |
| M23 | Protected Areas (WDPA) Overlay | ⚠️ WDPA queried; not rendered |
| M24 | Land Cover Classification Map | ⚠️ WorldCover class returned; not rendered |
| M25 | Concession Boundary Map | ❌ Blocked (polygon not received) |
| M26 | Exploration Target Zones Map | ❌ Not generated |
| M27 | Priority Ranking Map | ❌ Not generated |
| M28 | Comparable Deposits Map | ❌ Not generated |
| M29 | Basin Context Map | ❌ Not generated |
| M30 | Historical Exploration Map | ❌ Not generated |

### Group D: Infrastructure / Environmental Maps (M31–M40)

| Map ID | Name | Current Status |
|---|---|---|
| M31 | Road Access Map | ❌ Not generated |
| M32 | Settlement Proximity Map | ❌ Not generated |
| M33 | Water Resource Map | ❌ Not generated |
| M34 | Power Grid Proximity Map | ❌ Not generated |
| M35 | Environmental Sensitivity Map | ❌ Not generated |
| M36 | Agricultural Land Use Map | ⚠️ WorldCover crop class available |
| M37 | Flood Risk / Drainage Map | ⚠️ TWI available |
| M38 | Community Buffer Zones Map | ❌ Not generated |
| M39 | Concession Context Map | ❌ Blocked (polygon pending) |
| M40 | Investor Summary Map (composite) | ❌ Not generated |

---

## 3. Summary Counts

| Status | Count | % of 40 |
|---|---|---|
| ✅ Fully generated | 0 | 0% |
| ⚠️ Data available, not rendered | 14 | 35% |
| ❌ Not implemented | 26 | 65% |

---

## 4. Priority Map Generation Roadmap

For the APL0325 customer validation, the following 5 maps are highest priority:

| Priority | Map | Blocker |
|---|---|---|
| P1 | Gold Prospectivity Heat Map (M01) | Needs GEE image export API + polygon |
| P2 | Multi-Index Composite M08 | Needs GEE false-colour render |
| P3 | Exploration Target Zones M26 | Needs concession polygon + processor |
| P4 | USGS MRDS Occurrences M22 | Data available; needs web map render |
| P5 | Land Cover / WDPA Overlay M23/M24 | Data available; needs render |

---

## 5. Technical Path to Map Generation

Maps can be generated via:
1. **GEE `getThumbURL()`** — raster tile for a bounding box; returned as PNG
2. **GEE `Export.image.toDrive()`** — full-resolution GeoTIFF to Google Drive
3. **Folium / Leaflet** — Python-generated interactive HTML maps
4. **Mapbox GL JS** — existing frontend tile renderer in SmartGridMap.jsx

The recommended sprint approach: add a `POST /api/concession/maps` endpoint that calls GEE for the polygon bounding box and returns signed PNG URLs for each available index map.
