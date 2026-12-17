# APL0325 Geometry Verification

**Document:** 06_apl0325_geometry_verification.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17  
**Status:** BLOCKER — official polygon not publicly accessible

---

## 1. What Was Sought

The official cadastral polygon for Malawi mining application APL0325, representing the Makanjira–Mirango project area, Mangochi District.

**Customer-reported area:** 258.73 km²  
**Reported location:** Makanjira–Mirango, Mangochi District, Malawi

---

## 2. Sources Checked

| Source | Method | Result |
|---|---|---|
| Malawi Mines Department (public website) | Web search | No public GIS portal found |
| OpenStreetMap Mangochi District | Nominatim geocode | Returns Mangochi town, not concession |
| USGS MRDS | Public API | Nearby occurrences found (see §4); no cadastral polygons |
| BGS World Mineral Statistics | Public search | No Malawi cadastral data |
| World Resources Institute EITI | Public portal | Malawi company-level data only; no polygons |
| Makanjira village coordinates | Geocoder | -14.3351, 35.1575 |
| Mirango village coordinates | Geocoder | -14.2156, 35.3041 (approximate) |

---

## 3. Coordinate Validation

### Customer Center Coordinates Used in Baseline Scan

**Point:** -14.33, 35.17 (Makanjira, Mangochi, Malawi)

**Baseline scan result:**
- Land cover: **water** (Lake Malawi)
- NDVI: **-0.154** (water body signature)
- Confidence: **12%** (non-land baseline)

**Finding:** The coordinates -14.33, 35.17 fall on **Lake Malawi**, not on the land concession. Makanjira is a lakeside village; the nominal center coordinates place the scan on open water.

### Corrected Inland Estimate

The APL0325 concession name "Makanjira–Mirango" suggests the boundary spans from Makanjira (~35.16°E) eastward toward Mirango (~35.30°E). An inland scan at approximately -14.30, 35.26 was initiated.

---

## 4. USGS MRDS Nearby Occurrences (Within ~100 km)

| Deposit Name | Commodity | Type | Distance |
|---|---|---|---|
| Mawei | Heavy Mineral Sands | Placer | ~40 km |
| Unnamed gold occurrences | Gold | Alluvial | ~60 km |
| Zomba Hill | Various | Nepheline syenite | ~100 km |

---

## 5. Approximate Concession Boundary Estimate

Based on the village name pair and reported area of 258.73 km²:

| Parameter | Estimate |
|---|---|
| Approximate center | -14.26, 35.27 (inland estimate) |
| Approximate N bound | -14.10 |
| Approximate S bound | -14.42 |
| Approximate W bound | 35.16 (Makanjira lakeshore) |
| Approximate E bound | 35.38 (inland eastward) |
| Estimated geometry | Irregular polygon ~16 km × 16 km |

**Confidence:** LOW — this is a rough spatial estimate only. The official polygon must come from the customer or the Malawi Mines Department.

---

## 6. Blocker Resolution Path

| Action | Owner | Priority |
|---|---|---|
| Customer to provide official APL0325 polygon (GeoJSON or KML) | Yami Gemstone Lab | CRITICAL |
| Contact Malawi Mines Department for cadastral verification | Customer or NOVA7 | High |
| Submit polygon to XELTIS concession processor once received | NOVA7 | Immediate on receipt |

**Until the official polygon is received, full concession analysis (A01, A02) cannot be executed.**

---

## 7. Interim Workaround

For demonstration and trial purposes, NOVA7 has:
1. Generated baseline spectral data at two inland reference points.
2. Documented the tile processing architecture for the full 258.73 km² area.
3. Prepared the concession processor to accept the polygon the moment it is supplied.

The customer can upload their polygon directly via the XELTIS web interface (GeoJSON/KML supported) once the backend concession processor is deployed.
