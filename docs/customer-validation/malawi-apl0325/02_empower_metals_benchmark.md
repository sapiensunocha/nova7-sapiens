# Empower Metals Benchmark Standard

**Document:** 02_empower_metals_benchmark.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17  
**Purpose:** Reference benchmark for professional mineral intelligence deliverables

---

## 1. What Is the Empower Metals Standard?

Empower Metals represents the institutional benchmark for satellite-based mineral intelligence deliverables. It is used here as the professional comparator against which NOVA7/XELTIS outputs are assessed. The standard is defined by what a credible pre-feasibility data package must include for investor-grade exploration documentation.

---

## 2. Benchmark Dimensions

### 2.1 Multi-Commodity Target Zones

A professional deliverable identifies distinct spatial zones ranked by commodity-specific prospectivity, not a single point score. Each zone must include:

| Element | Specification |
|---|---|
| Zone boundary | GeoJSON polygon or bounding box |
| Primary commodity target | Ranked by prospectivity score |
| Secondary commodities | Co-occurring indicators |
| Confidence classification | E0–E5 (satellite → drillcore) |
| Recommended field action | Auger / BLEG / Geophysics / Trench |
| Priority rank | P1 (highest) to P5 |

### 2.2 Infrastructure Intelligence

| Layer | Required Elements |
|---|---|
| Road access | Distance to nearest all-weather road (km) |
| Water availability | Drainage density, perennial streams |
| Power | Distance to national grid / substation |
| Settlement proximity | 5 km buffer population estimate |
| Protected areas | Overlap with WDPA polygons |
| Land cover | Dominant ESA WorldCover class |

### 2.3 Regional Geological Context

| Element | Required Source |
|---|---|
| Regional geology map | BGS / USGS |
| Known mineral occurrences | USGS MRDS |
| Published exploration history | Bibliographic search |
| Structural geology summary | SAR + optical lineament |
| Comparable deposits | Named comparators within 500 km |

### 2.4 Capital Requirements Structure

A benchmark deliverable includes preliminary cost structuring:

| Phase | Activity | Estimated Cost Range |
|---|---|---|
| Phase 0 (Remote Sensing) | Satellite intelligence package | USD 2,000–10,000 |
| Phase 1 (Geochemical) | Soil/stream sediment sampling | USD 50,000–150,000 |
| Phase 2 (Geophysics) | IP/EM/MAG survey | USD 200,000–500,000 |
| Phase 3 (Drilling) | RC/diamond drill programme | USD 1,000,000+ |

### 2.5 Exploration Target Register

A ranked list of spatial targets with:
- Coordinates (WGS84)
- Area (km²)
- Commodity priority order
- Supporting spectral evidence
- Recommended next action
- Disqualification criteria (if applicable)

### 2.6 Cartographic Standards

| Map | Required Elements |
|---|---|
| Prospectivity heat map | Graduated colour, legend, scale bar, north arrow |
| Commodity overlay | Per-commodity prospectivity layer |
| Infrastructure map | Roads, settlements, water |
| Exploration target map | Labelled priority zones |
| Comparative map | MRDS occurrence overlay |

---

## 3. NOVA7 vs Benchmark: Gap Summary

| Dimension | Benchmark Requirement | NOVA7 Current Status |
|---|---|---|
| Multi-commodity zones | ✅ Required | ⚠️ MCDA scores available; spatial zone delineation partial |
| Infrastructure intel | ✅ Required | ⚠️ WorldCover + WDPA available; roads/grid distance not computed |
| Regional geology context | ✅ Required | ✅ MRDS + BGS text retrieval via XELTIS STANDARD |
| Capital cost estimates | ✅ Required | ❌ Not in current platform; template only |
| Exploration target register | ✅ Required | ⚠️ Code written (`concession_processor.py`); not yet executed for APL0325 |
| Cartographic standards | ✅ Required | ⚠️ Map generation code exists; 40-map catalogue not fully generated |
| Evidence classification | ✅ Required | ✅ E0 classification applied system-wide |
| Qualified Person disclaimer | ✅ Required | ✅ Present in all report templates |

---

## 4. Conclusion

NOVA7 meets 2 of 7 benchmark dimensions fully. Four are partially met. One (capital cost estimates) is absent from the platform but present in report templates. This gap analysis drives the improvement programme documented in `12_improvements_implemented.md`.
