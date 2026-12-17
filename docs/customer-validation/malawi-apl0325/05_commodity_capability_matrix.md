# Commodity Capability Matrix — Malawi APL0325

**Document:** 05_commodity_capability_matrix.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17

---

## 1. Tier Definitions

| Tier | Name | Description |
|---|---|---|
| TIER 1 | Validated ML Model | ML model trained on ≥50 known occurrences; LOCBO CV ROC-AUC ≥ 0.75; spectral indices validated in peer literature |
| TIER 2 | Pilot / MCDA Only | MCDA scoring available; ML model in development or limited training data |
| TIER 3 | Geological Suitability | No mine-based ML training; suitability inferred from host rock, structure, and terrain proxies |
| TIER 4 | Contextual Intelligence | Cannot detect mineral from satellite; geological host-rock context only |
| TIER 5 | Unsupported | No applicable remote sensing methodology; outside platform scope |

---

## 2. Malawi APL0325 Commodity Matrix

### TIER 1 — Validated ML Model

| Commodity | ML Model | CV ROC-AUC | Malawi Geological Basis | Key Indices |
|---|---|---|---|---|
| **Gold** | v2026-12-14-01 | 0.826 | Basement complex greenstone/metasediment — well-matched to training corpus | Iron_Oxide, Silica, Structure_SAR, TPI_Ridge |

**Gold is the only Tier 1 commodity applicable to APL0325.**

---

### TIER 2 — Pilot / MCDA

| Commodity | Status | Malawi Applicability | Notes |
|---|---|---|---|
| Tin / Tungsten | MCDA only | Possible (granitic pegmatites) | No specific training for Malawi granites |
| Rare Earths | MCDA pilot | Low — not known occurrence | REE provinces not documented near APL0325 |
| Lithium | MCDA only | Possible (pegmatites) | No Li-spodumene mapped near Mangochi |
| Graphite | MCDA pilot | Possible (Malawi has graphite belt N of area) | Northern Malawi graphite more relevant |

---

### TIER 3 — Geological Suitability

| Commodity | Proxy Methodology | Malawi Relevance | Key Limitation |
|---|---|---|---|
| **Diamonds** | Circular TPI anomalies (kimberlite pipe proxy); mafic SAR signature; structural lineament intersections | Customer-reported kimberlite occurrences in area | Cannot confirm kimberlite; cannot detect diamonds; field geophysics required |
| **Heavy Mineral Sands** | Sedimentary environment (low TPI, high drainage, lacustrine fringe); WorldCover beach/sandy class | Mawei HMS project documented (public literature); Lake Malawi shoreline context | HMS requires near-shore/aeolian setting; inland portions of APL0325 may not qualify |

---

### TIER 4 — Contextual Intelligence Only

| Commodity | Host Rock Context Provided | Direct Detection | Customer Expectation |
|---|---|---|---|
| **Ruby** | Metamorphic marble/amphibolite context; structural corridors | ❌ Not possible from satellite | Geological host suitability map only |
| **Sapphire** | Alkali basalt / syenite pegmatite context | ❌ Not possible from satellite | Same as ruby |
| **Aquamarine** | Granitic pegmatite proximity; muscovite-rich zones | ❌ Not possible from satellite | Pegmatite field indicators only |
| **Tourmaline** | Boron-bearing pegmatite / hydrothermal context | ❌ Not possible from satellite | Structural corridor indicators |

**Important customer disclosure:** No satellite sensor can detect gemstones. Tier 4 provides geological plausibility mapping only. Gem-quality confirmation requires field sampling and laboratory testing.

---

### TIER 5 — Unsupported

| Commodity | Reason | Alternative |
|---|---|---|
| **Petroleum** | Subsurface basin analysis; seismic/well data required | Refer to BGS East Africa Rift basin reports; TOTAL/ExxonMobil Lake Malawi basin studies |
| Coal | Sedimentary facies mapping possible but no thermal/subsurface differentiation | Not applicable to Mangochi basement setting |

---

## 3. Recommended Scan Configuration for APL0325

| Commodity | Include in Scan? | Expected Confidence Range | Action Threshold |
|---|---|---|---|
| Gold | ✅ Yes | 20–70% (land-based, non-water) | ≥40% → field reconnaissance |
| Diamonds | ✅ Yes (via kimberlite proxy) | 15–45% | Circular TPI anomaly → ground geophysics |
| Heavy Mineral Sands | ✅ Yes (coastal fringe tiles only) | 10–35% | Low-lying drainage confluence → sampling |
| Ruby / Gemstones | ✅ Yes (host rock context) | Geological text only | — |
| Petroleum | ❌ No — TIER 5 | N/A | Refer customer to basin literature |

---

## 4. API Reference

```
GET /api/commodity/registry           → Full 20-commodity registry
GET /api/commodity/gold               → Gold tier details
GET /api/commodity/diamonds           → Diamond tier details
GET /api/commodity/malawi-matrix      → Filtered Malawi-applicable commodities
```
