# Limitations and Disclaimers

**Document:** 16_limitations_and_disclaimers.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17

---

## 1. Evidence Classification

All NOVA7/XELTIS outputs for APL0325 are classified **E0 — satellite remote sensing only** under the XELTIS evidence classification system.

| Class | Description | Applies to NOVA7? |
|---|---|---|
| E0 | Satellite remote sensing; no field verification | ✅ ALL outputs |
| E1 | Geophysical survey interpretation | ❌ Not applicable |
| E2 | Geochemical sampling | ❌ Not applicable |
| E3 | Surface mapping by geologist | ❌ Not applicable |
| E4 | Trenching / bulk sampling | ❌ Not applicable |
| E5 | Drilling / laboratory analysis | ❌ Not applicable |

---

## 2. What NOVA7 Cannot Do

| Claim | Status |
|---|---|
| Confirm the presence of gold | ❌ Cannot confirm |
| Confirm kimberlite occurrence | ❌ Cannot confirm |
| Detect diamonds from satellite | ❌ Physically impossible |
| Detect ruby, sapphire, or gemstones from satellite | ❌ Physically impossible |
| Assess petroleum or subsurface resources | ❌ Outside platform scope |
| Estimate mineral grade (g/t, %) | ❌ Requires laboratory analysis |
| Calculate a mineral resource or reserve | ❌ Requires QP + field data |
| Replace field geophysics (IP, EM, MAG) | ❌ Complementary tool only |
| Provide a bankable feasibility assessment | ❌ E0 only |

---

## 3. Regulatory Disclaimer

NOVA7/XELTIS outputs **must not** be presented as:

1. A **Mineral Resource** as defined by JORC Code 2012 (Appendix 5A, ASX Listing Rules)
2. A **Mineral Reserve** as defined by JORC Code 2012
3. A **Preliminary Economic Assessment** under NI 43-101 (Canadian Securities Administrators)
4. A **Historical Estimate** as defined by NI 43-101 §2.3
5. A certified or qualified report under any jurisdiction's mining code

All such reports require:
- A Qualified Person (QP) or Competent Person (CP) signature
- Site visits
- Verifiable analytical data
- Compliance with applicable securities regulations

---

## 4. Investor Presentation Guidelines

NOVA7 results **may** be used as:
- Pre-investment screening documentation (E0 classification labelled)
- Evidence of a systematic, technology-assisted exploration approach
- Regional geological context maps (with appropriate attribution)
- Comparable project benchmarking

NOVA7 results **must** be presented with:
- Clear E0 classification label visible on all maps and charts
- Statement: "These results are satellite remote sensing outputs only and do not constitute a Mineral Resource, Reserve, or Qualified Person report."
- Date of scan and software version
- Geographic coordinate system (WGS84)

---

## 5. Geological Limitations

| Factor | Limitation |
|---|---|
| Cloud cover | Sentinel-2 optical data affected by cloud; SAR penetrates cloud |
| Vegetation | Dense miombo woodland attenuates spectral signal by 15–40%; NDVI penalty applied |
| Soil moisture | Wet season alters reflectance; 2-year composite partially mitigates |
| Depth sensitivity | Satellite remote sensing is surface/near-surface only; alteration halo detection requires exposed geology |
| Alluvial cover | Thick alluvial overburden masks bedrock spectral signature |
| Spatial resolution | Minimum detectable anomaly: ~30 m (exploration_intelligence); ~100 m (regional_screening) |

---

## 6. ML Model Limitations

- Trained primarily on global gold deposits; commodity transfer to diamonds, gemstones, or petroleum is not validated.
- Class imbalance 12:1; model may underestimate false positive rate in underrepresented geological settings.
- Africa holdout set had only 12 negative samples — insufficient for precise African FPR estimate.
- Model probabilities are **uncalibrated** — do not interpret 0.65 score as "65% probability of gold."
- Tropical/subtropical forest and miombo woodland remain at elevated false positive risk.

---

## 7. Data Provenance

| Dataset | Source | Licence |
|---|---|---|
| Sentinel-2 SR | ESA Copernicus Programme | Open (CC BY-SA 3.0 IGO) |
| Sentinel-1 GRD | ESA Copernicus Programme | Open |
| SRTM | NASA/USGS | Public domain |
| Landsat-9 | NASA/USGS | Public domain |
| ASTER GED | NASA | Public domain |
| ESA WorldCover v200 | ESA | Open (CC BY 4.0) |
| MERIT Hydro | University of Tokyo | Open research use |
| USGS MRDS | USGS | Public domain |
| WDPA | UNEP-WCMC | Open (CC BY 4.0) |
