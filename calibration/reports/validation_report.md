# NOVA7 Feature Matrix Validation Report

**Source**: `calibration/features/feature_matrix_65.csv`  
**Records**: 59 total (59 OK, 0 partial, 0 failed)
**Labels**: N+=45 mines, N-=14 controls

## Quality Summary

| Check | Result |
|-------|--------|
| Coordinate issues | 0 |
| Feature range violations | 0 |
| Spatial duplicates (<1km) | 0 |
| Positives missing commodity | 0 |
| Positives with Iron_Oxide=0 | 0 |

## Feature Discrimination

Features ranked by median absolute difference between positive and negative classes (standardised).

| Feature | POS median | NEG median | Direction | Discriminability |
|---------|-----------|-----------|-----------|-----------------|
| Elevation_m | 898.000 | 312.000 | POS>NEG | 0.777 |
| Lineament_Density | 0.431 | 0.285 | POS>NEG | 0.662 |
| Arid_Bare_Fraction | 0.204 | 0.060 | POS>NEG | 0.372 |
| SAR_Structure_Index | 9.418 | 10.760 | NEG>POS | 0.309 |
| Thermal_Anomaly | 0.520 | 0.604 | NEG>POS | 0.300 |
| Drainage_Density | 0.071 | 0.054 | POS>NEG | 0.288 |
| Slope_Deg | 3.344 | 1.977 | POS>NEG | 0.277 |
| Silica_Index | 0.789 | 0.748 | POS>NEG | 0.225 |
| Iron_Oxide_Index | 1.566 | 1.706 | NEG>POS | 0.221 |
| Hydroxyl_Index | 1.268 | 1.357 | NEG>POS | 0.198 |
| NDVI_Anomaly | 0.591 | 0.520 | POS>NEG | 0.189 |
| TRI | 0.114 | 0.080 | POS>NEG | 0.189 |
| Dense_Vegetation_Fraction | 0.000 | 0.057 | NEG>POS | 0.150 |
| ASTER_Carbonate_TIR | 1.000 | 0.999 | POS>NEG | 0.107 |
| ASTER_Mafic_TIR | 0.990 | 0.987 | POS>NEG | 0.064 |
| ASTER_Silica_TIR | 1.000 | 1.000 | NEG>POS | 0.000 |

## Data Provenance

- **Source**: USGS MRDS, filtered to Producer/Past Producer, score A/B/C, metallic commodities
- **Spatial dedup**: 5 km minimum separation in source DB
- **Labels**: 1=confirmed mine, 0=hardcoded non-mineralised control
- **Features**: NOVA7 /api/analyze → Google Earth Engine Sentinel-2/ASTER/Sentinel-1
- **Failed extractions**: included in CSV with extraction_status=FAILED (not silently excluded)
- **Partial extractions**: included with extraction_quality score and missing_features list

## Notes for Investigators

1. `Confidence` and `Primary_Score` are **MCDA outputs**, not raw spectral features.
   Include them for MCDA evaluation but exclude from ML feature sets to prevent leakage.
2. `Mine_Proximity_Score` and `Deposit_Density_Count` may encode proximity to known mines.
   These are **data leakage risks** for greenfield exploration evaluation.
3. Failed records should be investigated before final exclusion decisions.