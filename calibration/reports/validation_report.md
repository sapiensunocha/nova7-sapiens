# NOVA7 Feature Matrix Validation Report

**Source**: `/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/calibration/features/feature_matrix_v2.csv`  
**Records**: 758 total (400 OK, 347 partial, 11 failed)
**Labels**: N+=700 mines, N-=58 controls

## Quality Summary

| Check | Result |
|-------|--------|
| Coordinate issues | 0 |
| Feature range violations | 4 |
| Spatial duplicates (<1km) | 0 |
| Positives missing commodity | 0 |
| Positives with Iron_Oxide=0 | 0 |

## Feature Discrimination

Features ranked by median absolute difference between positive and negative classes (standardised).

| Feature | POS median | NEG median | Direction | Discriminability |
|---------|-----------|-----------|-----------|-----------------|
| Lineament_Density | 0.356 | 0.231 | POS>NEG | 0.606 |
| TRI | 0.221 | 0.044 | POS>NEG | 0.579 |
| Slope_Deg | 6.313 | 1.603 | POS>NEG | 0.518 |
| Elevation_m | 748.000 | 138.000 | POS>NEG | 0.508 |
| Drainage_Density | 0.077 | 0.024 | POS>NEG | 0.488 |
| Iron_Oxide_Index | 1.536 | 1.357 | POS>NEG | 0.367 |
| NDVI_Anomaly | 0.292 | 0.400 | NEG>POS | 0.302 |
| Hydroxyl_Index | 1.414 | 1.280 | POS>NEG | 0.289 |
| SAR_Structure_Index | 10.080 | 9.909 | POS>NEG | 0.047 |
| ASTER_Silica_TIR | 1.001 | 0.999 | POS>NEG | 0.036 |
| Silica_Index | 0.698 | 0.705 | NEG>POS | 0.033 |
| Arid_Bare_Fraction | 0.009 | 0.000 | POS>NEG | 0.025 |
| Thermal_Anomaly | 0.455 | 0.463 | NEG>POS | 0.025 |
| ASTER_Mafic_TIR | 0.992 | 0.990 | POS>NEG | 0.024 |
| ASTER_Carbonate_TIR | 1.001 | 1.000 | POS>NEG | 0.014 |
| Dense_Vegetation_Fraction | 0.000 | 0.000 | NEG>POS | 0.000 |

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