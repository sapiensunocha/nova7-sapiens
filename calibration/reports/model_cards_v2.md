# NOVA7 Prospectivity Model Cards v2

Training: N=59 (N+=45 N-=14)
Cross-validation: Leave-One-Continental-Block-Out (5 blocks)
Dataset: `feature_matrix_65.csv`

> **PILOT RESULTS** — Training set N=59 (N+=45 N-=14). Treat with caution: spatial block CV may not generalise reliably at this dataset size. Re-run after full 758-location extraction.

---

## Comparison Table

Model                                     ROC-AUC         95% CI   PR-AUC   Sens   Spec     F1
------------------------------------------------------------------------------------------
GradientBoosting                           0.6175 [0.4148-0.8096]   0.7971  86.7%  42.9% 0.8478
Ensemble_Top3                              0.6032 [0.3848-0.8347]   0.7918  86.7%  42.9% 0.8478
ExtraTrees_200                             0.5952 [0.3946-0.7955]   0.7981  80.0%  42.9% 0.8090
RandomForest_200                           0.5873 [0.3736-0.7907]   0.7813  75.6%  42.9% 0.7816
XGBoost_200                                0.5603 [0.3652-0.7453]   0.7991  68.9%  35.7% 0.7294
LightGBM_200                               0.5286 [0.3316-0.7207]   0.7887  82.2%  28.6% 0.8043
LR_L1                                      0.5048 [0.2841-0.7049]   0.7681  64.4%  35.7% 0.6988
LR_L2                                      0.5032 [0.2841-0.7079]   0.7717  66.7%  35.7% 0.7143
ElasticNet                                 0.5000 [0.2784-0.7143]   0.7633  64.4%  35.7% 0.6988
MCDA_v2026 (E0 baseline)                   0.4897 [0.3129-0.6786]   0.7786  48.9%  50.0% 0.5946

---

## MCDA_v2026 (E0 baseline) *(PILOT — small dataset, treat with caution)*
- ROC-AUC: **0.4897** [95% CI: 0.3129–0.6786]
- PR-AUC:  0.7786 [95% CI: 0.6425–0.9162]
- F1:      0.5946  Precision: 0.7586  Recall: 0.4889
- Sensitivity (TPR): 48.9% (22/45 mines)
- Specificity (TNR): 50.0% (7/14 controls)
- FPR: 50.0%  FNR: 51.1%  Brier: 0.2981
- N+=45 N-=14

## LR_L1 *(PILOT — small dataset, treat with caution)*
- ROC-AUC: **0.5048** [95% CI: 0.2841–0.7049]
- PR-AUC:  0.7681 [95% CI: 0.6395–0.9149]
- F1:      0.6988  Precision: 0.7632  Recall: 0.6444
- Sensitivity (TPR): 64.4% (29/45 mines)
- Specificity (TNR): 35.7% (5/14 controls)
- FPR: 64.3%  FNR: 35.6%  Brier: 0.3259
- N+=45 N-=14

## LR_L2 *(PILOT — small dataset, treat with caution)*
- ROC-AUC: **0.5032** [95% CI: 0.2841–0.7079]
- PR-AUC:  0.7717 [95% CI: 0.636–0.9117]
- F1:      0.7143  Precision: 0.7692  Recall: 0.6667
- Sensitivity (TPR): 66.7% (30/45 mines)
- Specificity (TNR): 35.7% (5/14 controls)
- FPR: 64.3%  FNR: 33.3%  Brier: 0.3214
- N+=45 N-=14

## ElasticNet *(PILOT — small dataset, treat with caution)*
- ROC-AUC: **0.5** [95% CI: 0.2784–0.7143]
- PR-AUC:  0.7633 [95% CI: 0.6337–0.9107]
- F1:      0.6988  Precision: 0.7632  Recall: 0.6444
- Sensitivity (TPR): 64.4% (29/45 mines)
- Specificity (TNR): 35.7% (5/14 controls)
- FPR: 64.3%  FNR: 35.6%  Brier: 0.3288
- N+=45 N-=14

## RandomForest_200 *(PILOT — small dataset, treat with caution)*
- ROC-AUC: **0.5873** [95% CI: 0.3736–0.7907]
- PR-AUC:  0.7813 [95% CI: 0.6502–0.9327]
- F1:      0.7816  Precision: 0.8095  Recall: 0.7556
- Sensitivity (TPR): 75.6% (34/45 mines)
- Specificity (TNR): 42.9% (6/14 controls)
- FPR: 57.1%  FNR: 24.4%  Brier: 0.2112
- N+=45 N-=14

## ExtraTrees_200 *(PILOT — small dataset, treat with caution)*
- ROC-AUC: **0.5952** [95% CI: 0.3946–0.7955]
- PR-AUC:  0.7981 [95% CI: 0.6692–0.9369]
- F1:      0.809  Precision: 0.8182  Recall: 0.8
- Sensitivity (TPR): 80.0% (36/45 mines)
- Specificity (TNR): 42.9% (6/14 controls)
- FPR: 57.1%  FNR: 20.0%  Brier: 0.2202
- N+=45 N-=14

## GradientBoosting *(PILOT — small dataset, treat with caution)*
- ROC-AUC: **0.6175** [95% CI: 0.4148–0.8096]
- PR-AUC:  0.7971 [95% CI: 0.6664–0.9373]
- F1:      0.8478  Precision: 0.8298  Recall: 0.8667
- Sensitivity (TPR): 86.7% (39/45 mines)
- Specificity (TNR): 42.9% (6/14 controls)
- FPR: 57.1%  FNR: 13.3%  Brier: 0.2225
- N+=45 N-=14

## XGBoost_200 *(PILOT — small dataset, treat with caution)*
- ROC-AUC: **0.5603** [95% CI: 0.3652–0.7453]
- PR-AUC:  0.7991 [95% CI: 0.6605–0.9285]
- F1:      0.7294  Precision: 0.775  Recall: 0.6889
- Sensitivity (TPR): 68.9% (31/45 mines)
- Specificity (TNR): 35.7% (5/14 controls)
- FPR: 64.3%  FNR: 31.1%  Brier: 0.2378
- N+=45 N-=14

## LightGBM_200 *(PILOT — small dataset, treat with caution)*
- ROC-AUC: **0.5286** [95% CI: 0.3316–0.7207]
- PR-AUC:  0.7887 [95% CI: 0.6596–0.9182]
- F1:      0.8043  Precision: 0.7872  Recall: 0.8222
- Sensitivity (TPR): 82.2% (37/45 mines)
- Specificity (TNR): 28.6% (4/14 controls)
- FPR: 71.4%  FNR: 17.8%  Brier: 0.2737
- N+=45 N-=14

## Ensemble_Top3 *(PILOT — small dataset, treat with caution)*
- ROC-AUC: **0.6032** [95% CI: 0.3848–0.8347]
- PR-AUC:  0.7918 [95% CI: 0.662–0.9365]
- F1:      0.8478  Precision: 0.8298  Recall: 0.8667
- Sensitivity (TPR): 86.7% (39/45 mines)
- Specificity (TNR): 42.9% (6/14 controls)
- FPR: 57.1%  FNR: 13.3%  Brier: 0.1846
- N+=45 N-=14


## Feature Importance (Random Forest)

| Feature | Importance |
|---------|------------|
| Elevation_m | 0.2198 |
| Drainage_Density | 0.1082 |
| TRI | 0.0721 |
| Lineament_Density | 0.0671 |
| SAR_Structure_Index | 0.0567 |
| Silica_Index | 0.0540 |
| ASTER_Carbonate_TIR | 0.0491 |
| Hydroxyl_Index | 0.0444 |
| Iron_Oxide_Index | 0.0431 |
| ASTER_Silica_TIR | 0.0408 |
| Thermal_Anomaly | 0.0406 |
| TPI_Valley | 0.0393 |
| Slope_Deg | 0.0341 |
| Dense_Vegetation_Fraction | 0.0305 |
| NDVI_Anomaly | 0.0303 |
