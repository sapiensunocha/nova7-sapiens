# NOVA7 Prospectivity Model Cards v2

Training: N=598 (N+=553 N-=45)
Cross-validation: Leave-One-Continental-Block-Out (5 blocks)
Dataset: `feature_matrix_v2.csv`

---

## Comparison Table

Model                                     ROC-AUC         95% CI   PR-AUC   Sens   Spec     F1
------------------------------------------------------------------------------------------
Ensemble_Top3                              0.8259 [0.7649-0.892]   0.9757  79.8%  73.3% 0.8767
ExtraTrees_200                             0.8258 [0.7576-0.887]   0.9760  86.4%  64.4% 0.9131
LR_L2_strong                               0.8226 [0.7648-0.8879]   0.9786  76.3%  75.6% 0.8560
ElasticNet                                 0.7919 [0.723-0.8676]   0.9737  76.8%  68.9% 0.8569
XGBoost_200                                0.7889 [0.7115-0.8555]   0.9704  88.2%  53.3% 0.9190
GradientBoosting                           0.7808 [0.6985-0.8518]   0.9696  98.9%  20.0% 0.9630
LR_L1                                      0.7757 [0.702-0.8555]   0.9660  76.1%  66.7% 0.8514
LR_L2                                      0.7747 [0.7001-0.8548]   0.9656  76.3%  66.7% 0.8525
RandomForest_200                           0.7682 [0.683-0.8423]   0.9654  87.7%  55.6% 0.9168
LightGBM_200                               0.7517 [0.6599-0.8451]   0.9666  94.4%  24.4% 0.9414
MCDA_v2026 (E0 baseline)                   0.4566 [0.3542-0.5642]   0.9053  32.9%  55.6% 0.4821

---

## MCDA_v2026 (E0 baseline)
- ROC-AUC: **0.4566** [95% CI: 0.3542–0.5642]
- PR-AUC:  0.9053 [95% CI: 0.8742–0.9398]
- F1:      0.4821  Precision: 0.901  Recall: 0.3291
- Sensitivity (TPR): 32.9% (182/553 mines)
- Specificity (TNR): 55.6% (25/45 controls)
- FPR: 44.4%  FNR: 67.1%  Brier: 0.3588
- N+=553 N-=45

## LR_L1
- ROC-AUC: **0.7757** [95% CI: 0.702–0.8555]
- PR-AUC:  0.966 [95% CI: 0.9447–0.9861]
- F1:      0.8514  Precision: 0.9656  Recall: 0.7613
- Sensitivity (TPR): 76.1% (421/553 mines)
- Specificity (TNR): 66.7% (30/45 controls)
- FPR: 33.3%  FNR: 23.9%  Brier: 0.1657
- N+=553 N-=45

## LR_L2
- ROC-AUC: **0.7747** [95% CI: 0.7001–0.8548]
- PR-AUC:  0.9656 [95% CI: 0.9441–0.986]
- F1:      0.8525  Precision: 0.9657  Recall: 0.7631
- Sensitivity (TPR): 76.3% (422/553 mines)
- Specificity (TNR): 66.7% (30/45 controls)
- FPR: 33.3%  FNR: 23.7%  Brier: 0.1656
- N+=553 N-=45

## LR_L2_strong
- ROC-AUC: **0.8226** [95% CI: 0.7648–0.8879]
- PR-AUC:  0.9786 [95% CI: 0.964–0.9907]
- F1:      0.856  Precision: 0.9746  Recall: 0.7631
- Sensitivity (TPR): 76.3% (422/553 mines)
- Specificity (TNR): 75.6% (34/45 controls)
- FPR: 24.4%  FNR: 23.7%  Brier: 0.1535
- N+=553 N-=45

## ElasticNet
- ROC-AUC: **0.7919** [95% CI: 0.723–0.8676]
- PR-AUC:  0.9737 [95% CI: 0.9579–0.9876]
- F1:      0.8569  Precision: 0.9681  Recall: 0.7685
- Sensitivity (TPR): 76.8% (425/553 mines)
- Specificity (TNR): 68.9% (31/45 controls)
- FPR: 31.1%  FNR: 23.2%  Brier: 0.1610
- N+=553 N-=45

## RandomForest_200
- ROC-AUC: **0.7682** [95% CI: 0.683–0.8423]
- PR-AUC:  0.9654 [95% CI: 0.9425–0.9851]
- F1:      0.9168  Precision: 0.9604  Recall: 0.877
- Sensitivity (TPR): 87.7% (485/553 mines)
- Specificity (TNR): 55.6% (25/45 controls)
- FPR: 44.4%  FNR: 12.3%  Brier: 0.1230
- N+=553 N-=45

## ExtraTrees_200
- ROC-AUC: **0.8258** [95% CI: 0.7576–0.887]
- PR-AUC:  0.976 [95% CI: 0.9579–0.9903]
- F1:      0.9131  Precision: 0.9676  Recall: 0.8644
- Sensitivity (TPR): 86.4% (478/553 mines)
- Specificity (TNR): 64.4% (29/45 controls)
- FPR: 35.6%  FNR: 13.6%  Brier: 0.1301
- N+=553 N-=45

## GradientBoosting
- ROC-AUC: **0.7808** [95% CI: 0.6985–0.8518]
- PR-AUC:  0.9696 [95% CI: 0.9515–0.9855]
- F1:      0.963  Precision: 0.9383  Recall: 0.9892
- Sensitivity (TPR): 98.9% (547/553 mines)
- Specificity (TNR): 20.0% (9/45 controls)
- FPR: 80.0%  FNR: 1.1%  Brier: 0.0626
- N+=553 N-=45

## XGBoost_200
- ROC-AUC: **0.7889** [95% CI: 0.7115–0.8555]
- PR-AUC:  0.9704 [95% CI: 0.9492–0.987]
- F1:      0.919  Precision: 0.9587  Recall: 0.8825
- Sensitivity (TPR): 88.2% (488/553 mines)
- Specificity (TNR): 53.3% (24/45 controls)
- FPR: 46.7%  FNR: 11.8%  Brier: 0.1077
- N+=553 N-=45

## LightGBM_200
- ROC-AUC: **0.7517** [95% CI: 0.6599–0.8451]
- PR-AUC:  0.9666 [95% CI: 0.9444–0.9833]
- F1:      0.9414  Precision: 0.9388  Recall: 0.9439
- Sensitivity (TPR): 94.4% (522/553 mines)
- Specificity (TNR): 24.4% (11/45 controls)
- FPR: 75.6%  FNR: 5.6%  Brier: 0.0827
- N+=553 N-=45

## Ensemble_Top3
- ROC-AUC: **0.8259** [95% CI: 0.7649–0.892]
- PR-AUC:  0.9757 [95% CI: 0.9577–0.9908]
- F1:      0.8767  Precision: 0.9735  Recall: 0.7975
- Sensitivity (TPR): 79.8% (441/553 mines)
- Specificity (TNR): 73.3% (33/45 controls)
- FPR: 26.7%  FNR: 20.2%  Brier: 0.1371
- N+=553 N-=45


## Holdout Evaluation (INDEPENDENT — not used for model selection)

**Ensemble_Top3 [HOLDOUT]**
- ROC-AUC: 0.8969 [95% CI: 0.7988-0.9763]
- Sensitivity: 75.2%  Specificity: 75.0%
- Brier: 0.1385


## Feature Importance (Random Forest)

| Feature | Importance |
|---------|------------|
| Drainage_Density | 0.0984 |
| TRI | 0.0964 |
| Curvature | 0.0668 |
| Slope_Deg | 0.0650 |
| Elevation_m | 0.0616 |
| Aspect_N | 0.0581 |
| ASTER_Silica_TIR | 0.0570 |
| SAR_Structure_Index | 0.0438 |
| Hydroxyl_Index | 0.0433 |
| Lineament_Density | 0.0427 |
| TPI_Ridge | 0.0414 |
| TPI_Valley | 0.0400 |
| WC_Grassland_Fraction | 0.0331 |
| TWI | 0.0312 |
| ASTER_Mafic_TIR | 0.0306 |
