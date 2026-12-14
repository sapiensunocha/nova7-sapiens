# NOVA7 Prospectivity Model Cards

Training set: N=59, N+=45, N-=14
Cross-validation: Leave-One-Continental-Block-Out (5 blocks)

---

## MCDA_v2026 (E0 baseline)
- ROC-AUC: **0.4897**
- PR-AUC:  0.7786
- F1:      0.5946
- Sensitivity (TPR): 48.9% (22/45 mines)
- Specificity (TNR): 50.0% (7/14 negatives)
- N+=45 N-=14

## LogisticRegression_L2
- ROC-AUC: **0.6333**
- PR-AUC:  0.8208
- F1:      0.8824
- Sensitivity (TPR): 100.0% (45/45 mines)
- Specificity (TNR): 14.3% (2/14 negatives)
- N+=45 N-=14

## RandomForest_200
- ROC-AUC: **0.5873**
- PR-AUC:  0.7813
- F1:      0.7816
- Sensitivity (TPR): 75.6% (34/45 mines)
- Specificity (TNR): 42.9% (6/14 negatives)
- N+=45 N-=14

## XGBoost_200
- ROC-AUC: **0.5603**
- PR-AUC:  0.7991
- F1:      0.7294
- Sensitivity (TPR): 68.9% (31/45 mines)
- Specificity (TNR): 35.7% (5/14 negatives)
- N+=45 N-=14

## Ensemble_RF+XGB
- ROC-AUC: **0.5698**
- PR-AUC:  0.7821
- F1:      0.7586
- Sensitivity (TPR): 73.3% (33/45 mines)
- Specificity (TNR): 35.7% (5/14 negatives)
- N+=45 N-=14

