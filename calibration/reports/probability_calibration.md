# NOVA7 Probability Calibration Report

## Summary Recommendation

> **ML_Prospectivity_Probability is an UNCALIBRATED model output.**
> It should be treated as a rank score (higher = more likely to be prospective),
> **not** as an absolute probability of mineralisation.
> Calibration is planned for validation after the full 758-location extraction completes.

## Why Calibration Matters

A well-calibrated model predicts P(positive)=0.7 when 70% of similar cases are truly positive.
Without calibration, the raw sigmoid output may be systematically over- or under-confident.
In mineral exploration, overconfident probabilities create false precision in resource assessments.

## Statistical Prerequisites for Calibration

| Requirement | Current | Status |
|------------|---------|--------|
| N_total ≥ 300 | 59 | ❌ Insufficient |
| N_negative ≥ 30 | 14 | ❌ Insufficient |
| Geographic independence | LOCO-CV | ⚠️ Limited at current N |

## Results

| Method | Brier Score | Brier Skill | ECE |
|--------|------------|-------------|-----|
| Uncalibrated (LR_L2) | 0.3214 | -0.7759 | 0.3566 |
| Platt scaling | 0.1832 | -0.0124 | 0.0007 |
| Isotonic regression | 0.2082 | -0.1502 | 0.1960 |

**Brier Score**: lower is better (0=perfect, 0.25=uninformative at 50% prevalence).
**Brier Skill Score**: >0 means better than naive (predict prevalence). Higher=better.
**ECE** (Expected Calibration Error): lower is better (0=perfectly calibrated).

## Reliability Diagram (Uncalibrated)

```
  Reliability Diagram (ASCII)
  Confidence → Fraction Positive
  Perfect calibration: conf=frac
       Bin    Conf   Frac+      N  Bar
  [0.0-0.1]   0.029   0.625      8  █████████████████████████░░░░░░░░░░░░░░░
  [0.1-0.2]   0.178   1.000      4  ████████████████████████████████████████
  [0.2-0.3]   0.211   1.000      1  ████████████████████████████████████████
  [0.3-0.4]   0.344   0.714      7  ████████████████████████████░░░░░░░░░░░░
  [0.5-0.6]   0.548   1.000      4  ████████████████████████████████████████
  [0.6-0.7]   0.649   0.333      3  █████████████░░░░░░░░░░░░░░░░░░░░░░░░░░░
  [0.7-0.8]   0.744   1.000      3  ████████████████████████████████████████
  [0.8-0.9]   0.832   0.667      3  ██████████████████████████░░░░░░░░░░░░░░
  [0.9-1.0]   0.983   0.750     24  ██████████████████████████████░░░░░░░░░░
```

## Reliability Diagram (Platt Scaled)

```
  Reliability Diagram (ASCII)
  Confidence → Fraction Positive
  Perfect calibration: conf=frac
       Bin    Conf   Frac+      N  Bar
  [0.7-0.8]   0.762   0.763     59  ██████████████████████████████░░░░░░░░░░
```

## Separation of Score Concepts

NOVA7 must clearly distinguish:

| Concept | Current Field | Interpretation |
|---------|--------------|----------------|
| Spectral anomaly strength | `Spectral_Anomaly_Index` | How anomalous the spectral signature is |
| MCDA geological score | `Confidence` | Weighted multi-criteria geological assessment (0-100) |
| ML rank score | `ML_Prospectivity_Score` | Relative likelihood rank (0-100, uncalibrated) |
| Raw model output | `ML_Prospectivity_Probability` | Uncalibrated sigmoid output (0-1) |
| Evidence quality | `Data_Quality_Score` | Fraction of EE features successfully extracted |
| Model uncertainty | *(not yet implemented)* | Confidence interval on ML score |
| Exploration priority | `ML_Prospectivity_Class` | Operational class label |
| Investment risk | `Investment_Confidence` | Risk-adjusted score for financial decisions |

## Action Required

1. **Immediate**: label `ML_Prospectivity_Probability` as `uncalibrated_rank_score` in API response
2. **After full extraction**: Re-run calibration with N≥300 and N-≥30
3. **Independent calibration set**: Use a subset of holdout data for calibration, remainder for evaluation
4. **Platt vs isotonic**: Choose based on reliability diagrams and ECE, not Brier alone
5. **Commodity-specific calibration**: Copper/gold/etc may have different base rates