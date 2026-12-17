# NOVA7 Scientific Model Registry

**Current production model**: `None`
**Previous production model**: `None`

## All Models

| Model ID | Algorithm | Date | CV AUC | Holdout AUC | Status | Pilot? |
|---------|-----------|------|--------|-------------|--------|-------|
| v2026-12-14-pilot-01 | GradientBoosting | 2026-12-14 | 0.6175 | — | PENDING_REVIEW | ✓ |
| v2026-12-14-01 | Ensemble_Top3 | 2026-12-14 | 0.8259 | 0.8969 | PENDING_REVIEW |  |

## Scientific Limitations (All Models)

- E0 satellite-only — no geological maps, geochemistry or field data
- Probabilities are **uncalibrated rank scores** — not absolute mineralisation probabilities
- Agricultural, urban and tropical forest FPs remain at E0
- Single global model (not commodity-specific) — planned for future versions

## Promotion Protocol

A model may be promoted to PRODUCTION only after:
1. Spatial block CV ROC-AUC > current production model
2. Independent holdout ROC-AUC computed (not used during tuning)
3. FP/FN analysis reviewed by scientific lead
4. API regression tests passing
5. Performance benchmarks within P95 targets
6. User approval (never auto-promoted)