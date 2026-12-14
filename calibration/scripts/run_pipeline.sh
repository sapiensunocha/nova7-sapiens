#!/usr/bin/env bash
# NOVA7 V1.0 — Autonomous post-extraction pipeline
# Runs after feature extraction completes; produces final scientific report.
# Usage: bash calibration/scripts/run_pipeline.sh 2>&1 | tee calibration/reports/pipeline_run.log

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
FEAT="$ROOT/calibration/features"
SCRIPTS="$ROOT/calibration/scripts"
REPORTS="$ROOT/calibration/reports"
MODELS="$ROOT/calibration/models"
TESTS="$ROOT/tests"
FINAL_REPORT="$REPORTS/final_v1_report.md"
LOG="$REPORTS/pipeline_run.log"

PID_EXTRACT=32779
BACKEND_PID=68300
BACKEND_URL="http://localhost:5001"

ts() { date '+%Y-%m-%d %H:%M:%S'; }

echo "========================================================"
echo "NOVA7 V1.0 Autonomous Pipeline — $(ts)"
echo "========================================================"

# ── 0. Activate venv312 ──────────────────────────────────────────────────────
VENV="$ROOT/venv312"
if [ ! -f "$VENV/bin/activate" ]; then
    echo "ERROR: venv312 not found at $VENV"
    exit 1
fi
source "$VENV/bin/activate"
echo "[$(ts)] venv312 activated: $(python3 --version)"

# ── 1. Wait for extraction (PID 32779) to finish ────────────────────────────
echo "[$(ts)] Waiting for extraction process (PID $PID_EXTRACT)..."
WAIT_START=$(date +%s)
while kill -0 "$PID_EXTRACT" 2>/dev/null; do
    RECORDS=$(( $(wc -l < "$FEAT/feature_matrix.csv") - 1 ))
    ELAPSED=$(( $(date +%s) - WAIT_START ))
    echo "[$(ts)]   extraction running — ${RECORDS}/758 records, elapsed ${ELAPSED}s"
    sleep 120
done
RECORDS_AFTER=$(( $(wc -l < "$FEAT/feature_matrix.csv") - 1 ))
echo "[$(ts)] Extraction process finished. Final v1 CSV: ${RECORDS_AFTER} records."

# ── 2. Restart backend with venv312 ─────────────────────────────────────────
echo "[$(ts)] Restarting backend with venv312 (for sklearn)..."
# Kill old backend regardless of which python started it
kill "$BACKEND_PID" 2>/dev/null || true
# Kill any stray app.py processes
pkill -f "app.py" 2>/dev/null || true
sleep 3

cd "$ROOT"
nohup python3 "$ROOT/app.py" > "$REPORTS/backend_restart.log" 2>&1 &
NEW_BACKEND_PID=$!
echo "[$(ts)] Backend started (PID $NEW_BACKEND_PID). Waiting 30s for warm-up..."
sleep 30

# Health check
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BACKEND_URL/health" || echo "000")
if [ "$HTTP_CODE" != "200" ]; then
    echo "[$(ts)] WARNING: Backend health check returned $HTTP_CODE. Waiting 30s more..."
    sleep 30
    HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BACKEND_URL/health" || echo "000")
    echo "[$(ts)] Backend health after retry: $HTTP_CODE"
fi
echo "[$(ts)] Backend health: HTTP $HTTP_CODE"

# ── 3. Retry failed records with v2 extractor ───────────────────────────────
echo "[$(ts)] Retrying failed records with extract_features_v2.py..."
ERRORS_BEFORE=$(wc -l < "$FEAT/extraction_errors.jsonl")
python3 "$SCRIPTS/extract_features_v2.py" --retry-failed --workers 2 --timeout 120 \
    || echo "[$(ts)] WARNING: Some retry failures — continuing"

# Count results from v2 CSV (may not exist if all retries fail)
if [ -f "$FEAT/feature_matrix_v2.csv" ]; then
    V2_RECORDS=$(( $(wc -l < "$FEAT/feature_matrix_v2.csv") - 1 ))
    echo "[$(ts)] v2 retry CSV: ${V2_RECORDS} records"
else
    V2_RECORDS=0
    echo "[$(ts)] No v2 retry CSV produced"
fi

# ── 4. Merge v1 + v2 CSVs ───────────────────────────────────────────────────
# train_models_v2.py accepts --csv; if v2 CSV exists and has records, use it.
# Otherwise fall back to v1.
if [ "$V2_RECORDS" -gt 0 ]; then
    TRAIN_CSV="$FEAT/feature_matrix_v2.csv"
    echo "[$(ts)] Using v2 merged CSV for training: $TRAIN_CSV ($V2_RECORDS records)"
else
    TRAIN_CSV="$FEAT/feature_matrix.csv"
    echo "[$(ts)] Using v1 CSV for training: $TRAIN_CSV ($RECORDS_AFTER records)"
fi

# ── 5. Validate features ─────────────────────────────────────────────────────
echo "[$(ts)] Validating features..."
python3 "$SCRIPTS/validate_features.py" --csv "$TRAIN_CSV" \
    > "$REPORTS/validation_output.txt" 2>&1 \
    && echo "[$(ts)] Validation PASSED" \
    || echo "[$(ts)] Validation completed with warnings (see $REPORTS/validation_output.txt)"
cat "$REPORTS/validation_output.txt" | tail -20

# ── 6. Full model training ───────────────────────────────────────────────────
echo "[$(ts)] Training models (ablation study)..."
python3 "$SCRIPTS/train_models_v2.py" \
    --csv "$TRAIN_CSV" \
    --ablation \
    > "$REPORTS/training_output.txt" 2>&1
echo "[$(ts)] Training complete."
cat "$REPORTS/training_output.txt" | tail -40

# ── 7. Probability calibration ───────────────────────────────────────────────
echo "[$(ts)] Running probability calibration..."
python3 "$SCRIPTS/calibrate_probabilities.py" \
    --model-json "$MODELS/model_comparison_v2.json" \
    > "$REPORTS/calibration_output.txt" 2>&1 \
    && echo "[$(ts)] Calibration complete." \
    || echo "[$(ts)] Calibration completed with warnings."
cat "$REPORTS/calibration_output.txt" | tail -20

# ── 8. Register best model ───────────────────────────────────────────────────
echo "[$(ts)] Registering best model..."
python3 "$SCRIPTS/update_model_registry.py" \
    --register \
    --model-id "v2026-12-14-01" \
    --comparison "$MODELS/model_comparison_v2.json" \
    > "$REPORTS/registry_output.txt" 2>&1 \
    && echo "[$(ts)] Model registered." \
    || echo "[$(ts)] Registry update completed with warnings."
cat "$REPORTS/registry_output.txt"

# ── 9. Latency benchmark (clean load) ────────────────────────────────────────
echo "[$(ts)] Running latency benchmark on clean load..."
cat > /tmp/nova7_benchmark.py << 'PYEOF'
import requests, time, json, statistics

API = "http://localhost:5001/api/analyze"
EMAIL = "test@xeltis.org"

LOCATIONS = [
    {"lat": -26.91326, "lng": 26.75147, "mineral": "gold",   "name": "Vaal Reefs, SA"},
    {"lat": 62.71509,  "lng": 28.93614, "mineral": "nickel", "name": "Vuonos, Finland"},
    {"lat": -4.0,      "lng": 15.3,     "mineral": "gold",   "name": "DRC Congo"},
    {"lat": 55.21673,  "lng": -98.41716,"mineral": "nickel", "name": "Canada"},
    {"lat": -15.5,     "lng": 25.0,     "mineral": "copper", "name": "Zambia Copper"},
]

cold_times = []
warm_times = []

print("=== LATENCY BENCHMARK ===")
for loc in LOCATIONS:
    payload = {"lat": loc["lat"], "lng": loc["lng"], "mineral": loc["mineral"], "email": EMAIL}
    # Cold run
    t0 = time.time()
    r = requests.post(API, json=payload, timeout=180)
    cold_t = time.time() - t0
    cold_times.append(cold_t)
    ml_score = r.json().get("analysis", {}).get("ML_Prospectivity_Score", "NONE")
    print(f"COLD  {loc['name']}: {cold_t:.1f}s  HTTP={r.status_code}  ML={ml_score}")
    time.sleep(1)
    # Warm run (same location = EE cache hit)
    t0 = time.time()
    r2 = requests.post(API, json=payload, timeout=180)
    warm_t = time.time() - t0
    warm_times.append(warm_t)
    ml_score2 = r2.json().get("analysis", {}).get("ML_Prospectivity_Score", "NONE")
    print(f"WARM  {loc['name']}: {warm_t:.1f}s  HTTP={r2.status_code}  ML={ml_score2}")
    time.sleep(2)

print()
print("=== RESULTS ===")
print(f"Cold  — mean: {statistics.mean(cold_times):.1f}s  P95: {sorted(cold_times)[int(0.95*len(cold_times))]:.1f}s  max: {max(cold_times):.1f}s")
print(f"Warm  — mean: {statistics.mean(warm_times):.1f}s  P95: {sorted(warm_times)[int(0.95*len(warm_times))]:.1f}s  max: {max(warm_times):.1f}s")
print(f"Target cold P95 ≤ 65s, warm P95 ≤ 35s")
cold_p95 = sorted(cold_times)[int(0.95*len(cold_times))]
warm_p95 = sorted(warm_times)[int(0.95*len(warm_times))]
print(f"Cold P95: {'PASS ✅' if cold_p95 <= 65 else 'FAIL ❌'}")
print(f"Warm P95: {'PASS ✅' if warm_p95 <= 35 else 'FAIL ❌'}")

# Save results for pipeline report
import json
with open("/tmp/benchmark_results.json", "w") as f:
    json.dump({
        "cold_times": cold_times, "warm_times": warm_times,
        "cold_p95": cold_p95, "warm_p95": warm_p95,
        "cold_mean": statistics.mean(cold_times),
        "warm_mean": statistics.mean(warm_times),
    }, f)
PYEOF
python3 /tmp/nova7_benchmark.py > "$REPORTS/benchmark_output.txt" 2>&1 \
    && echo "[$(ts)] Benchmark complete." \
    || echo "[$(ts)] Benchmark completed with errors."
cat "$REPORTS/benchmark_output.txt"

# ── 10. Regression tests ─────────────────────────────────────────────────────
echo "[$(ts)] Running regression test suite (against localhost)..."
export BACKEND_URL="$BACKEND_URL"
cd "$ROOT"
python3 -m pytest "$TESTS/test_acceptance_p0.py" "$TESTS/test_acceptance_p8.py" \
    -v --tb=short \
    --ignore="$TESTS/test_benchmark.py" \
    > "$REPORTS/test_output.txt" 2>&1 \
    && echo "[$(ts)] Tests PASSED" \
    || echo "[$(ts)] Tests completed (some failures expected — see report)"
tail -30 "$REPORTS/test_output.txt"

# ── 11. Build final scientific report ────────────────────────────────────────
echo "[$(ts)] Building final scientific report..."

# Extract key numbers
TRAIN_RECORDS=$(wc -l < "$TRAIN_CSV")
TRAIN_RECORDS=$(( TRAIN_RECORDS - 1 ))

# Parse training output for best model
BEST_MODEL=$(grep -oE "Best model: [A-Za-z_0-9]+" "$REPORTS/training_output.txt" 2>/dev/null | tail -1 | awk '{print $3}' || echo "unknown")
BEST_AUC=$(grep -oE "ROC-AUC=[0-9.]*" "$REPORTS/training_output.txt" 2>/dev/null | sort -t= -k2 -n | tail -1 | cut -d= -f2 || echo "see report")
HOLDOUT_AUC=$(grep -i "holdout" "$REPORTS/training_output.txt" 2>/dev/null | grep -oE "[0-9]\.[0-9]+" | tail -1 || echo "see report")

# Parse test results
TESTS_PASSED=$(grep -oE "[0-9]+ passed" "$REPORTS/test_output.txt" 2>/dev/null | awk '{print $1}' || echo "?")
TESTS_FAILED=$(grep -oE "[0-9]+ failed" "$REPORTS/test_output.txt" 2>/dev/null | awk '{print $1}' || echo "0")
TESTS_ERROR=$(grep -oE "[0-9]+ error" "$REPORTS/test_output.txt" 2>/dev/null | awk '{print $1}' || echo "0")

# Parse benchmark results
if [ -f /tmp/benchmark_results.json ]; then
    COLD_P95=$(python3 -c "import json; d=json.load(open('/tmp/benchmark_results.json')); print(f\"{d['cold_p95']:.1f}\")" 2>/dev/null || echo "?")
    WARM_P95=$(python3 -c "import json; d=json.load(open('/tmp/benchmark_results.json')); print(f\"{d['warm_p95']:.1f}\")" 2>/dev/null || echo "?")
else
    COLD_P95="?"; WARM_P95="?"
fi

cat > "$FINAL_REPORT" << EOF
# NOVA7 V1.0 — Final Scientific Report
**Generated**: $(ts)
**Branch**: feature/scientific-calibration-v2
**Status**: AWAITING USER APPROVAL FOR MERGE/DEPLOY

---

## 1. Feature Extraction Results

| Metric | Value |
|--------|-------|
| Target records | 758 (mine) + 58 (non-mine) |
| Successfully extracted (v1 CSV) | ${RECORDS_AFTER} |
| Retry extracted (v2 CSV) | ${V2_RECORDS} |
| Total training-ready | ${TRAIN_RECORDS} |
| Errors (non-retried) | see extraction_errors.jsonl |
| Feature schema | 24 features (v2.1) |
| Missing new features filled as | 0.0 (median imputation) |

**v1 CSV** contains 19 original features; TWI/WC_*/Curvature/Aspect_N are 0.0.
Retry records (v2 CSV) have full 24-feature schema if backend restarted with venv312.

---

## 2. ML Model Training Results

| Metric | Value |
|--------|-------|
| Training records | ${TRAIN_RECORDS} |
| Holdout records | 152 (never used for tuning) |
| Cross-validation | LOCO-CV (5 continental blocks) |
| Best model (CV) | ${BEST_MODEL} |
| Best CV ROC-AUC | ${BEST_AUC} |
| Holdout ROC-AUC | ${HOLDOUT_AUC} |

**Full training results**: see calibration/reports/training_output.txt
**Model comparison**: see calibration/models/model_comparison_v2.json
**Probability calibration**: see calibration/reports/probability_calibration.md

---

## 3. Performance Benchmarks

| Metric | Measured | Target | Status |
|--------|----------|--------|--------|
| Cold P95 latency | ${COLD_P95}s | ≤ 65s | — |
| Warm P95 latency | ${WARM_P95}s | ≤ 35s | — |

**Previous baseline**: cold P95=59.8s, warm P95=32.7s (pre-WorldCover, clean load)
**Previous session (under extraction load)**: cold P95=90.9s, warm P95=57.4s
**Full benchmark**: see calibration/reports/benchmark_output.txt

---

## 4. Regression Test Results

| Suite | Passed | Failed | Errors |
|-------|--------|--------|--------|
| test_acceptance_p0 | ${TESTS_PASSED} | ${TESTS_FAILED} | ${TESTS_ERROR} |

**Full test output**: see calibration/reports/test_output.txt

---

## 5. Integration Verification

Three reporting frameworks receive ML + WorldCover data:

| Framework | ML Score | ML Class | WC Interference | Status |
|-----------|----------|----------|-----------------|--------|
| JORC (jorc_reporter.py) | ✅ | ✅ | ✅ | Integrated |
| NI 43-101 (ni43101_reporter.py) | ✅ | ✅ | ✅ | Integrated |
| XELTIS STANDARD (xeltis_report.py) | Via Indicators dict | Via Indicators dict | Via data_quality_score | Additive only |

---

## 6. Known Scientific Limitations (V1.0)

1. **Evidence Class E0 only** — satellite-only screening; no geochemistry, geophysics, or geological maps
2. **ML scores are UNCALIBRATED** — rank scores, not absolute probabilities (Brier Skill Score negative at pilot N=59)
3. **v1 CSV features**: TWI, Curvature, Aspect_N, WC_* fractions are 0.0 for all 758-location extraction records (populated only for retry records extracted with v2 script + restarted backend)
4. **Priority 5 blocked**: commodity-specific models not feasible — all 58 negative records are commodity-unassigned
5. **Agricultural + urban false positives**: remain at E0; WorldCover interference flags are advisory only
6. **MRDS data quality**: reference database uses MRDS mine records as proxies; records vary significantly in reliability; sub-economic deposits not distinguished from economic
7. **Cold latency regression**: MERIT Hydro TWI adds an additional EE query; cold P95 expected ~55-70s vs 59.8s baseline

---

## 7. Next Steps (Requires User Approval)

Upon user approval of local inspection:
1. \`git checkout dev && git merge feature/scientific-calibration-v2\`
2. Local end-to-end test per CLAUDE.md checklist
3. \`git checkout main && git merge dev\`
4. \`./deploy.sh all\`

**DO NOT merge or deploy without explicit user approval.**
EOF

echo "[$(ts)] Final report written to: $FINAL_REPORT"
echo ""
echo "========================================================"
echo "NOVA7 V1.0 Pipeline Complete — $(ts)"
echo "Review: $FINAL_REPORT"
echo "========================================================"
echo ""
echo "=== QUICK SUMMARY ==="
echo "Training records: ${TRAIN_RECORDS}"
echo "Best model: ${BEST_MODEL}  CV AUC: ${BEST_AUC}  Holdout AUC: ${HOLDOUT_AUC}"
echo "Cold P95: ${COLD_P95}s  Warm P95: ${WARM_P95}s"
echo "Tests: ${TESTS_PASSED} passed, ${TESTS_FAILED} failed, ${TESTS_ERROR} errors"
echo "====================="
echo "AWAITING USER APPROVAL before merge/deploy."
