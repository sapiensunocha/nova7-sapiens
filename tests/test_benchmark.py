"""
tests/test_benchmark.py — Benchmark & Spectral Validation Tests
===============================================================
Tests for xeltis_benchmark.py:
  - Spectral index formula validation against USGS Spectral Library v7
  - Local performance benchmarks (financial, twin, chain, guardian)
  - GEE performance endpoint (must be unavailable / not live)
  - Accuracy claims policy (must not be inflated)

Run: python3 -m pytest tests/test_benchmark.py -v --tb=short
"""

import sys
import math
import importlib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT))


class TestSpectralValidation(unittest.TestCase):
    """Validate XELTIS spectral indices against USGS Spectral Library v7 reference spectra."""

    def setUp(self):
        try:
            self.bm = importlib.import_module("xeltis_benchmark")
        except ImportError as e:
            self.skipTest(f"Cannot import xeltis_benchmark: {e}")

    # ── Core formula tests ─────────────────────────────────────────────────────

    def test_iron_oxide_formula_basic(self):
        """Iron oxide index = B4/B2; B2=0 returns 0.0 (no division by zero)."""
        bm = self.bm
        self.assertAlmostEqual(bm.compute_iron_oxide_index(0.14, 0.08), 1.75, places=4)
        self.assertEqual(bm.compute_iron_oxide_index(0.14, 0.0), 0.0)

    def test_hydroxyl_formula_basic(self):
        """Hydroxyl index = B11/B12; B12=0 returns 0.0."""
        bm = self.bm
        self.assertAlmostEqual(bm.compute_hydroxyl_index(0.28, 0.26), 1.0769, places=4)
        self.assertEqual(bm.compute_hydroxyl_index(0.28, 0.0), 0.0)

    def test_silica_formula_basic(self):
        """Silica index = B12/B11; B11=0 returns 0.0."""
        bm = self.bm
        self.assertAlmostEqual(bm.compute_silica_index(0.26, 0.28), 0.9286, places=4)
        self.assertEqual(bm.compute_silica_index(0.26, 0.0), 0.0)

    # ── USGS Reference spectra tests ──────────────────────────────────────────

    def test_all_5_reference_minerals_present(self):
        """USGS_REFERENCE_SPECTRA must contain all 5 required minerals."""
        expected = {"goethite", "kaolinite", "quartz", "limonite", "serpentinite"}
        actual = set(self.bm.USGS_REFERENCE_SPECTRA.keys())
        self.assertEqual(actual, expected,
                         f"Missing minerals: {expected - actual}")

    def test_spectral_validation_runs_all_minerals(self):
        """_run_spectral_validation() must return results for all 5 reference minerals."""
        report = self.bm._run_spectral_validation()
        self.assertIn("minerals", report)
        self.assertIn("aggregate", report)
        for mineral in ["goethite", "kaolinite", "quartz", "limonite", "serpentinite"]:
            self.assertIn(mineral, report["minerals"],
                          f"Mineral '{mineral}' missing from validation results")

    def test_goethite_iron_oxide_within_10pct(self):
        """Iron oxide index for goethite (B4/B2) must be within 10% of expected 1.75."""
        spec = self.bm.USGS_REFERENCE_SPECTRA["goethite"]
        computed = self.bm.compute_iron_oxide_index(spec["B04"], spec["B02"])
        expected = spec["expected_iron_oxide"]
        rel_err = abs(computed - expected) / abs(expected) * 100.0
        self.assertLessEqual(rel_err, 10.0,
                             f"Goethite iron oxide index: computed={computed:.4f}, "
                             f"expected={expected:.4f}, error={rel_err:.2f}%")

    def test_kaolinite_hydroxyl_within_10pct(self):
        """Hydroxyl index for kaolinite (B11/B12) must be within 10% of expected 1.18."""
        spec = self.bm.USGS_REFERENCE_SPECTRA["kaolinite"]
        computed = self.bm.compute_hydroxyl_index(spec["B11"], spec["B12"])
        expected = spec["expected_hydroxyl"]
        rel_err = abs(computed - expected) / abs(expected) * 100.0
        self.assertLessEqual(rel_err, 10.0,
                             f"Kaolinite hydroxyl index: computed={computed:.4f}, "
                             f"expected={expected:.4f}, error={rel_err:.2f}%")

    def test_quartz_silica_within_10pct(self):
        """Silica index for quartz (B12/B11) must be within 10% of expected 1.14."""
        spec = self.bm.USGS_REFERENCE_SPECTRA["quartz"]
        computed = self.bm.compute_silica_index(spec["B12"], spec["B11"])
        expected = spec["expected_silica"]
        rel_err = abs(computed - expected) / abs(expected) * 100.0
        self.assertLessEqual(rel_err, 10.0,
                             f"Quartz silica index: computed={computed:.4f}, "
                             f"expected={expected:.4f}, error={rel_err:.2f}%")

    def test_validate_index_structure(self):
        """_validate_index() must return all required fields."""
        result = self.bm._validate_index(1.75, 1.75, "iron_oxide")
        for field in ["index", "computed", "expected", "absolute_error",
                      "relative_error_pct", "within_10pct_tolerance"]:
            self.assertIn(field, result, f"Field '{field}' missing from _validate_index result")

    def test_aggregate_has_all_index_types(self):
        """Aggregate validation results must cover iron_oxide, hydroxyl, and silica."""
        report = self.bm._run_spectral_validation()
        for idx in ["iron_oxide", "hydroxyl", "silica"]:
            self.assertIn(idx, report["aggregate"],
                          f"Index '{idx}' missing from aggregate results")

    def test_aggregate_pct_within_tolerance_field(self):
        """Aggregate must include pct_within_tolerance for each index."""
        report = self.bm._run_spectral_validation()
        for idx in ["iron_oxide", "hydroxyl", "silica"]:
            agg = report["aggregate"][idx]
            self.assertIn("pct_within_tolerance", agg)
            pct = agg["pct_within_tolerance"]
            self.assertGreaterEqual(pct, 0.0)
            self.assertLessEqual(pct, 100.0)


class TestAccuracyClaimsPolicy(unittest.TestCase):
    """Accuracy claims policy must be present and must not make unsupported superiority claims."""

    def setUp(self):
        try:
            self.bm = importlib.import_module("xeltis_benchmark")
        except ImportError as e:
            self.skipTest(f"Cannot import xeltis_benchmark: {e}")

    def test_accuracy_policy_constant_exists(self):
        """ACCURACY_CLAIMS_POLICY constant must be defined."""
        self.assertTrue(hasattr(self.bm, "ACCURACY_CLAIMS_POLICY"),
                        "ACCURACY_CLAIMS_POLICY constant not found in xeltis_benchmark")

    def test_policy_does_not_claim_superior_accuracy(self):
        """
        Policy must not claim XELTIS is superior to conventional methods
        without measured evidence. Keyword check: policy must contain
        language consistent with 'do not claim superior accuracy'.
        """
        policy = self.bm.ACCURACY_CLAIMS_POLICY.lower()
        # Must contain the core disclaimer
        self.assertIn("not claim superior", policy,
                      "Accuracy policy must state 'does not claim superior accuracy'")

    def test_policy_references_usgs(self):
        """Policy must reference USGS reference spectra as the validation basis."""
        policy = self.bm.ACCURACY_CLAIMS_POLICY
        self.assertIn("USGS", policy,
                      "Accuracy policy must reference USGS reference spectra")

    def test_policy_acknowledges_no_field_validation(self):
        """Policy must acknowledge that field ground-truth validation has not been conducted."""
        policy = self.bm.ACCURACY_CLAIMS_POLICY.lower()
        # At minimum, must note it validates formula correctness, not field accuracy
        self.assertTrue(
            "formula" in policy or "not been conducted" in policy or "not conducted" in policy,
            "Accuracy policy must note that field validation has not been conducted"
        )

    def test_policy_text_in_source_file(self):
        """xeltis_benchmark.py source must contain the do-not-claim language."""
        source = (REPO_ROOT / "xeltis_benchmark.py").read_text()
        self.assertIn("not claim superior", source.lower(),
                      "Source does not contain required accuracy disclaimer language")


class TestPerformanceBenchmarks(unittest.TestCase):
    """Local performance benchmarks (no GEE required) must run and return results."""

    def setUp(self):
        try:
            self.bm = importlib.import_module("xeltis_benchmark")
        except ImportError as e:
            self.skipTest(f"Cannot import xeltis_benchmark: {e}")

    def test_performance_targets_defined(self):
        """PERFORMANCE_TARGETS must include all 4 required targets."""
        targets = self.bm.PERFORMANCE_TARGETS
        for key in ["gee_p95_seconds", "financial_p95_ms",
                    "idw_model_p95_ms", "chain_verify_p95_ms"]:
            self.assertIn(key, targets, f"Performance target '{key}' not defined")

    def test_financial_benchmark_runs(self):
        """Financial Monte Carlo benchmark must complete and return p50/p95."""
        result = self.bm._bench_financial(n_runs=3)
        if result.get("skipped"):
            self.skipTest(f"financial_engine not available: {result.get('error')}")
        for key in ["p50_ms", "p95_ms", "meets_target"]:
            self.assertIn(key, result, f"Key '{key}' missing from financial benchmark result")
        self.assertGreater(result["p50_ms"], 0, "P50 must be > 0 ms")

    def test_idw_model_benchmark_runs(self):
        """IDW block model benchmark must complete and return p50/p95."""
        result = self.bm._bench_idw_model(n_runs=3)
        if result.get("skipped"):
            self.skipTest(f"xeltis_twin not available: {result.get('error')}")
        for key in ["p50_ms", "p95_ms", "meets_target", "n_blocks", "n_samples"]:
            self.assertIn(key, result, f"Key '{key}' missing from IDW benchmark result")
        self.assertEqual(result["n_blocks"], 8000, "IDW benchmark must use exactly 8000 blocks")
        self.assertEqual(result["n_samples"], 100, "IDW benchmark must use exactly 100 samples")

    def test_chain_verify_benchmark_runs(self):
        """Hash chain verify benchmark must complete and return p50/p95."""
        result = self.bm._bench_chain_verify(n_runs=3)
        if result.get("skipped"):
            self.skipTest(f"xeltis_chain not available: {result.get('error')}")
        for key in ["p50_ms", "p95_ms", "meets_target", "chain_length"]:
            self.assertIn(key, result, f"Key '{key}' missing from chain benchmark result")
        self.assertEqual(result["chain_length"], 100, "Chain benchmark must verify 100 entries")

    def test_guardian_audit_benchmark_runs(self):
        """Guardian ESG audit benchmark must complete."""
        result = self.bm._bench_guardian_audit(n_runs=3)
        if result.get("skipped"):
            self.skipTest(f"xeltis_guardian not available: {result.get('error')}")
        for key in ["p50_ms", "p95_ms", "n_categories"]:
            self.assertIn(key, result, f"Key '{key}' missing from guardian benchmark result")

    def test_all_benchmarks_finish_without_exception(self):
        """
        All 4 local benchmarks must complete without raising an exception.
        Each must return a dict (even if skipped).
        """
        for fn_name in ["_bench_financial", "_bench_idw_model",
                        "_bench_chain_verify", "_bench_guardian_audit"]:
            fn = getattr(self.bm, fn_name)
            try:
                result = fn(n_runs=2)
                self.assertIsInstance(result, dict,
                                      f"{fn_name} must return a dict")
            except Exception as exc:
                self.fail(f"{fn_name} raised an exception: {exc}")


class TestGEEPerformanceEndpoint(unittest.TestCase):
    """GEE performance endpoint must report as unavailable (not live) in all environments."""

    def setUp(self):
        try:
            import flask
            self.bm = importlib.import_module("xeltis_benchmark")
            app = flask.Flask(__name__)
            app.register_blueprint(self.bm.benchmark_app)
            self.client = app.test_client()
        except ImportError as e:
            self.skipTest(f"Cannot set up Flask test client: {e}")

    def test_gee_performance_returns_not_available(self):
        """GET /api/benchmark/gee-performance must return available: false."""
        resp = self.client.get("/api/benchmark/gee-performance")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("available", data,
                      "Response must contain 'available' field")
        self.assertFalse(data["available"],
                         "GEE performance must not be marked available in test environment")

    def test_gee_performance_has_reason(self):
        """GEE performance response must explain why it is unavailable."""
        resp = self.client.get("/api/benchmark/gee-performance")
        data = resp.get_json()
        self.assertIn("reason", data,
                      "GEE performance response must include a 'reason' field")
        self.assertGreater(len(data["reason"]), 10,
                           "Reason field must be substantive (not empty)")

    def test_spectral_validation_endpoint(self):
        """GET /api/benchmark/spectral-validation must return 200 with mineral results."""
        resp = self.client.get("/api/benchmark/spectral-validation")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("results", data)
        self.assertIn("minerals", data["results"])
        self.assertIn("accuracy_policy", data)

    def test_index_accuracy_endpoint(self):
        """GET /api/benchmark/index-accuracy must return aggregate per-index accuracy."""
        resp = self.client.get("/api/benchmark/index-accuracy")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("index_summary", data)
        self.assertIn("overall_within_tolerance_pct", data)

    def test_methodology_endpoint(self):
        """GET /api/benchmark/methodology must return methodology and limitations."""
        resp = self.client.get("/api/benchmark/methodology")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("limitations", data)
        self.assertIn("references", data)
        self.assertGreaterEqual(len(data["limitations"]), 3,
                                "Methodology must document at least 3 limitations")

    def test_targets_endpoint(self):
        """GET /api/benchmark/targets must return all 4 performance targets."""
        resp = self.client.get("/api/benchmark/targets")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("performance_targets", data)
        for key in ["gee_p95_seconds", "financial_p95_ms",
                    "idw_model_p95_ms", "chain_verify_p95_ms"]:
            self.assertIn(key, data["performance_targets"],
                          f"Target '{key}' missing from /api/benchmark/targets response")


if __name__ == "__main__":
    unittest.main()
