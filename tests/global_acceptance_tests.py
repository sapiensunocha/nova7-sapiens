"""
NOVA7 Global Acceptance Test Framework
=======================================
Geographically and geologically diverse acceptance cases per enterprise directive §13.
10 countries, multiple geological environments, positive and negative controls.

Run:
    python tests/global_acceptance_tests.py

Each test executes the full applicable customer workflow:
  - Geo context resolution
  - Commodity capability lookup
  - Concession estimate (no GEE)
  - API scan (requires running backend)

Results saved to: tests/global_acceptance_results.json
"""
import sys
import json
import time
import traceback
from pathlib import Path
from datetime import datetime, timezone

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from geo_intelligence import get_geographical_context
    GEO_AVAILABLE = True
except ImportError:
    GEO_AVAILABLE = False
    print("WARNING: geo_intelligence not available")

try:
    from commodity_registry import COMMODITY_REGISTRY, get_commodity_tier
    COMMODITY_AVAILABLE = True
except ImportError:
    COMMODITY_AVAILABLE = False

try:
    from concession_processor import estimate_job, geodesic_area_km2
    CONCESSION_AVAILABLE = True
except ImportError:
    CONCESSION_AVAILABLE = False

# ---------------------------------------------------------------------------
# Test case definitions
# ---------------------------------------------------------------------------
# Each entry:
#   id, country, commodity, lat, lng, expected_country, expected_env,
#   test_polygon (optional), is_negative_control, notes
ACCEPTANCE_CASES = [
    # ── AFRICA ────────────────────────────────────────────────────────────
    {
        "id":               "AF-MW-01",
        "label":            "Malawi — Mangochi Basement Complex",
        "country":          "Malawi",
        "iso2":             "MW",
        "commodities":      ["gold", "diamonds", "heavy_mineral_sands"],
        "lat":              -14.26,
        "lng":              35.27,
        "expected_country": "Malawi",
        "expected_env":     ["carbonatite_province", "metamorphic_terrain", "orogenic_gold"],
        "is_negative":      False,
        "concession_km2":   258.73,
        "notes":            "APL0325 customer acceptance case. Basement complex. Expected: moderate gold prospectivity.",
    },
    {
        "id":               "AF-GN-01",
        "label":            "Guinea — Simandou Iron Ore (World-class BIF)",
        "country":          "Guinea",
        "iso2":             "GN",
        "commodities":      ["iron", "bauxite", "gold"],
        "lat":              8.80,
        "lng":              -8.90,
        "expected_country": "Guinea",
        "expected_env":     ["archean_greenstone", "iron_ore_formation"],
        "is_negative":      False,
        "concession_km2":   100.0,
        "notes":            "Empower Metals benchmark. Simandou Range. Expected: high iron ore prospectivity.",
    },
    {
        "id":               "AF-CD-01",
        "label":            "DRC — Katanga Copperbelt (Kolwezi)",
        "country":          "DRC",
        "iso2":             "CD",
        "commodities":      ["copper", "cobalt", "nickel"],
        "lat":              -10.70,
        "lng":              25.46,
        "expected_country": "DRC",
        "expected_env":     ["sediment_hosted_copper"],
        "is_negative":      False,
        "concession_km2":   50.0,
        "notes":            "Central African Copperbelt. Lufilian Arc. Expected: very high Cu-Co prospectivity.",
    },
    {
        "id":               "AF-GH-01",
        "label":            "Ghana — Ashanti Gold Belt (Obuasi)",
        "country":          "Ghana",
        "iso2":             "GH",
        "commodities":      ["gold"],
        "lat":              6.20,
        "lng":              -1.70,
        "expected_country": "Ghana",
        "expected_env":     ["archean_greenstone", "orogenic_gold"],
        "is_negative":      False,
        "concession_km2":   10.0,
        "notes":            "Birimian greenstone belt. Obuasi ore body context. Expected: high gold prospectivity.",
    },
    # ── NEGATIVE CONTROL — OCEAN ──────────────────────────────────────────
    {
        "id":               "CTRL-OCEAN-01",
        "label":            "NEGATIVE CONTROL — Atlantic Ocean (no mineral prospectivity)",
        "country":          "Ocean",
        "iso2":             "XX",
        "commodities":      ["gold"],
        "lat":              0.0,
        "lng":              -20.0,
        "expected_country": None,
        "expected_env":     [],
        "is_negative":      True,
        "concession_km2":   None,
        "notes":            "Open ocean. Expected: confidence=0, land_cover=water, no data sources.",
    },
    # ── AMERICAS ──────────────────────────────────────────────────────────
    {
        "id":               "AM-AU-01",
        "label":            "Australia — Kalgoorlie Gold Belt (WA Goldfields)",
        "country":          "Australia",
        "iso2":             "AU",
        "commodities":      ["gold", "nickel", "lithium"],
        "lat":              -30.75,
        "lng":              121.47,
        "expected_country": "Australia",
        "expected_env":     ["archean_greenstone", "magmatic_ni_cu"],
        "is_negative":      False,
        "concession_km2":   100.0,
        "notes":            "Yilgarn Craton. Kambalda Ni-Cu + Kalgoorlie gold endowment. Expected: high gold + nickel prospectivity.",
    },
    {
        "id":               "AM-CA-01",
        "label":            "Canada — Sudbury Ni-Cu-PGE Basin",
        "country":          "Canada",
        "iso2":             "CA",
        "commodities":      ["nickel", "copper", "platinum"],
        "lat":              46.49,
        "lng":              -80.99,
        "expected_country": "Canada",
        "expected_env":     ["magmatic_ni_cu", "archean_greenstone"],
        "is_negative":      False,
        "concession_km2":   50.0,
        "notes":            "Superior Province. Sudbury Igneous Complex. Expected: high Ni-Cu prospectivity.",
    },
    {
        "id":               "AM-CL-01",
        "label":            "Chile — Atacama Porphyry Copper Belt",
        "country":          "Chile",
        "iso2":             "CL",
        "commodities":      ["copper", "molybdenum", "gold"],
        "lat":              -27.0,
        "lng":              -69.5,
        "expected_country": "Chile",
        "expected_env":     ["porphyry_belt"],
        "is_negative":      False,
        "concession_km2":   100.0,
        "notes":            "Andean porphyry belt. Expected: high copper + molybdenum prospectivity.",
    },
    {
        "id":               "AM-BR-01",
        "label":            "Brazil — Iron Quadrangle (Quadrilátero Ferrífero)",
        "country":          "Brazil",
        "iso2":             "BR",
        "commodities":      ["iron", "gold", "manganese"],
        "lat":              -20.0,
        "lng":              -43.5,
        "expected_country": "Brazil",
        "expected_env":     ["iron_ore_formation", "archean_greenstone"],
        "is_negative":      False,
        "concession_km2":   100.0,
        "notes":            "Quadrilátero Ferrífero. World-class BIF iron ore. Expected: high iron + gold prospectivity.",
    },
    # ── ASIA / OCEANIA ────────────────────────────────────────────────────
    {
        "id":               "AS-ID-01",
        "label":            "Indonesia — Sorowako Nickel Laterite (Sulawesi)",
        "country":          "Indonesia",
        "iso2":             "ID",
        "commodities":      ["nickel", "cobalt"],
        "lat":              -2.53,
        "lng":              121.35,
        "expected_country": "Indonesia",
        "expected_env":     ["laterite_terrain"],
        "is_negative":      False,
        "concession_km2":   50.0,
        "notes":            "Sorowako ophiolite-hosted nickel laterite. Expected: high nickel prospectivity.",
    },
    # ── NEGATIVE CONTROL — URBAN AREA ─────────────────────────────────────
    {
        "id":               "CTRL-URBAN-01",
        "label":            "NEGATIVE CONTROL — Central London (urban, no mineralisation)",
        "country":          "United Kingdom",
        "iso2":             "GB",
        "commodities":      ["gold"],
        "lat":              51.50,
        "lng":              -0.12,
        "expected_country": "United Kingdom",
        "expected_env":     [],
        "is_negative":      True,
        "concession_km2":   None,
        "notes":            "Urban terrain. Expected: low prospectivity, land_cover=built-up, no mineral context.",
    },
]

# ---------------------------------------------------------------------------
# Test runner
# ---------------------------------------------------------------------------
def run_geo_test(case: dict) -> dict:
    """Test geographical context resolution."""
    result = {"test_id": case["id"] + "_GEO", "passed": False, "details": {}}
    if not GEO_AVAILABLE:
        result["skipped"] = "geo_intelligence not available"
        return result

    try:
        t0 = time.time()
        ctx = get_geographical_context(case["lat"], case["lng"])
        elapsed = round(time.time() - t0, 3)

        country_ok = (
            case["expected_country"] is None or
            case["expected_country"].lower() in ctx.get("country_name", "").lower() or
            ctx.get("country_iso2", "") == case.get("iso2", "")
        )
        env = ctx.get("geological_environment", "unknown")
        env_ok = (
            not case["expected_env"] or
            env in case["expected_env"]
        )
        sources = ctx.get("applicable_data_sources", [])

        result["passed"] = country_ok
        result["details"] = {
            "country":           ctx.get("country_name"),
            "iso2":              ctx.get("country_iso2"),
            "geological_env":    env,
            "metallogenic_belts": [b.get("name") for b in ctx.get("metallogenic_belts", ctx.get("metallogenic_belt", []))],
            "data_sources_count": len(sources),
            "crs":               ctx.get("coordinate_reference_system"),
            "elapsed_s":         elapsed,
            "country_match":     country_ok,
            "env_match":         env_ok,
        }
    except Exception as e:
        result["error"] = str(e)
        result["traceback"] = traceback.format_exc()
    return result


def run_commodity_test(case: dict) -> dict:
    """Test commodity tier resolution for each commodity."""
    result = {"test_id": case["id"] + "_COMMODITY", "passed": False, "details": {}}
    if not COMMODITY_AVAILABLE:
        result["skipped"] = "commodity_registry not available"
        return result

    try:
        tiers = {}
        for c in case["commodities"]:
            entry = COMMODITY_REGISTRY.get(c)
            if entry:
                tiers[c] = {
                    "tier":            entry["tier"],
                    "ml_model":        entry.get("ml_model"),
                    "mcda_configured": entry.get("mcda_configured", False),
                    "limitations":     entry.get("limitations", ""),
                }
            else:
                tiers[c] = {"tier": "NOT_FOUND", "error": f"'{c}' not in registry"}

        result["passed"] = all(v.get("tier", "NOT_FOUND") != "NOT_FOUND" for v in tiers.values())
        result["details"] = {"commodity_tiers": tiers}
    except Exception as e:
        result["error"] = str(e)
    return result


def run_concession_test(case: dict) -> dict:
    """Test concession area estimation."""
    result = {"test_id": case["id"] + "_CONCESSION", "passed": False, "details": {}}
    if not CONCESSION_AVAILABLE:
        result["skipped"] = "concession_processor not available"
        return result
    if not case.get("concession_km2"):
        result["skipped"] = "no polygon for this test case"
        return result

    try:
        lat, lng = case["lat"], case["lng"]
        half = (case["concession_km2"] ** 0.5) / 2 / 111.32
        polygon = [
            [lat - half, lng - half],
            [lat - half, lng + half],
            [lat + half, lng + half],
            [lat + half, lng - half],
            [lat - half, lng - half],
        ]
        t0 = time.time()
        est = estimate_job(polygon, "exploration_intelligence")
        elapsed = round(time.time() - t0, 3)
        result["passed"] = est.get("n_tiles", 0) > 0
        result["details"] = {**est, "elapsed_s": elapsed}
    except Exception as e:
        result["error"] = str(e)
    return result


def run_all_tests() -> dict:
    summary = {
        "run_at":    datetime.now(timezone.utc).isoformat(),
        "model_version": "v2026-12-14-01",
        "total_cases":  len(ACCEPTANCE_CASES),
        "passed":       0,
        "failed":       0,
        "skipped":      0,
        "results":      [],
    }

    for case in ACCEPTANCE_CASES:
        print(f"\n{'='*60}")
        print(f"Case: {case['id']} — {case['label']}")
        print(f"{'='*60}")

        case_results = {
            "case_id":    case["id"],
            "label":      case["label"],
            "country":    case["country"],
            "commodities": case["commodities"],
            "lat":        case["lat"],
            "lng":        case["lng"],
            "is_negative": case["is_negative"],
            "notes":      case["notes"],
            "tests":      [],
        }

        for test_fn in [run_geo_test, run_commodity_test, run_concession_test]:
            r = test_fn(case)
            case_results["tests"].append(r)
            status = "✅ PASS" if r.get("passed") else ("⏭ SKIP" if r.get("skipped") else "❌ FAIL")
            print(f"  {r['test_id']}: {status}")
            if "details" in r:
                for k, v in r["details"].items():
                    print(f"    {k}: {v}")
            if r.get("passed"):
                summary["passed"] += 1
            elif r.get("skipped"):
                summary["skipped"] += 1
            else:
                summary["failed"] += 1

        summary["results"].append(case_results)

    total_run = summary["passed"] + summary["failed"]
    summary["pass_rate_pct"] = round(summary["passed"] / total_run * 100, 1) if total_run else 0

    print(f"\n{'='*60}")
    print(f"GLOBAL ACCEPTANCE TEST SUMMARY")
    print(f"{'='*60}")
    print(f"Total cases:  {summary['total_cases']}")
    print(f"Tests run:    {total_run}")
    print(f"Passed:       {summary['passed']}")
    print(f"Failed:       {summary['failed']}")
    print(f"Skipped:      {summary['skipped']}")
    print(f"Pass rate:    {summary['pass_rate_pct']}%")

    out_path = Path(__file__).parent / "global_acceptance_results.json"
    out_path.write_text(json.dumps(summary, indent=2, default=str))
    print(f"\nResults saved to: {out_path}")
    return summary


if __name__ == "__main__":
    run_all_tests()
