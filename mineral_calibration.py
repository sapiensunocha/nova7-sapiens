"""
mineral_calibration.py — NOVA7 / XELTIS Mineral Prospectivity Calibration Runner
==================================================================================
Calls the NOVA7 backend ``/api/analyze`` endpoint for every record in the
``mineral_reference_db`` and computes ROC-AUC, PR-AUC, F1, sensitivity,
specificity, and a full per-location breakdown.

The resulting JSON validation report is written to:
  /tmp/acceptance_reports/calibration_report.json

Usage (standalone)
------------------
  # With the backend running on localhost:5001
  python mineral_calibration.py

  # Limit to first 10 locations for a quick smoke-test
  python mineral_calibration.py --max 10

  # Skip slow/unusable sites (deep ocean, water bodies)
  python mineral_calibration.py --skip-slow

Dependencies
------------
Standard library only: urllib.request, urllib.error, json, time, math,
collections, datetime, argparse, os, pathlib.

No third-party packages required.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BACKEND_URL: str = "http://127.0.0.1:5001/api/analyze"
REPORT_DIR: pathlib.Path = pathlib.Path("/tmp/acceptance_reports")
REPORT_FILE: pathlib.Path = REPORT_DIR / "calibration_report.json"

NOVA7_VERSION: str = "XELTIS-2026"

# Land-cover types that produce no useful mineral signal (scanning is pointless)
_SKIP_LAND_COVERS: set[str] = {"water"}

# Default pause between API calls (seconds) — avoids hammering the local server
_INTER_CALL_DELAY_S: float = 1.0

# Confidence threshold sweep step
_THRESHOLD_STEP: int = 1


# ---------------------------------------------------------------------------
# 1. scan_location
# ---------------------------------------------------------------------------

def scan_location(lat: float, lng: float, mineral: str = "gold",
                  timeout: int = 120) -> dict[str, Any]:
    """
    Call POST /api/analyze for one geographic location.

    Parameters
    ----------
    lat, lng : float
        WGS-84 decimal degrees.
    mineral : str
        Primary commodity to pass as the ``mineral`` payload field.
        The backend normalises this internally.
    timeout : int
        HTTP request timeout in seconds.

    Returns
    -------
    dict with keys:
        confidence (float | None)
        indicators (dict)
        elapsed_s (float)
        raw_response (dict)
        error (str | None)  — present and non-None on failure
    """
    payload: dict[str, Any] = {
        "lat": lat,
        "lng": lng,
        "mineral": mineral,
        # test@xeltis.org is in _ADMIN_EMAILS in gold.py → unlimited, no quota
        "email": "test@xeltis.org",
    }

    body_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        BACKEND_URL,
        data=body_bytes,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            elapsed = time.perf_counter() - t0
            raw = json.loads(resp.read().decode("utf-8"))

        # Navigate the response tree to extract confidence and indicators.
        analysis = raw.get("analysis") or raw.get("data", {}).get("analysis", {}) or {}
        confidence = (
            analysis.get("Confidence")
            or analysis.get("confidence")
            or raw.get("confidence")
        )
        # Coerce to float if present
        if confidence is not None:
            try:
                confidence = float(confidence)
            except (TypeError, ValueError):
                confidence = None

        indicators = (
            analysis.get("Indicators")
            or analysis.get("indicators")
            or {}
        )

        return {
            "confidence": confidence,
            "indicators": indicators,
            "elapsed_s": round(elapsed, 2),
            "raw_response": raw,
            "error": None,
        }

    except urllib.error.HTTPError as exc:
        elapsed = time.perf_counter() - t0
        body_text = ""
        try:
            body_text = exc.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        return {
            "confidence": None,
            "indicators": {},
            "elapsed_s": round(elapsed, 2),
            "raw_response": {},
            "error": f"HTTP {exc.code}: {body_text[:300]}",
        }

    except urllib.error.URLError as exc:
        elapsed = time.perf_counter() - t0
        return {
            "confidence": None,
            "indicators": {},
            "elapsed_s": round(elapsed, 2),
            "raw_response": {},
            "error": f"URLError: {exc.reason}",
        }

    except TimeoutError:
        elapsed = time.perf_counter() - t0
        return {
            "confidence": None,
            "indicators": {},
            "elapsed_s": round(elapsed, 2),
            "raw_response": {},
            "error": f"Timeout after {timeout}s",
        }

    except Exception as exc:  # noqa: BLE001
        elapsed = time.perf_counter() - t0
        return {
            "confidence": None,
            "indicators": {},
            "elapsed_s": round(elapsed, 2),
            "raw_response": {},
            "error": f"{type(exc).__name__}: {exc}",
        }


# ---------------------------------------------------------------------------
# 2. compute_metrics
# ---------------------------------------------------------------------------

def compute_metrics(results: list[dict]) -> dict[str, Any]:
    """
    Compute binary classification performance metrics over a threshold sweep.

    Only results with a valid (non-None) confidence score are included in
    metric computation.  Results with ``error`` set and no confidence are
    counted separately as *errors* but excluded from AUC calculations.

    Parameters
    ----------
    results : list[dict]
        Each dict must have:
            label (str)        "POSITIVE" or "NEGATIVE"
            confidence (float | None)   model output 0–100
            error (str | None)

    Returns
    -------
    dict with keys:
        optimal_threshold, roc_auc, pr_auc, f1_max,
        sensitivity_at_optimal, specificity_at_optimal,
        precision_at_optimal, recall_at_optimal,
        fp_rate_at_optimal, fn_rate_at_optimal,
        confusion_matrix (TP/TN/FP/FN at optimal threshold),
        threshold_data (list of per-threshold dicts),
        n_valid, n_errors, n_positive, n_negative
    """
    # Filter to scored results
    scored = [r for r in results if r.get("confidence") is not None]
    n_valid = len(scored)
    n_errors = len(results) - n_valid

    n_positive = sum(1 for r in scored if r["label"] == "POSITIVE")
    n_negative = sum(1 for r in scored if r["label"] == "NEGATIVE")

    if n_valid == 0 or n_positive == 0 or n_negative == 0:
        return {
            "optimal_threshold": None,
            "roc_auc": None,
            "pr_auc": None,
            "f1_max": None,
            "sensitivity_at_optimal": None,
            "specificity_at_optimal": None,
            "precision_at_optimal": None,
            "recall_at_optimal": None,
            "fp_rate_at_optimal": None,
            "fn_rate_at_optimal": None,
            "confusion_matrix": {"TP": 0, "TN": 0, "FP": 0, "FN": 0},
            "threshold_data": [],
            "n_valid": n_valid,
            "n_errors": n_errors,
            "n_positive": n_positive,
            "n_negative": n_negative,
            "warning": "Insufficient scored data for metric computation.",
        }

    # Threshold sweep
    threshold_data: list[dict] = []
    best_f1 = -1.0
    best_row: dict = {}

    for thresh in range(0, 101, _THRESHOLD_STEP):
        tp = tn = fp = fn = 0
        for r in scored:
            predicted_pos = (r["confidence"] >= thresh)
            actual_pos = (r["label"] == "POSITIVE")
            if predicted_pos and actual_pos:
                tp += 1
            elif predicted_pos and not actual_pos:
                fp += 1
            elif not predicted_pos and actual_pos:
                fn += 1
            else:
                tn += 1

        sensitivity = tp / n_positive if n_positive else 0.0  # recall
        specificity = tn / n_negative if n_negative else 0.0
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = sensitivity
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall)
            else 0.0
        )
        fp_rate = fp / n_negative if n_negative else 0.0
        fn_rate = fn / n_positive if n_positive else 0.0

        row = {
            "threshold": thresh,
            "tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "sensitivity": round(sensitivity, 4),
            "specificity": round(specificity, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "fp_rate": round(fp_rate, 4),
            "fn_rate": round(fn_rate, 4),
        }
        threshold_data.append(row)

        if f1 > best_f1:
            best_f1 = f1
            best_row = row

    # ROC-AUC — trapezoidal rule over (fp_rate, sensitivity) sorted by fp_rate
    roc_points = sorted(
        {(row["fp_rate"], row["sensitivity"]) for row in threshold_data}
    )
    # Add (0,0) and (1,1) corners if missing
    roc_pts = [(0.0, 0.0)] + roc_points + [(1.0, 1.0)]
    roc_auc = _trapz(roc_pts)

    # PR-AUC — trapezoidal rule over (recall, precision) sorted by recall ascending
    pr_points = sorted(
        {(row["recall"], row["precision"]) for row in threshold_data}
    )
    pr_pts = [(0.0, 1.0)] + pr_points  # start from perfect precision at zero recall
    pr_auc = _trapz(pr_pts)

    return {
        "optimal_threshold": best_row.get("threshold"),
        "roc_auc": round(roc_auc, 4),
        "pr_auc": round(pr_auc, 4),
        "f1_max": round(best_f1, 4),
        "sensitivity_at_optimal": best_row.get("sensitivity"),
        "specificity_at_optimal": best_row.get("specificity"),
        "precision_at_optimal": best_row.get("precision"),
        "recall_at_optimal": best_row.get("recall"),
        "fp_rate_at_optimal": best_row.get("fp_rate"),
        "fn_rate_at_optimal": best_row.get("fn_rate"),
        "confusion_matrix": {
            "TP": best_row.get("tp", 0),
            "TN": best_row.get("tn", 0),
            "FP": best_row.get("fp", 0),
            "FN": best_row.get("fn", 0),
        },
        "threshold_data": threshold_data,
        "n_valid": n_valid,
        "n_errors": n_errors,
        "n_positive": n_positive,
        "n_negative": n_negative,
    }


def _trapz(points: list[tuple[float, float]]) -> float:
    """
    Compute the area under a curve using the trapezoidal rule.

    Parameters
    ----------
    points : list of (x, y) tuples, assumed sorted by x.
    """
    if len(points) < 2:
        return 0.0
    area = 0.0
    for i in range(1, len(points)):
        x0, y0 = points[i - 1]
        x1, y1 = points[i]
        area += (x1 - x0) * (y0 + y1) / 2.0
    return max(0.0, min(1.0, area))


# ---------------------------------------------------------------------------
# 3. analyse_false_positives
# ---------------------------------------------------------------------------

def analyse_false_positives(results: list[dict],
                             threshold: float) -> list[dict]:
    """
    For each false-positive result (NEGATIVE label but confidence >= threshold),
    generate a plain-text explanation based on land_cover and spectral indicators.

    Parameters
    ----------
    results : list[dict]
        Per-location results from the calibration run.
    threshold : float
        Decision boundary (confidence score 0–100).

    Returns
    -------
    list of dicts, one per FP, with keys:
        id, name, lat, lng, land_cover, confidence, indicators, explanation
    """
    fps = []
    for r in results:
        if r["label"] != "NEGATIVE":
            continue
        conf = r.get("confidence")
        if conf is None:
            continue
        if conf < threshold:
            continue

        land_cover = r.get("land_cover", "unknown")
        indicators = r.get("indicators", {})
        explanation = _explain_fp(land_cover, indicators, r)

        fps.append({
            "id": r.get("id"),
            "name": r.get("name"),
            "lat": r.get("lat"),
            "lng": r.get("lng"),
            "land_cover": land_cover,
            "confidence": conf,
            "indicators": indicators,
            "explanation": explanation,
        })
    return fps


def _explain_fp(land_cover: str, indicators: dict, record: dict) -> str:
    """Generate a human-readable FP explanation string."""
    fe = indicators.get("Iron") or indicators.get("iron") or indicators.get("Fe", 0)
    si = indicators.get("Silica") or indicators.get("silica") or indicators.get("Si", 0)
    struct = (
        indicators.get("Structure")
        or indicators.get("structure")
        or indicators.get("SAR", 0)
    )

    parts: list[str] = []

    if land_cover == "desert_sand":
        parts.append(
            "Desert sand false positive: iron-rich (goethite-coated) aeolian sand "
            "elevates Fe-oxide index (Fe={fe:.2f}) to ore-like values. "
            "Quartz sand also inflates Silica proxy (Si={si:.2f}). "
            "No basement exposure — recommend NDVI/bare-soil mask at pre-processing.".format(
                fe=fe or 0, si=si or 0
            )
        )
    elif land_cover == "water":
        parts.append(
            "Water-body false positive: turbid or shallow-water margins can "
            "produce artefactual SWIR reflectance. NDWI masking should suppress "
            "this location before mineral index computation. "
            "Confidence={:.1f} should be zeroed for water pixels.".format(
                record.get("confidence", 0)
            )
        )
    elif land_cover == "tropical_forest":
        parts.append(
            "Tropical-forest false positive: canopy gaps or forest edge may "
            "expose lateritic soil with elevated Fe (Fe={fe:.2f}). "
            "NDVI > 0.7 mask recommended to exclude forest pixels.".format(
                fe=fe or 0
            )
        )
    elif land_cover == "agriculture":
        parts.append(
            "Agricultural false positive: ploughed iron-rich soil or irrigated "
            "clay can mimic alteration mineralogy. Seasonal NDVI filtering "
            "would reduce this artefact."
        )
    elif land_cover == "urban":
        parts.append(
            "Urban false positive: roofing material or bare concrete may "
            "produce elevated SWIR at certain wavelengths. Built-up area "
            "mask (e.g. ESA WorldCover) recommended."
        )
    else:
        reason = record.get("confirmed_non_mineralised_reason", "")
        parts.append(
            f"Unexpected false positive for land_cover='{land_cover}'. "
            f"Site reason: {reason}. "
            f"Fe={fe}, Si={si}, Structure={struct}. "
            "Manual review required."
        )

    return " ".join(parts)


# ---------------------------------------------------------------------------
# 4. analyse_false_negatives
# ---------------------------------------------------------------------------

def analyse_false_negatives(results: list[dict],
                              threshold: float) -> list[dict]:
    """
    For each false-negative result (POSITIVE label but confidence < threshold),
    generate an explanation.

    Parameters
    ----------
    results : list[dict]
        Per-location results.
    threshold : float
        Decision boundary.

    Returns
    -------
    list of dicts, one per FN.
    """
    fns = []
    for r in results:
        if r["label"] != "POSITIVE":
            continue
        conf = r.get("confidence")
        if conf is None:
            continue
        if conf >= threshold:
            continue

        land_cover = r.get("land_cover", "unknown")
        indicators = r.get("indicators", {})
        explanation = _explain_fn(land_cover, indicators, r)

        fns.append({
            "id": r.get("id"),
            "name": r.get("name"),
            "lat": r.get("lat"),
            "lng": r.get("lng"),
            "land_cover": land_cover,
            "commodity": r.get("commodity"),
            "deposit_type": r.get("deposit_type"),
            "evidence_quality": r.get("evidence_quality"),
            "confidence": conf,
            "indicators": indicators,
            "explanation": explanation,
        })
    return fns


def _explain_fn(land_cover: str, indicators: dict, record: dict) -> str:
    """Generate a human-readable FN explanation string."""
    fe = indicators.get("Iron") or indicators.get("iron") or indicators.get("Fe", 0)
    dep_type = record.get("deposit_type", "unknown")
    commodity = record.get("commodity", "unknown")

    parts: list[str] = []

    if land_cover == "tropical_forest":
        parts.append(
            f"Dense rainforest cover (land_cover=tropical_forest) suppresses "
            f"SWIR mineral signal for {commodity} ({dep_type}). "
            f"Fe-oxide index={fe:.2f} likely attenuated by high-NDVI canopy. "
            "SAR (structural) channel may partially compensate — consider "
            "SAR-only mode for forest-covered deposits."
        )
    elif dep_type and "palaeoplacer" in dep_type.lower():
        parts.append(
            "Palaeoplacer deposit: mineralisation is at depth within "
            "sedimentary sequence; surface spectral signal is dominated by "
            "overburden. Deep-learning depth-estimation required."
        )
    elif dep_type and ("brine" in dep_type.lower() or "evaporite" in dep_type.lower()):
        parts.append(
            "Brine/evaporite deposit: lithium or potassium in subsurface brine "
            "has no direct surface spectral footprint. Topographic and "
            "halite/clay mapping proxies should be used instead."
        )
    elif land_cover == "bare_rock" and (fe or 0) < 0.2:
        parts.append(
            f"Low Fe-oxide index ({fe:.2f}) for bare-rock {commodity} site. "
            "Possible causes: (a) sulphide ore with no gossan, (b) deep-seated "
            "primary deposit with thin regolith cover, (c) EE cloud/shadow masking."
        )
    else:
        parts.append(
            f"False negative for {commodity} ({dep_type}); confidence={record.get('confidence', 0):.1f}. "
            f"land_cover={land_cover}, Fe={fe}. "
            "Possible causes: cloud cover, EE band saturation, deposit not "
            "expressed at surface, or model threshold too aggressive."
        )

    return " ".join(parts)


# ---------------------------------------------------------------------------
# 5. run_calibration
# ---------------------------------------------------------------------------

def run_calibration(
    max_locations: int | None = None,
    skip_slow: bool = False,
    inter_delay: float = _INTER_CALL_DELAY_S,
    backend_url: str = BACKEND_URL,
) -> dict[str, Any]:
    """
    Main calibration loop.

    For each record in the reference database:
      1. Skip water / ocean locations (no mineral signal possible).
      2. Call ``scan_location`` and record confidence + indicators.
      3. Collect results, compute metrics, analyse FP/FN.
      4. Write full JSON report to ``REPORT_FILE``.
      5. Return the report dict.

    Parameters
    ----------
    max_locations : int | None
        Cap total locations tested (useful for quick smoke tests).
    skip_slow : bool
        If True, also skip tropical_forest locations (slow and noisy).
    inter_delay : float
        Seconds to wait between successive API calls.
    backend_url : str
        Override the backend URL (for test environments).

    Returns
    -------
    dict — the full calibration report.
    """
    global BACKEND_URL
    BACKEND_URL = backend_url  # allow override

    from mineral_reference_db import get_reference_dataset, LAND_COVER_INTERFERENCE

    all_records = get_reference_dataset()

    # Apply location cap
    if max_locations is not None:
        all_records = all_records[:max_locations]

    # Determine which land-covers to skip
    skip_covers = set(_SKIP_LAND_COVERS)
    if skip_slow:
        skip_covers.add("tropical_forest")

    per_location: list[dict] = []
    skipped: list[dict] = []
    total_tested = 0

    n_records = len(all_records)
    for idx, record in enumerate(all_records, start=1):
        land_cover = record.get("land_cover", "")
        if land_cover in skip_covers:
            skipped.append({
                "id": record["id"],
                "name": record["name"],
                "reason": f"land_cover={land_cover!r} excluded from scan",
            })
            continue

        total_tested += 1
        label = record["label"]
        lat = record["lat"]
        lng = record["lng"]
        # Pick the first commodity token as the mineral query
        commodity_raw = record.get("commodity") or "gold"
        mineral = commodity_raw.split("/")[0].strip().lower()

        print(
            f"[{idx:>3}/{n_records}] {record['name'][:45]:<45}"
            f"  ({label})  lat={lat}, lng={lng}  mineral={mineral}"
        )

        scan_result = scan_location(lat, lng, mineral=mineral)

        entry: dict[str, Any] = {
            # Record metadata
            "id": record["id"],
            "name": record["name"],
            "lat": lat,
            "lng": lng,
            "commodity": record.get("commodity"),
            "deposit_type": record.get("deposit_type"),
            "land_cover": land_cover,
            "label": label,
            "evidence_quality": record.get("evidence_quality"),
            "region": record.get("region"),
            "country": record.get("country"),
            "source": record.get("source"),
            # Scan output
            "confidence": scan_result["confidence"],
            "indicators": scan_result["indicators"],
            "elapsed_s": scan_result["elapsed_s"],
            "error": scan_result["error"],
        }

        if scan_result["error"]:
            status_str = f"ERROR — {scan_result['error'][:80]}"
        else:
            status_str = f"confidence={scan_result['confidence']}"

        print(f"       → {status_str}  ({scan_result['elapsed_s']:.1f}s)")

        per_location.append(entry)

        if inter_delay > 0:
            time.sleep(inter_delay)

    # --- Metrics ---
    metrics = compute_metrics(per_location)
    opt_thresh = metrics.get("optimal_threshold") or 50

    # --- FP / FN analysis ---
    fp_analysis = analyse_false_positives(per_location, threshold=opt_thresh)
    fn_analysis = analyse_false_negatives(per_location, threshold=opt_thresh)

    # --- Per-land-cover performance ---
    land_cover_perf = _summarise_by_key(per_location, "land_cover", opt_thresh)

    # --- Per-commodity performance ---
    commodity_perf = _summarise_by_key(per_location, "commodity", opt_thresh)

    # --- Recommendations ---
    recommendations = _generate_recommendations(
        metrics, fp_analysis, fn_analysis, land_cover_perf
    )

    # --- Assemble report ---
    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "nova7_version": NOVA7_VERSION,
        "backend_url": backend_url,
        "total_locations_tested": total_tested,
        "total_skipped": len(skipped),
        "positive_count": metrics.get("n_positive", 0),
        "negative_count": metrics.get("n_negative", 0),
        "error_count": metrics.get("n_errors", 0),
        "skipped_locations": skipped,
        "metrics": {
            "roc_auc": metrics.get("roc_auc"),
            "pr_auc": metrics.get("pr_auc"),
            "optimal_threshold": metrics.get("optimal_threshold"),
            "f1_max": metrics.get("f1_max"),
            "sensitivity": metrics.get("sensitivity_at_optimal"),
            "specificity": metrics.get("specificity_at_optimal"),
            "precision": metrics.get("precision_at_optimal"),
            "recall": metrics.get("recall_at_optimal"),
            "fp_rate": metrics.get("fp_rate_at_optimal"),
            "fn_rate": metrics.get("fn_rate_at_optimal"),
            "confusion_matrix": metrics.get(
                "confusion_matrix", {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
            ),
        },
        "threshold_sweep": metrics.get("threshold_data", []),
        "per_location_results": per_location,
        "false_positive_analysis": fp_analysis,
        "false_negative_analysis": fn_analysis,
        "land_cover_performance": land_cover_perf,
        "commodity_performance": commodity_perf,
        "recommendations": recommendations,
    }

    # --- Write to disk ---
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    with open(REPORT_FILE, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)

    print(f"\nReport saved → {REPORT_FILE}")
    return report


# ---------------------------------------------------------------------------
# Helper: per-group performance summary
# ---------------------------------------------------------------------------

def _summarise_by_key(
    results: list[dict], key: str, threshold: float
) -> dict[str, dict]:
    """
    Group per-location results by ``key`` and compute TP/TN/FP/FN plus
    summary stats for each group.
    """
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in results:
        val = r.get(key) or "unknown"
        # Normalise commodity to first token for grouping
        if key == "commodity" and val and "/" in val:
            val = val.split("/")[0].strip()
        groups[val].append(r)

    summary: dict[str, dict] = {}
    for group_val, recs in sorted(groups.items()):
        scored = [r for r in recs if r.get("confidence") is not None]
        tp = tn = fp = fn = errors = 0
        for r in recs:
            if r.get("confidence") is None:
                errors += 1
                continue
            predicted_pos = r["confidence"] >= threshold
            actual_pos = r["label"] == "POSITIVE"
            if predicted_pos and actual_pos:
                tp += 1
            elif predicted_pos and not actual_pos:
                fp += 1
            elif not predicted_pos and actual_pos:
                fn += 1
            else:
                tn += 1

        n_pos = sum(1 for r in recs if r["label"] == "POSITIVE")
        n_neg = sum(1 for r in recs if r["label"] == "NEGATIVE")
        confs = [r["confidence"] for r in scored]
        avg_conf = sum(confs) / len(confs) if confs else None
        sens = tp / n_pos if n_pos else None
        spec = tn / n_neg if n_neg else None
        prec = tp / (tp + fp) if (tp + fp) else None
        f1 = (
            2 * prec * sens / (prec + sens)
            if (prec is not None and sens is not None and (prec + sens) > 0)
            else None
        )

        summary[group_val] = {
            "n_total": len(recs),
            "n_positive": n_pos,
            "n_negative": n_neg,
            "n_errors": errors,
            "tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "avg_confidence": round(avg_conf, 2) if avg_conf is not None else None,
            "sensitivity": round(sens, 4) if sens is not None else None,
            "specificity": round(spec, 4) if spec is not None else None,
            "precision": round(prec, 4) if prec is not None else None,
            "f1": round(f1, 4) if f1 is not None else None,
        }

    return summary


# ---------------------------------------------------------------------------
# Helper: auto-generate recommendations
# ---------------------------------------------------------------------------

def _generate_recommendations(
    metrics: dict,
    fp_analysis: list[dict],
    fn_analysis: list[dict],
    lc_perf: dict[str, dict],
) -> list[str]:
    """
    Derive a prioritised list of plain-text recommendations from the calibration
    results.
    """
    recs: list[str] = []

    roc = metrics.get("roc_auc") or 0.0
    pr = metrics.get("pr_auc") or 0.0
    opt = metrics.get("optimal_threshold")
    sens = metrics.get("sensitivity_at_optimal") or 0.0
    spec = metrics.get("specificity_at_optimal") or 0.0

    # Overall model performance
    if roc >= 0.90:
        recs.append(
            f"Model ROC-AUC={roc:.3f} is excellent (≥0.90). "
            "No fundamental model re-training required."
        )
    elif roc >= 0.75:
        recs.append(
            f"Model ROC-AUC={roc:.3f} is acceptable but below the target of 0.90. "
            "Consider adding more training spectra or adjusting MCDA weights."
        )
    else:
        recs.append(
            f"[CRITICAL] Model ROC-AUC={roc:.3f} is below 0.75. "
            "Major recalibration of spectral weights and deposit priors required."
        )

    # Threshold
    if opt is not None:
        recs.append(
            f"Optimal decision threshold is {opt}% (max F1). "
            "Current frontend default may differ — align UI threshold to this value."
        )

    # Sensitivity / specificity trade-off
    if sens < 0.70:
        recs.append(
            f"Sensitivity at optimal threshold is low ({sens:.2%}). "
            "The model is missing many real deposits. "
            "Consider lowering the confidence threshold or increasing the "
            "geological prior for underrepresented deposit types."
        )
    if spec < 0.70:
        recs.append(
            f"Specificity at optimal threshold is low ({spec:.2%}). "
            "Too many false positives. "
            "Apply land-cover masks (NDWI for water, ESA WorldCover for urban) "
            "before the confidence layer is served to users."
        )

    # FP patterns
    fp_covers = Counter(fp["land_cover"] for fp in fp_analysis)
    for cover, count in fp_covers.most_common(3):
        recs.append(
            f"Land-cover '{cover}' contributes {count} false positive(s). "
            "Add a pre-analysis pixel mask for this land-cover type."
        )

    # FN patterns
    fn_covers = Counter(fn["land_cover"] for fn in fn_analysis)
    if fn_covers.get("tropical_forest", 0) >= 2:
        recs.append(
            "Multiple false negatives in tropical forest. "
            "Activate SAR-primary mode for forest-covered areas "
            "(Sentinel-1 backscatter structural index)."
        )

    # Per-land-cover flagging
    for lc, perf in lc_perf.items():
        f1_lc = perf.get("f1")
        if f1_lc is not None and f1_lc < 0.50 and perf["n_total"] >= 3:
            recs.append(
                f"Land-cover '{lc}' has F1={f1_lc:.2f} (<0.50) across "
                f"{perf['n_total']} sites. "
                "Dedicated spectral processing for this land-cover is recommended."
            )

    if not recs:
        recs.append("No specific recommendations — model performance within acceptable bounds.")

    return recs


# ---------------------------------------------------------------------------
# 6. generate_text_report
# ---------------------------------------------------------------------------

def generate_text_report(report: dict) -> str:
    """
    Return a formatted plain-text summary of the calibration report.

    Suitable for printing to stdout or saving as a .txt file.

    Parameters
    ----------
    report : dict
        As returned by ``run_calibration``.

    Returns
    -------
    str
    """
    sep = "=" * 72
    thin = "-" * 72
    lines: list[str] = []

    lines.append(sep)
    lines.append("  NOVA7 / XELTIS — Mineral Prospectivity Calibration Report")
    lines.append(sep)
    lines.append(f"  Generated : {report.get('generated_at', 'N/A')}")
    lines.append(f"  Version   : {report.get('nova7_version', 'N/A')}")
    lines.append(f"  Backend   : {report.get('backend_url', 'N/A')}")
    lines.append("")

    # Counts
    lines.append("  COVERAGE")
    lines.append(thin)
    lines.append(f"  Locations tested : {report.get('total_locations_tested', 0)}")
    lines.append(f"  Skipped          : {report.get('total_skipped', 0)}")
    lines.append(f"  Positive records : {report.get('positive_count', 0)}")
    lines.append(f"  Negative records : {report.get('negative_count', 0)}")
    lines.append(f"  Scan errors      : {report.get('error_count', 0)}")
    lines.append("")

    # Metrics
    m = report.get("metrics", {})
    cm = m.get("confusion_matrix", {})
    lines.append("  PERFORMANCE METRICS")
    lines.append(thin)
    lines.append(f"  ROC-AUC               : {_fmt(m.get('roc_auc'))}")
    lines.append(f"  PR-AUC                : {_fmt(m.get('pr_auc'))}")
    lines.append(f"  Optimal threshold     : {m.get('optimal_threshold', 'N/A')}%")
    lines.append(f"  F1 max                : {_fmt(m.get('f1_max'))}")
    lines.append(f"  Sensitivity (recall)  : {_pct(m.get('sensitivity'))}")
    lines.append(f"  Specificity           : {_pct(m.get('specificity'))}")
    lines.append(f"  Precision             : {_pct(m.get('precision'))}")
    lines.append(f"  FP rate               : {_pct(m.get('fp_rate'))}")
    lines.append(f"  FN rate               : {_pct(m.get('fn_rate'))}")
    lines.append("")
    lines.append("  Confusion matrix at optimal threshold:")
    lines.append(
        f"    TP={cm.get('TP', 0):>4}  FN={cm.get('FN', 0):>4}"
    )
    lines.append(
        f"    FP={cm.get('FP', 0):>4}  TN={cm.get('TN', 0):>4}"
    )
    lines.append("")

    # Per-location table
    lines.append("  PER-LOCATION RESULTS")
    lines.append(thin)
    hdr = (
        f"  {'ID':>3}  {'Name':<42}  {'Label':>8}  "
        f"{'Conf':>5}  {'EQ':>4}  {'Error'}"
    )
    lines.append(hdr)
    lines.append(thin)
    for r in report.get("per_location_results", []):
        conf_str = f"{r['confidence']:5.1f}" if r.get("confidence") is not None else "  N/A"
        err_str = (r.get("error") or "")[:40]
        lines.append(
            f"  {r.get('id', 0):>3}  {(r.get('name') or '')[:42]:<42}  "
            f"{r.get('label', ''):>8}  {conf_str}  "
            f"{r.get('evidence_quality', ''):>4}  {err_str}"
        )
    lines.append("")

    # FP analysis
    fp_list = report.get("false_positive_analysis", [])
    lines.append(f"  FALSE POSITIVES ({len(fp_list)} at optimal threshold)")
    lines.append(thin)
    if fp_list:
        for fp in fp_list:
            lines.append(
                f"  [{fp.get('id')}] {fp.get('name')}  "
                f"conf={fp.get('confidence', 0):.1f}  land_cover={fp.get('land_cover')}"
            )
            expl = fp.get("explanation", "")
            for chunk in _wrap(expl, 68):
                lines.append(f"      {chunk}")
            lines.append("")
    else:
        lines.append("  None.")
        lines.append("")

    # FN analysis
    fn_list = report.get("false_negative_analysis", [])
    lines.append(f"  FALSE NEGATIVES ({len(fn_list)} at optimal threshold)")
    lines.append(thin)
    if fn_list:
        for fn in fn_list:
            lines.append(
                f"  [{fn.get('id')}] {fn.get('name')}  "
                f"conf={fn.get('confidence', 0):.1f}  land_cover={fn.get('land_cover')}"
            )
            expl = fn.get("explanation", "")
            for chunk in _wrap(expl, 68):
                lines.append(f"      {chunk}")
            lines.append("")
    else:
        lines.append("  None.")
        lines.append("")

    # Land-cover performance
    lines.append("  LAND-COVER PERFORMANCE SUMMARY")
    lines.append(thin)
    lines.append(
        f"  {'Land Cover':<22}  {'N':>4}  {'TP':>3}  {'TN':>3}  "
        f"{'FP':>3}  {'FN':>3}  {'Sens':>6}  {'Spec':>6}  {'F1':>6}"
    )
    lines.append(thin)
    for lc, perf in sorted(report.get("land_cover_performance", {}).items()):
        lines.append(
            f"  {lc:<22}  {perf.get('n_total', 0):>4}  "
            f"{perf.get('tp', 0):>3}  {perf.get('tn', 0):>3}  "
            f"{perf.get('fp', 0):>3}  {perf.get('fn', 0):>3}  "
            f"{_pct2(perf.get('sensitivity'))}  "
            f"{_pct2(perf.get('specificity'))}  "
            f"{_pct2(perf.get('f1'))}"
        )
    lines.append("")

    # Recommendations
    lines.append("  RECOMMENDATIONS")
    lines.append(thin)
    for i, rec in enumerate(report.get("recommendations", []), start=1):
        lines.append(f"  {i}. {rec}")
        lines.append("")

    lines.append(sep)
    lines.append(f"  Report file: {REPORT_FILE}")
    lines.append(sep)

    return "\n".join(lines)


def _fmt(val: float | None, decimals: int = 4) -> str:
    if val is None:
        return "N/A"
    return f"{val:.{decimals}f}"


def _pct(val: float | None) -> str:
    if val is None:
        return "N/A"
    return f"{val:.2%}"


def _pct2(val: float | None) -> str:
    if val is None:
        return "   N/A"
    return f"{val:6.2%}"


def _wrap(text: str, width: int) -> list[str]:
    """Crude word-wrap for text blocks."""
    words = text.split()
    lines: list[str] = []
    current = ""
    for w in words:
        if len(current) + len(w) + 1 <= width:
            current = (current + " " + w).lstrip()
        else:
            if current:
                lines.append(current)
            current = w
    if current:
        lines.append(current)
    return lines or [""]


# ---------------------------------------------------------------------------
# 7. main
# ---------------------------------------------------------------------------

def main() -> None:
    """
    Entry point when the module is run directly.

    Parses command-line arguments, runs the calibration, prints the text
    summary, and exits.
    """
    parser = argparse.ArgumentParser(
        description="NOVA7/XELTIS Mineral Prospectivity Calibration Runner"
    )
    parser.add_argument(
        "--max",
        type=int,
        default=None,
        metavar="N",
        help="Maximum number of locations to test (default: all)",
    )
    parser.add_argument(
        "--skip-slow",
        action="store_true",
        default=False,
        help="Skip tropical forest locations (slow, noisy)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=_INTER_CALL_DELAY_S,
        metavar="SECONDS",
        help=f"Delay between API calls in seconds (default: {_INTER_CALL_DELAY_S})",
    )
    parser.add_argument(
        "--backend",
        type=str,
        default=BACKEND_URL,
        metavar="URL",
        help=f"Backend URL (default: {BACKEND_URL})",
    )
    parser.add_argument(
        "--report-only",
        type=str,
        default=None,
        metavar="JSON_PATH",
        help="Skip scanning; load existing JSON report and print text summary.",
    )
    args = parser.parse_args()

    if args.report_only:
        with open(args.report_only, encoding="utf-8") as fh:
            report = json.load(fh)
    else:
        print("=" * 60)
        print("NOVA7 / XELTIS — Mineral Prospectivity Calibration")
        print("=" * 60)
        print(f"Backend : {args.backend}")
        print(f"Max loc : {args.max or 'all'}")
        print(f"Skip slow: {args.skip_slow}")
        print(f"Delay   : {args.delay}s")
        print()

        report = run_calibration(
            max_locations=args.max,
            skip_slow=args.skip_slow,
            inter_delay=args.delay,
            backend_url=args.backend,
        )

    print(generate_text_report(report))


if __name__ == "__main__":
    main()
