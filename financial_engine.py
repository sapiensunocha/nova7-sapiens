# financial_engine.py
# Priority 6 — Deterministic Financial Engine for Nova7 / Xeltis Intelligence
# Flask Blueprint: register with app.register_blueprint(app) in app.py
#
# No numpy, no scipy — pure Python math throughout.
#
# DISCLAIMER: All commodity prices, financial projections, and NPV/IRR estimates
# produced by this engine are illustrative only. Commodity prices are volatile and
# may differ materially from values used here. Independent technical and financial
# review is required before use in investment decisions or securities filings.

import math
import random
import logging
from flask import Blueprint, request, jsonify

logger = logging.getLogger("FINANCIAL_ENGINE")

app = Blueprint('financial_engine', __name__)

# ─────────────────────────────────────────────────────────────────────────────
# 1.  COMMODITY CATALOGUE
#     pricing_unit          : "oz" | "tonne" | "lb" | "carat" | "kg"
#     default_price_usd     : realistic 2026 approximate price in that unit
#     recovery_range        : (min_pct, max_pct, typical_pct)  — % of in-situ
#     concentrate_payability: fraction of gross value paid after smelter terms
#     opex_per_tonne_range  : (min, max) USD per tonne of ore processed
#     capex_intensity       : USD per annual tonne of ore milling capacity
# ─────────────────────────────────────────────────────────────────────────────

COMMODITY_DATA = {
    "gold": {
        "display_name": "Gold",
        "pricing_unit": "oz",
        "default_price_usd": 2850.0,          # $/troy oz  (2026 ~$2,800–$3,100)
        "recovery_range": (75.0, 93.0, 86.0),
        "concentrate_payability": 0.97,         # doré/bullion — near-full value
        "opex_per_tonne_range": (18.0, 55.0),
        "capex_intensity": 120_000.0,            # $/tpa ore capacity
        "grade_unit": "g/t",
        "grade_to_oz_per_tonne": 1.0 / 31.1035, # g/t → oz/t
    },
    "silver": {
        "display_name": "Silver",
        "pricing_unit": "oz",
        "default_price_usd": 32.0,
        "recovery_range": (70.0, 90.0, 80.0),
        "concentrate_payability": 0.90,
        "opex_per_tonne_range": (12.0, 40.0),
        "capex_intensity": 90_000.0,
        "grade_unit": "g/t",
        "grade_to_oz_per_tonne": 1.0 / 31.1035,
    },
    "copper": {
        "display_name": "Copper",
        "pricing_unit": "tonne",
        "default_price_usd": 9_500.0,          # $/t LME
        "recovery_range": (82.0, 93.0, 88.0),
        "concentrate_payability": 0.85,         # TC/RC deductions ~15%
        "opex_per_tonne_range": (8.0, 25.0),
        "capex_intensity": 60_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,          # grade_pct × 10 = kg/t ore
    },
    "cobalt": {
        "display_name": "Cobalt",
        "pricing_unit": "tonne",
        "default_price_usd": 28_000.0,         # $/t LME (post-crash recovery)
        "recovery_range": (75.0, 88.0, 82.0),
        "concentrate_payability": 0.78,
        "opex_per_tonne_range": (15.0, 45.0),
        "capex_intensity": 100_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "lithium": {
        "display_name": "Lithium",
        "pricing_unit": "tonne",
        "default_price_usd": 14_000.0,         # $/t Li₂CO₃ eq (~2026 partial recovery)
        "recovery_range": (78.0, 90.0, 85.0),
        "concentrate_payability": 0.72,         # spodumene conc. penalty
        "opex_per_tonne_range": (20.0, 60.0),
        "capex_intensity": 150_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "iron": {
        "display_name": "Iron Ore",
        "pricing_unit": "tonne",
        "default_price_usd": 108.0,            # $/dmt CFR China (62% Fe)
        "recovery_range": (60.0, 85.0, 72.0),
        "concentrate_payability": 0.92,
        "opex_per_tonne_range": (4.0, 15.0),
        "capex_intensity": 25_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "zinc": {
        "display_name": "Zinc",
        "pricing_unit": "tonne",
        "default_price_usd": 2_800.0,
        "recovery_range": (82.0, 92.0, 87.0),
        "concentrate_payability": 0.82,
        "opex_per_tonne_range": (10.0, 30.0),
        "capex_intensity": 70_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "lead": {
        "display_name": "Lead",
        "pricing_unit": "tonne",
        "default_price_usd": 2_050.0,
        "recovery_range": (80.0, 92.0, 86.0),
        "concentrate_payability": 0.80,
        "opex_per_tonne_range": (8.0, 25.0),
        "capex_intensity": 65_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "nickel": {
        "display_name": "Nickel",
        "pricing_unit": "tonne",
        "default_price_usd": 17_500.0,
        "recovery_range": (78.0, 90.0, 85.0),
        "concentrate_payability": 0.80,
        "opex_per_tonne_range": (12.0, 40.0),
        "capex_intensity": 110_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "platinum": {
        "display_name": "Platinum",
        "pricing_unit": "oz",
        "default_price_usd": 1_050.0,
        "recovery_range": (72.0, 88.0, 80.0),
        "concentrate_payability": 0.88,
        "opex_per_tonne_range": (40.0, 90.0),
        "capex_intensity": 180_000.0,
        "grade_unit": "g/t",
        "grade_to_oz_per_tonne": 1.0 / 31.1035,
    },
    "palladium": {
        "display_name": "Palladium",
        "pricing_unit": "oz",
        "default_price_usd": 1_150.0,
        "recovery_range": (72.0, 88.0, 80.0),
        "concentrate_payability": 0.88,
        "opex_per_tonne_range": (40.0, 90.0),
        "capex_intensity": 180_000.0,
        "grade_unit": "g/t",
        "grade_to_oz_per_tonne": 1.0 / 31.1035,
    },
    "pge": {
        "display_name": "PGE (blended)",
        "pricing_unit": "oz",
        "default_price_usd": 1_100.0,
        "recovery_range": (72.0, 88.0, 80.0),
        "concentrate_payability": 0.87,
        "opex_per_tonne_range": (40.0, 90.0),
        "capex_intensity": 180_000.0,
        "grade_unit": "g/t",
        "grade_to_oz_per_tonne": 1.0 / 31.1035,
    },
    "diamonds": {
        "display_name": "Diamonds",
        "pricing_unit": "carat",
        "default_price_usd": 180.0,            # rough average $/ct
        "recovery_range": (90.0, 98.0, 95.0),  # DMS recovery
        "concentrate_payability": 0.95,
        "opex_per_tonne_range": (10.0, 35.0),
        "capex_intensity": 80_000.0,
        "grade_unit": "cpht",                  # carats per hundred tonnes
        "grade_to_oz_per_tonne": None,
    },
    "rare_earths": {
        "display_name": "Rare Earth Elements",
        "pricing_unit": "tonne",
        "default_price_usd": 8_500.0,          # mixed TREO basket $/t
        "recovery_range": (60.0, 80.0, 70.0),
        "concentrate_payability": 0.65,         # complex refinery deductions
        "opex_per_tonne_range": (30.0, 80.0),
        "capex_intensity": 200_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "tin": {
        "display_name": "Tin",
        "pricing_unit": "tonne",
        "default_price_usd": 30_000.0,
        "recovery_range": (72.0, 88.0, 80.0),
        "concentrate_payability": 0.84,
        "opex_per_tonne_range": (10.0, 35.0),
        "capex_intensity": 85_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "coltan": {
        "display_name": "Coltan (Ta₂O₅)",
        "pricing_unit": "kg",
        "default_price_usd": 90.0,             # $/kg Ta₂O₅ equivalent
        "recovery_range": (60.0, 80.0, 70.0),
        "concentrate_payability": 0.70,
        "opex_per_tonne_range": (8.0, 30.0),
        "capex_intensity": 50_000.0,
        "grade_unit": "g/t",
        "grade_to_oz_per_tonne": None,
    },
    "uranium": {
        "display_name": "Uranium",
        "pricing_unit": "lb",
        "default_price_usd": 95.0,             # $/lb U₃O₈ (2026 elevated cycle)
        "recovery_range": (90.0, 97.0, 93.0),
        "concentrate_payability": 0.95,
        "opex_per_tonne_range": (20.0, 60.0),
        "capex_intensity": 130_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "manganese": {
        "display_name": "Manganese",
        "pricing_unit": "tonne",
        "default_price_usd": 5_500.0,          # $/t SHFE
        "recovery_range": (75.0, 90.0, 82.0),
        "concentrate_payability": 0.78,
        "opex_per_tonne_range": (8.0, 25.0),
        "capex_intensity": 55_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "chromium": {
        "display_name": "Chromium",
        "pricing_unit": "tonne",
        "default_price_usd": 350.0,
        "recovery_range": (72.0, 87.0, 80.0),
        "concentrate_payability": 0.82,
        "opex_per_tonne_range": (6.0, 20.0),
        "capex_intensity": 45_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "vanadium": {
        "display_name": "Vanadium",
        "pricing_unit": "kg",
        "default_price_usd": 7.5,              # $/kg V₂O₅ (2026)
        "recovery_range": (72.0, 87.0, 79.0),
        "concentrate_payability": 0.80,
        "opex_per_tonne_range": (10.0, 30.0),
        "capex_intensity": 90_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "molybdenum": {
        "display_name": "Molybdenum",
        "pricing_unit": "tonne",
        "default_price_usd": 45_000.0,
        "recovery_range": (75.0, 88.0, 82.0),
        "concentrate_payability": 0.82,
        "opex_per_tonne_range": (12.0, 35.0),
        "capex_intensity": 100_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "graphite": {
        "display_name": "Graphite",
        "pricing_unit": "tonne",
        "default_price_usd": 1_200.0,
        "recovery_range": (80.0, 90.0, 85.0),
        "concentrate_payability": 0.78,
        "opex_per_tonne_range": (8.0, 22.0),
        "capex_intensity": 50_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "bauxite": {
        "display_name": "Bauxite",
        "pricing_unit": "tonne",
        "default_price_usd": 55.0,
        "recovery_range": (82.0, 95.0, 88.0),
        "concentrate_payability": 0.90,
        "opex_per_tonne_range": (3.0, 10.0),
        "capex_intensity": 20_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
    "phosphate": {
        "display_name": "Phosphate",
        "pricing_unit": "tonne",
        "default_price_usd": 400.0,
        "recovery_range": (75.0, 90.0, 83.0),
        "concentrate_payability": 0.88,
        "opex_per_tonne_range": (5.0, 18.0),
        "capex_intensity": 35_000.0,
        "grade_unit": "%",
        "grade_to_oz_per_tonne": None,
    },
}

# Country risk multiplier for capex/opex  (1.0 = neutral, >1 = higher risk/cost)
COUNTRY_RISK_ADJUSTMENTS = {
    "AU": 1.10, "CA": 1.05, "US": 1.08, "ZA": 1.12, "BR": 1.15,
    "CL": 1.10, "PE": 1.12, "MX": 1.12, "GH": 1.20, "TZ": 1.22,
    "KE": 1.22, "ZM": 1.20, "ZW": 1.35, "CD": 1.45, "GN": 1.30,
    "ML": 1.30, "BF": 1.35, "MR": 1.28, "RU": 1.40, "MN": 1.18,
    "CN": 1.08, "ID": 1.14, "PH": 1.16, "PG": 1.18, "FJ": 1.15,
}

DEPTH_CAPEX_FACTOR = {
    # shallow open-pit vs underground scaling
    "open_pit":     1.00,   # < 150 m depth
    "shallow_ug":   1.60,   # 150–500 m
    "deep_ug":      2.40,   # > 500 m
}

INFRA_CAPEX_FACTOR_RANGE = (0.95, 1.50)  # 1.0 = good infra; 1.5 = remote/no roads


# ─────────────────────────────────────────────────────────────────────────────
# 2.  IRR SOLVER — Newton-Raphson with bisection fallback
# ─────────────────────────────────────────────────────────────────────────────

def _npv(rate: float, cash_flows: list) -> float:
    """Net present value at given discount rate."""
    total = 0.0
    for t, cf in enumerate(cash_flows):
        total += cf / ((1.0 + rate) ** t)
    return total


def _dnpv(rate: float, cash_flows: list) -> float:
    """Derivative of NPV with respect to rate (for Newton-Raphson)."""
    total = 0.0
    for t, cf in enumerate(cash_flows):
        if t == 0:
            continue
        total -= t * cf / ((1.0 + rate) ** (t + 1))
    return total


def compute_irr(cash_flows: list, max_iterations: int = 1000, tolerance: float = 1e-6):
    """
    Newton-Raphson IRR solver with bisection fallback.
    cash_flows[0] = initial investment (negative).
    Returns IRR as decimal (0.15 = 15%) or None if no convergence.
    """
    if not cash_flows or len(cash_flows) < 2:
        return None

    # Validate there is at least one sign change (necessary condition for real IRR)
    has_negative = any(cf < 0 for cf in cash_flows)
    has_positive = any(cf > 0 for cf in cash_flows)
    if not (has_negative and has_positive):
        return None

    # ── Newton-Raphson pass ───────────────────────────────────────────────────
    rate = 0.10  # initial guess: 10%
    for _ in range(max_iterations):
        npv_val = _npv(rate, cash_flows)
        dnpv_val = _dnpv(rate, cash_flows)
        if abs(dnpv_val) < 1e-12:
            break
        new_rate = rate - npv_val / dnpv_val
        if abs(new_rate - rate) < tolerance:
            if -0.999 < new_rate < 100.0:
                return new_rate
            break
        # guard against divergence
        if new_rate < -0.999 or new_rate > 500.0:
            break
        rate = new_rate

    # ── Bisection fallback ────────────────────────────────────────────────────
    lo, hi = -0.999, 10.0  # search [-99.9%, 1000%]
    npv_lo = _npv(lo, cash_flows)
    npv_hi = _npv(hi, cash_flows)

    if npv_lo * npv_hi > 0:
        # Try tighter bracket
        for hi_try in (5.0, 2.0, 0.5, 0.2):
            npv_hi = _npv(hi_try, cash_flows)
            if npv_lo * npv_hi <= 0:
                hi = hi_try
                break
        else:
            return None

    for _ in range(max_iterations):
        mid = (lo + hi) / 2.0
        npv_mid = _npv(mid, cash_flows)
        if abs(npv_mid) < tolerance or (hi - lo) / 2.0 < tolerance:
            return mid
        if npv_lo * npv_mid < 0:
            hi = mid
            npv_hi = npv_mid
        else:
            lo = mid
            npv_lo = npv_mid

    return None  # failed to converge


# ─────────────────────────────────────────────────────────────────────────────
# 3.  MONTE CARLO NPV / IRR SIMULATION
# ─────────────────────────────────────────────────────────────────────────────

def _percentile(sorted_values: list, pct: float) -> float:
    """Compute percentile from a sorted list (linear interpolation)."""
    if not sorted_values:
        return 0.0
    n = len(sorted_values)
    index = (pct / 100.0) * (n - 1)
    lower = int(index)
    upper = lower + 1
    if upper >= n:
        return sorted_values[-1]
    frac = index - lower
    return sorted_values[lower] * (1.0 - frac) + sorted_values[upper] * frac


def _build_histogram(values: list, n_bins: int = 20) -> list:
    """Return list of {bin_min, bin_max, count} dicts."""
    if not values:
        return []
    min_v = min(values)
    max_v = max(values)
    if min_v == max_v:
        return [{"bin_min": min_v, "bin_max": max_v, "count": len(values)}]
    bin_width = (max_v - min_v) / n_bins
    bins = [0] * n_bins
    for v in values:
        idx = int((v - min_v) / bin_width)
        if idx >= n_bins:
            idx = n_bins - 1
        bins[idx] += 1
    return [
        {
            "bin_min": round(min_v + i * bin_width, 0),
            "bin_max": round(min_v + (i + 1) * bin_width, 0),
            "count": bins[i],
        }
        for i in range(n_bins)
    ]


def monte_carlo_npv(base_params: dict, n_simulations: int = 5000, discount_rate: float = 0.08) -> dict:
    """
    Monte Carlo simulation varying:
      price      ± 30%  triangular(0.70×base, 1.30×base, 1.00×base)
      recovery   ± 5 pp triangular(rec-5, rec+5, rec)
      capex      ± 25%  triangular(0.75×base, 1.25×base, 1.00×base)
      opex       ± 20%  triangular(0.80×base, 1.20×base, 1.00×base)

    base_params keys expected:
      gross_revenue_annual, net_revenue_annual (before opex),
      capex, opex_annual, project_life_years,
      price (commodity price used), recovery_pct
    """
    base_gross    = float(base_params.get("gross_revenue_annual", 0.0))
    base_net_rev  = float(base_params.get("net_revenue_annual", 0.0))
    base_capex    = float(base_params.get("capex", 1.0))
    base_opex_ann = float(base_params.get("opex_annual", 0.0))
    life_years    = int(base_params.get("project_life_years", 10))
    base_recovery = float(base_params.get("recovery_pct", 85.0))
    base_price    = float(base_params.get("price", 1.0))

    if base_capex <= 0:
        base_capex = 1.0

    npv_results = []
    irr_results = []
    positive_npv_count = 0

    for _ in range(n_simulations):
        # Sample triangular distributions
        price_mult     = random.triangular(0.70, 1.30, 1.00)
        recovery_delta = random.triangular(-5.0, 5.0, 0.0)   # percentage points
        capex_mult     = random.triangular(0.75, 1.25, 1.00)
        opex_mult      = random.triangular(0.80, 1.20, 1.00)

        # Adjust net revenue by price and recovery changes
        # revenue scales linearly with price × recovery
        base_rec_norm = max(base_recovery, 1.0) / 100.0
        sim_rec_norm  = max(base_recovery + recovery_delta, 1.0) / 100.0
        rec_ratio     = sim_rec_norm / base_rec_norm

        sim_net_rev  = base_net_rev * price_mult * rec_ratio
        sim_capex    = base_capex * capex_mult
        sim_opex_ann = base_opex_ann * opex_mult

        sim_annual_cf = sim_net_rev - sim_opex_ann
        cash_flows    = [-sim_capex] + [sim_annual_cf] * life_years

        sim_npv = _npv(discount_rate, cash_flows)
        npv_results.append(sim_npv)
        if sim_npv > 0:
            positive_npv_count += 1

        sim_irr = compute_irr(cash_flows, max_iterations=200, tolerance=1e-5)
        if sim_irr is not None:
            irr_results.append(sim_irr)

    npv_results.sort()
    irr_results.sort()
    n = len(npv_results)

    mean_npv = sum(npv_results) / n if n > 0 else 0.0
    var_npv  = sum((x - mean_npv) ** 2 for x in npv_results) / n if n > 0 else 0.0
    std_npv  = math.sqrt(var_npv)

    return {
        "n_simulations":      n_simulations,
        "discount_rate":      discount_rate,
        "p10_npv":            round(_percentile(npv_results, 10), 0),
        "p50_npv":            round(_percentile(npv_results, 50), 0),
        "p90_npv":            round(_percentile(npv_results, 90), 0),
        "mean_npv":           round(mean_npv, 0),
        "std_npv":            round(std_npv, 0),
        "positive_npv_pct":   round(100.0 * positive_npv_count / n_simulations, 1),
        "p50_irr":            round(_percentile(irr_results, 50) * 100.0, 2) if irr_results else None,
        "p10_irr":            round(_percentile(irr_results, 10) * 100.0, 2) if irr_results else None,
        "p90_irr":            round(_percentile(irr_results, 90) * 100.0, 2) if irr_results else None,
        "histogram_data":     _build_histogram(npv_results, n_bins=20),
        "irr_histogram_data": _build_histogram([x * 100.0 for x in irr_results], n_bins=20),
    }


# ─────────────────────────────────────────────────────────────────────────────
# 4.  SENSITIVITY (TORNADO CHART) ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def _sensitivity_npv(base_cash_flows: list, variable: str,
                     change_pct: float, base_params: dict,
                     discount_rate: float) -> float:
    """
    Recompute NPV after shocking one variable by change_pct (e.g. +0.10 = +10%).
    variable: "price" | "recovery" | "capex" | "opex" | "grade"
    """
    net_rev  = float(base_params.get("net_revenue_annual", 0.0))
    opex_ann = float(base_params.get("opex_annual", 0.0))
    capex    = float(base_params.get("capex", 0.0))
    life     = int(base_params.get("project_life_years", 10))

    if variable == "price":
        sim_net_rev  = net_rev * (1.0 + change_pct)
        sim_opex_ann = opex_ann
        sim_capex    = capex
    elif variable == "recovery":
        sim_net_rev  = net_rev * (1.0 + change_pct)
        sim_opex_ann = opex_ann
        sim_capex    = capex
    elif variable == "capex":
        sim_net_rev  = net_rev
        sim_opex_ann = opex_ann
        sim_capex    = capex * (1.0 + change_pct)
    elif variable == "opex":
        sim_net_rev  = net_rev
        sim_opex_ann = opex_ann * (1.0 + change_pct)
        sim_capex    = capex
    elif variable == "grade":
        sim_net_rev  = net_rev * (1.0 + change_pct)
        sim_opex_ann = opex_ann
        sim_capex    = capex
    else:
        return _npv(discount_rate, base_cash_flows)

    sim_annual_cf = sim_net_rev - sim_opex_ann
    cfs = [-sim_capex] + [sim_annual_cf] * life
    return _npv(discount_rate, cfs)


def compute_sensitivity(base_cash_flows: list, base_params: dict,
                        discount_rate: float = 0.08) -> list:
    """
    Returns tornado chart data: list of {variable, low_npv, high_npv, swing}
    sorted by swing (largest first).
    """
    variables = {
        "Commodity Price":  ("price",    -0.30, +0.30),
        "Head Grade":       ("grade",    -0.20, +0.20),
        "Recovery Rate":    ("recovery", -0.10, +0.10),
        "Capital Cost":     ("capex",    +0.25, -0.25),  # note: capex+ = worse NPV
        "Operating Cost":   ("opex",     +0.20, -0.20),
    }
    base_npv = _npv(discount_rate, base_cash_flows)
    results = []
    for label, (var, low_shock, high_shock) in variables.items():
        low_npv  = _sensitivity_npv(base_cash_flows, var, low_shock,  base_params, discount_rate)
        high_npv = _sensitivity_npv(base_cash_flows, var, high_shock, base_params, discount_rate)
        swing = abs(high_npv - low_npv)
        results.append({
            "variable":  label,
            "base_npv":  round(base_npv, 0),
            "low_npv":   round(low_npv, 0),
            "high_npv":  round(high_npv, 0),
            "low_shock":  low_shock,
            "high_shock": high_shock,
            "swing":      round(swing, 0),
        })
    results.sort(key=lambda x: x["swing"], reverse=True)
    return results


# ─────────────────────────────────────────────────────────────────────────────
# 5.  UNIT CONVERSION HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _grade_to_contained_metal(commodity_key: str, avg_grade: float,
                               ore_tonnes: float) -> float:
    """
    Returns contained metal in the commodity's natural pricing unit.
    E.g. gold → troy oz, copper → tonnes of copper, uranium → lbs U₃O₈.
    """
    cdata = COMMODITY_DATA.get(commodity_key, COMMODITY_DATA["gold"])
    unit  = cdata["pricing_unit"]

    if commodity_key == "gold" or commodity_key == "silver":
        # grade in g/t → oz/t → total oz
        oz_per_tonne = avg_grade / 31.1035
        return oz_per_tonne * ore_tonnes

    elif commodity_key in ("platinum", "palladium", "pge"):
        oz_per_tonne = avg_grade / 31.1035
        return oz_per_tonne * ore_tonnes

    elif unit == "oz":
        # generic precious metal g/t → oz
        oz_per_tonne = avg_grade / 31.1035
        return oz_per_tonne * ore_tonnes

    elif unit == "tonne":
        # grade is in % → tonnes of metal
        metal_tonnes = (avg_grade / 100.0) * ore_tonnes
        return metal_tonnes

    elif unit == "lb":
        # uranium: grade % → lbs U₃O₈
        # U₃O₈ factor: 1 t U × 1.1792 = t U₃O₈ × 2204.62 lb/t
        metal_tonnes_u = (avg_grade / 100.0) * ore_tonnes
        u3o8_tonnes    = metal_tonnes_u * 1.1792
        u3o8_lbs       = u3o8_tonnes * 2204.62
        return u3o8_lbs

    elif unit == "kg":
        # grade in g/t → kg of metal
        kg_metal = (avg_grade / 1000.0) * ore_tonnes
        return kg_metal

    elif unit == "carat":
        # diamonds: grade in cpht (carats per hundred tonnes)
        carats = (avg_grade / 100.0) * ore_tonnes
        return carats

    # fallback: treat as % → tonne
    return (avg_grade / 100.0) * ore_tonnes


def _classify_project(npv_8pct: float, irr_pct: float, payback_years: float) -> str:
    """Return qualitative project classification."""
    if npv_8pct > 0 and irr_pct >= 20.0 and payback_years <= 4.0:
        return "Excellent"
    elif npv_8pct > 0 and irr_pct >= 12.0 and payback_years <= 7.0:
        return "Good"
    elif npv_8pct > 0 and irr_pct >= 8.0:
        return "Marginal"
    else:
        return "Uneconomic"


def _resolve_commodity(commodity_str: str) -> str:
    """Normalize commodity name to a COMMODITY_DATA key."""
    if not commodity_str:
        return "gold"
    s = commodity_str.strip().lower()
    aliases = {
        "au":        "gold",
        "ag":        "silver",
        "cu":        "copper",
        "co":        "cobalt",
        "li":        "lithium",
        "fe":        "iron",
        "iron ore":  "iron",
        "zn":        "zinc",
        "pb":        "lead",
        "ni":        "nickel",
        "pt":        "platinum",
        "pd":        "palladium",
        "pgm":       "pge",
        "u":         "uranium",
        "u3o8":      "uranium",
        "ta":        "coltan",
        "tantalum":  "coltan",
        "nb":        "coltan",
        "niobium":   "coltan",
        "re":        "rare_earths",
        "ree":       "rare_earths",
        "mn":        "manganese",
        "cr":        "chromium",
        "v":         "vanadium",
        "mo":        "molybdenum",
        "sn":        "tin",
        "diamond":   "diamonds",
        "rare earth": "rare_earths",
        "rare earths": "rare_earths",
    }
    if s in aliases:
        return aliases[s]
    if s in COMMODITY_DATA:
        return s
    # partial match
    for key in COMMODITY_DATA:
        if key in s or s in key:
            return key
    return "gold"


# ─────────────────────────────────────────────────────────────────────────────
# 6.  MAIN ECONOMICS FUNCTION
# ─────────────────────────────────────────────────────────────────────────────

def compute_project_economics(
    commodity: str,
    estimated_tonnes: float,
    avg_grade: float,
    depth_m: float,
    country_code: str,
    risk_penalty: float,
    infra_score: float,
    run_monte_carlo: bool = True,
    price_override: float = None,
    discount_rate: float = 0.08,
    mine_life_override: int = None,
) -> dict:
    """
    Full deterministic financial model for a mineral project.

    Parameters
    ----------
    commodity       : commodity name or symbol (resolved via _resolve_commodity)
    estimated_tonnes: total ore tonnes (from depth estimate or input)
    avg_grade       : grade in commodity's native grade_unit
    depth_m         : estimated depth to ore body centre (metres)
    country_code    : ISO 2-letter country code (e.g. "CD", "AU")
    risk_penalty    : 0.0–1.0, additional risk discount on NPV (from scan confidence)
    infra_score     : 0.0–1.0, infrastructure quality (1.0 = excellent, 0 = remote)
    run_monte_carlo : whether to run Monte Carlo (5,000 simulations)
    price_override  : if set, use this price instead of commodity default
    discount_rate   : WACC / hurdle rate (default 8%)
    mine_life_override: force a specific mine life in years

    Returns
    -------
    dict with full financial model
    """
    # ── 0.  Sanitize inputs ───────────────────────────────────────────────────
    commodity_key  = _resolve_commodity(commodity)
    cdata          = COMMODITY_DATA.get(commodity_key, COMMODITY_DATA["gold"])
    estimated_tonnes = max(float(estimated_tonnes or 0.0), 0.0)
    avg_grade        = max(float(avg_grade or 0.0), 0.0)
    depth_m          = max(float(depth_m or 0.0), 0.0)
    risk_penalty     = max(0.0, min(float(risk_penalty or 0.0), 1.0))
    infra_score      = max(0.0, min(float(infra_score or 0.5), 1.0))

    # Edge-case: zero tonnes or zero grade → return stub economics
    if estimated_tonnes <= 0.0 or avg_grade <= 0.0:
        return {
            "error": "Insufficient resource data: estimated_tonnes and avg_grade must be > 0.",
            "commodity": cdata["display_name"],
            "classification": "Uneconomic",
        }

    # ── 1.  Commodity price ───────────────────────────────────────────────────
    price_usd = float(price_override) if price_override and price_override > 0 else cdata["default_price_usd"]

    # ── 2.  Contained metal (in pricing unit) ─────────────────────────────────
    contained_metal = _grade_to_contained_metal(commodity_key, avg_grade, estimated_tonnes)

    # ── 3.  Recovery ─────────────────────────────────────────────────────────
    rec_min, rec_max, rec_typ = cdata["recovery_range"]
    recovery_pct  = rec_typ
    recoverable   = contained_metal * (recovery_pct / 100.0)

    # ── 4.  Gross revenue (lifetime) ─────────────────────────────────────────
    payability    = cdata["concentrate_payability"]
    gross_revenue = recoverable * price_usd
    net_revenue   = gross_revenue * payability   # after smelter/refinery

    # ── 5.  Mine life ─────────────────────────────────────────────────────────
    # Practical throughput: scale with ore size; cap at 25 years for modelling
    if mine_life_override and mine_life_override > 0:
        project_life_years = int(mine_life_override)
    else:
        # Throughput heuristic: 1–3 Mtpa ore depending on deposit size
        if estimated_tonnes < 500_000:
            annual_throughput_tpa = max(50_000, estimated_tonnes / 10.0)
        elif estimated_tonnes < 10_000_000:
            annual_throughput_tpa = max(100_000, estimated_tonnes / 15.0)
        else:
            annual_throughput_tpa = min(5_000_000, estimated_tonnes / 20.0)
        raw_life = estimated_tonnes / annual_throughput_tpa
        project_life_years = max(2, min(25, int(round(raw_life))))

    # Annualise revenues and costs
    annual_ore_processed = estimated_tonnes / project_life_years
    gross_revenue_annual = gross_revenue / project_life_years
    net_revenue_annual   = net_revenue   / project_life_years

    # ── 6.  OPEX (USD/tonne ore) ───────────────────────────────────────────────
    opex_min, opex_max = cdata["opex_per_tonne_range"]
    opex_mid = (opex_min + opex_max) / 2.0

    # Country adjustment
    country_adj = COUNTRY_RISK_ADJUSTMENTS.get(
        (country_code or "").upper().strip(), 1.20   # default: average emerging market
    )
    # Infrastructure: poor infra → more cost (inverse of score)
    infra_opex_adj = 1.0 + (1.0 - infra_score) * 0.30

    opex_per_tonne = opex_mid * country_adj * infra_opex_adj
    opex_annual    = opex_per_tonne * annual_ore_processed
    opex_total     = opex_annual * project_life_years

    # ── 7.  CAPEX ─────────────────────────────────────────────────────────────
    capex_intensity = cdata["capex_intensity"]   # USD per tpa ore capacity

    # Mining method factor
    if depth_m < 150:
        mining_factor = DEPTH_CAPEX_FACTOR["open_pit"]
    elif depth_m < 500:
        mining_factor = DEPTH_CAPEX_FACTOR["shallow_ug"]
    else:
        mining_factor = DEPTH_CAPEX_FACTOR["deep_ug"]

    # Infrastructure factor (1.0 = good roads/power; 1.5 = remote greenfield)
    infra_capex_factor = (
        INFRA_CAPEX_FACTOR_RANGE[0]
        + (1.0 - infra_score) * (INFRA_CAPEX_FACTOR_RANGE[1] - INFRA_CAPEX_FACTOR_RANGE[0])
    )

    capex = (
        capex_intensity
        * annual_ore_processed
        * mining_factor
        * infra_capex_factor
        * country_adj
    )

    # ── 8.  Annual cash flow & payback ────────────────────────────────────────
    annual_cashflow  = net_revenue_annual - opex_annual
    if annual_cashflow > 0:
        payback_years = capex / annual_cashflow
    else:
        payback_years = 999.0

    # ── 9.  Cash flow series & NPV @ 8% ──────────────────────────────────────
    cash_flows = [-capex] + [annual_cashflow] * project_life_years

    npv_8pct = _npv(discount_rate, cash_flows)
    # Apply risk penalty from scan confidence
    npv_8pct_risk_adjusted = npv_8pct * (1.0 - risk_penalty)

    # ── 10.  IRR ─────────────────────────────────────────────────────────────
    irr_decimal = compute_irr(cash_flows)
    irr_pct     = round(irr_decimal * 100.0, 2) if irr_decimal is not None else None

    # ── 11.  Classification ───────────────────────────────────────────────────
    effective_irr = irr_pct if irr_pct is not None else -100.0
    classification = _classify_project(npv_8pct, effective_irr, payback_years)

    # ── 12.  Monte Carlo ─────────────────────────────────────────────────────
    mc_params = {
        "gross_revenue_annual": gross_revenue_annual,
        "net_revenue_annual":   net_revenue_annual,
        "capex":                capex,
        "opex_annual":          opex_annual,
        "project_life_years":   project_life_years,
        "recovery_pct":         recovery_pct,
        "price":                price_usd,
    }
    mc_results = {}
    if run_monte_carlo:
        mc_results = monte_carlo_npv(mc_params, n_simulations=5000, discount_rate=discount_rate)

    # ── 13.  Sensitivity / Tornado ────────────────────────────────────────────
    sensitivity = compute_sensitivity(cash_flows, mc_params, discount_rate=discount_rate)

    # ── 14.  Assemble result ──────────────────────────────────────────────────
    return {
        # Metadata
        "commodity":              cdata["display_name"],
        "commodity_key":          commodity_key,
        "pricing_unit":           cdata["pricing_unit"],
        "grade_unit":             cdata.get("grade_unit", ""),

        # Resource
        "estimated_ore_tonnes":   round(estimated_tonnes, 0),
        "avg_grade":              avg_grade,
        "contained_metal":        round(contained_metal, 2),
        "recovery_pct":           recovery_pct,
        "recoverable_metal":      round(recoverable, 2),

        # Price
        "commodity_price_usd":    price_usd,
        "payability":             payability,

        # Revenue
        "gross_revenue_lifetime": round(gross_revenue, 0),
        "net_revenue_lifetime":   round(net_revenue, 0),
        "gross_revenue_annual":   round(gross_revenue_annual, 0),
        "net_revenue_annual":     round(net_revenue_annual, 0),

        # Mine plan
        "project_life_years":     project_life_years,
        "annual_ore_processed":   round(annual_ore_processed, 0),

        # Costs
        "capex":                  round(capex, 0),
        "opex_per_tonne":         round(opex_per_tonne, 2),
        "opex_annual":            round(opex_annual, 0),
        "opex_total":             round(opex_total, 0),
        "annual_cashflow":        round(annual_cashflow, 0),

        # Economics
        "npv_8pct":               round(npv_8pct, 0),
        "npv_8pct_risk_adjusted": round(npv_8pct_risk_adjusted, 0),
        "irr_pct":                irr_pct,
        "payback_years":          round(min(payback_years, 999.0), 2),
        "discount_rate":          discount_rate,

        # Context
        "depth_m":                depth_m,
        "mining_method":          "Open Pit" if depth_m < 150 else ("Shallow UG" if depth_m < 500 else "Deep Underground"),
        "country_code":           (country_code or "").upper(),
        "country_risk_adj":       country_adj,
        "infra_score":            infra_score,
        "risk_penalty":           risk_penalty,

        # Qualitative
        "classification":         classification,

        # Monte Carlo
        "monte_carlo":            mc_results,

        # Sensitivity
        "sensitivity_analysis":   sensitivity,

        # Cash flow series (capped for readability)
        "cash_flows": [round(x, 0) for x in cash_flows[:min(len(cash_flows), 30)]],
    }


# ─────────────────────────────────────────────────────────────────────────────
# 7.  FLASK ENDPOINTS
# ─────────────────────────────────────────────────────────────────────────────

@app.route('/api/financial/economics', methods=['POST'])
def api_economics():
    """
    POST /api/financial/economics
    Body (JSON):
    {
        "commodity":        "gold",         (required)
        "estimated_tonnes": 500000,          (required, tonnes of ore)
        "avg_grade":        2.5,             (required, in commodity's grade_unit)
        "depth_m":          120,             (optional, default 100)
        "country_code":     "CD",            (optional, ISO-2)
        "risk_penalty":     0.15,            (optional, 0.0–1.0)
        "infra_score":      0.4,             (optional, 0.0–1.0)
        "run_monte_carlo":  true,            (optional, default true)
        "price_override":   null,            (optional, USD in pricing unit)
        "discount_rate":    0.08,            (optional, default 0.08)
        "mine_life_override": null           (optional, years)
    }
    """
    body = request.get_json(silent=True) or {}

    commodity        = body.get("commodity") or body.get("deposit_type") or "gold"
    estimated_tonnes = body.get("estimated_tonnes") or body.get("tonnes") or body.get("Estimated_Tonnes")
    avg_grade        = body.get("avg_grade") or body.get("grade") or body.get("Grade")
    depth_m          = body.get("depth_m") or body.get("depth") or body.get("Depth_m") or 100.0
    country_code     = body.get("country_code") or body.get("country") or ""
    risk_penalty     = body.get("risk_penalty") or 0.0
    infra_score      = body.get("infra_score") or 0.5
    run_mc           = body.get("run_monte_carlo", True)
    price_override   = body.get("price_override") or body.get("price")
    discount_rate    = body.get("discount_rate") or 0.08
    mine_life        = body.get("mine_life_override") or body.get("mine_life")

    if estimated_tonnes is None or avg_grade is None:
        return jsonify({
            "error": "estimated_tonnes and avg_grade are required.",
            "example_body": {
                "commodity": "copper",
                "estimated_tonnes": 10_000_000,
                "avg_grade": 0.8,
                "depth_m": 200,
                "country_code": "ZM",
                "risk_penalty": 0.10,
                "infra_score": 0.6
            }
        }), 400

    try:
        result = compute_project_economics(
            commodity=str(commodity),
            estimated_tonnes=float(estimated_tonnes),
            avg_grade=float(avg_grade),
            depth_m=float(depth_m),
            country_code=str(country_code),
            risk_penalty=float(risk_penalty),
            infra_score=float(infra_score),
            run_monte_carlo=bool(run_mc),
            price_override=float(price_override) if price_override is not None else None,
            discount_rate=float(discount_rate),
            mine_life_override=int(mine_life) if mine_life is not None else None,
        )
        return jsonify(result), 200

    except (ValueError, TypeError) as e:
        logger.warning(f"/api/financial/economics input error: {e}")
        return jsonify({"error": f"Invalid input: {e}"}), 400
    except Exception as e:
        logger.error(f"/api/financial/economics unexpected error: {e}", exc_info=True)
        return jsonify({"error": "Internal server error", "detail": str(e)}), 500


@app.route('/api/financial/irr', methods=['POST'])
def api_irr():
    """
    POST /api/financial/irr
    Body:
    {
        "cash_flows": [-1000000, 300000, 300000, 300000, 300000, 300000],
        "max_iterations": 1000,
        "tolerance": 1e-6
    }
    Returns: {"irr_pct": 15.24, "irr_decimal": 0.1524, "npv_at_irr": 0.0001}
    """
    body = request.get_json(silent=True) or {}
    cash_flows = body.get("cash_flows") or body.get("cashflows")

    if not cash_flows or not isinstance(cash_flows, list) or len(cash_flows) < 2:
        return jsonify({
            "error": "cash_flows must be a list of at least 2 numbers.",
            "example_body": {"cash_flows": [-1000000, 300000, 300000, 300000, 300000]}
        }), 400

    try:
        cfs = [float(x) for x in cash_flows]
    except (TypeError, ValueError) as e:
        return jsonify({"error": f"cash_flows must be numeric: {e}"}), 400

    max_iter  = int(body.get("max_iterations", 1000))
    tolerance = float(body.get("tolerance", 1e-6))

    irr = compute_irr(cfs, max_iterations=max_iter, tolerance=tolerance)

    if irr is None:
        return jsonify({
            "irr_pct":     None,
            "irr_decimal": None,
            "message":     "IRR did not converge — check that cash flows have a sign change.",
            "npv_at_zero": round(_npv(0.0, cfs), 2),
        }), 200

    return jsonify({
        "irr_pct":     round(irr * 100.0, 4),
        "irr_decimal": round(irr, 6),
        "npv_at_irr":  round(_npv(irr, cfs), 4),
        "cash_flows":  cfs,
        "n_periods":   len(cfs) - 1,
    }), 200


@app.route('/api/financial/monte-carlo', methods=['POST'])
def api_monte_carlo():
    """
    POST /api/financial/monte-carlo
    Body:
    {
        "gross_revenue_annual": 50000000,
        "net_revenue_annual":   45000000,
        "capex":                80000000,
        "opex_annual":          12000000,
        "project_life_years":   12,
        "recovery_pct":         85.0,
        "price":                2850.0,
        "n_simulations":        5000,
        "discount_rate":        0.08
    }
    """
    body = request.get_json(silent=True) or {}

    # Required economics base params
    required = ["net_revenue_annual", "capex", "opex_annual", "project_life_years"]
    missing = [k for k in required if body.get(k) is None]
    if missing:
        return jsonify({
            "error": f"Missing required fields: {missing}",
            "required_fields": required,
        }), 400

    try:
        base_params = {
            "gross_revenue_annual": float(body.get("gross_revenue_annual", 0.0)),
            "net_revenue_annual":   float(body["net_revenue_annual"]),
            "capex":                float(body["capex"]),
            "opex_annual":          float(body["opex_annual"]),
            "project_life_years":   int(body["project_life_years"]),
            "recovery_pct":         float(body.get("recovery_pct", 85.0)),
            "price":                float(body.get("price", 1.0)),
        }

        n_sims        = int(body.get("n_simulations", 5000))
        discount_rate = float(body.get("discount_rate", 0.08))

        # Clamp simulation count
        n_sims = max(100, min(n_sims, 50_000))

        result = monte_carlo_npv(base_params, n_simulations=n_sims, discount_rate=discount_rate)
        return jsonify(result), 200

    except (ValueError, TypeError) as e:
        return jsonify({"error": f"Invalid input: {e}"}), 400
    except Exception as e:
        logger.error(f"/api/financial/monte-carlo error: {e}", exc_info=True)
        return jsonify({"error": "Internal server error", "detail": str(e)}), 500


@app.route('/api/financial/commodities', methods=['GET'])
def api_commodities():
    """GET /api/financial/commodities — list supported commodities and their parameters."""
    result = {}
    for key, cdata in COMMODITY_DATA.items():
        result[key] = {
            "display_name":           cdata["display_name"],
            "pricing_unit":           cdata["pricing_unit"],
            "default_price_usd":      cdata["default_price_usd"],
            "grade_unit":             cdata.get("grade_unit", ""),
            "recovery_range":         cdata["recovery_range"],
            "concentrate_payability": cdata["concentrate_payability"],
            "opex_per_tonne_range":   cdata["opex_per_tonne_range"],
            "capex_intensity":        cdata["capex_intensity"],
        }
    return jsonify({"commodities": result, "count": len(result)}), 200
