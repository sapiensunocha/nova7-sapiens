"""
commodity_prices.py — Live commodity price fetcher
Tier 1:
  - gold-api.com      → Gold, Silver, Platinum, Palladium (real-time, no key)
  - uranium.io        → Uranium spot (real-time, no key)
  - IMF DataMapper    → 15 minerals (monthly, no key, verified USD benchmarks)
  - vanadiumprice.com → Vanadium V2O5 (real-time, no key)
Tier 2:
  - Trading Economics → Remaining minerals via ScraperAPI
    CNY-quoted slugs are auto-converted using live USD/CNY rate
  - Trading Economics / IndexMundi → Sulfur (live USD/t; proxy fallback to IMF PPHOSPH × 0.28)

Source priority per mineral is explicit — not a generic stack —
so CNY prices from Chinese exchanges never silently replace USD benchmarks.
"""
import re
import json
import time
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Optional
from threading import Lock
import os

import requests

logger = logging.getLogger("COMMODITY_PRICES")

SCRAPER_KEY = os.getenv("SCRAPERAPI_KEY", "bfb6c131cdaf35ab77300aeda06c47a5")
CACHE_TTL     = 3600   # 1 hour  — live API data
IMF_CACHE_TTL = 86400  # 24 hours — IMF updates monthly; long TTL saves ScraperAPI credits
_cache: Dict[str, dict] = {}
_lock = Lock()


# ─── Cache helpers ────────────────────────────────────────────────────────────

def _cached(key: str, ttl: int = None) -> Optional[dict]:
    with _lock:
        entry = _cache.get(key)
        if entry and time.time() - entry["ts"] < (ttl or CACHE_TTL):
            return entry["data"]
    return None

def _store(key: str, data: dict):
    with _lock:
        _cache[key] = {"data": data, "ts": time.time()}


# ─── Scraping helpers ─────────────────────────────────────────────────────────

def _scrape_direct(url: str, timeout: int = 8) -> Optional[str]:
    """Try direct HTTP access (no ScraperAPI). Free and fast — fails if Cloudflare blocks."""
    try:
        r = requests.get(url, headers={
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": "en-US,en;q=0.9",
        }, timeout=timeout)
        if r.status_code == 200:
            return r.text
    except Exception:
        pass
    return None

def _scrape(url: str, js_render: bool = False, timeout: int = 25) -> Optional[str]:
    try:
        params = {"api_key": SCRAPER_KEY, "url": url}
        if js_render:
            params["render"] = "true"
        r = requests.get("https://api.scraperapi.com/", params=params, timeout=timeout)
        if r.status_code == 200:
            return r.text
        logger.warning(f"ScraperAPI {r.status_code} for {url}")
    except Exception as e:
        logger.warning(f"ScraperAPI error ({url}): {e}")
    return None


# ─── Tier 1A: gold-api.com (real-time, no key, confirmed USD) ────────────────

def _fetch_gold_api() -> dict:
    cached = _cached("gold_api")
    if cached:
        return cached
    result = {}
    symbols = {"XAU": "Gold", "XAG": "Silver", "XPT": "Platinum", "XPD": "Palladium"}
    for sym, mineral in symbols.items():
        try:
            r = requests.get(f"https://api.gold-api.com/price/{sym}", timeout=10)
            d = r.json()
            price = d.get("price")
            if price and float(price) > 0:
                result[mineral] = float(price)
        except Exception as e:
            logger.warning(f"gold-api {sym}: {e}")
        time.sleep(0.1)
    if result:
        _store("gold_api", result)
    return result


# ─── Tier 1B: uranium.io (real-time, no key, USD/lb U3O8) ───────────────────

def _fetch_uranium() -> Optional[float]:
    cached = _cached("uranium_io")
    if cached:
        return cached.get("price")
    try:
        r = requests.get("https://price.uranium.io/api/v0/price", timeout=10)
        if r.status_code == 200:
            data = r.json()
            price = (data.get("price") or data.get("spot_price")
                     or data.get("value") or data.get("usd"))
            if price:
                _store("uranium_io", {"price": float(price)})
                return float(price)
    except Exception as e:
        logger.warning(f"uranium.io: {e}")
    return None


# ─── Tier 1C: IMF DataMapper (monthly, verified USD, no key) ─────────────────
# Full list: https://www.imf.org/external/datamapper/api/v1/
IMF_INDICATORS = {
    "Copper":    "PCOPP",    # $/mt LME
    "Gold":      "PGOLD",    # $/troy oz
    "Silver":    "PSILVER",  # $/troy oz
    "Nickel":    "PNICK",    # $/mt LME
    "Tin":       "PTIN",     # $/mt LME
    "Zinc":      "PZINC",    # $/mt LME
    "Lead":      "PLEAD",    # $/mt LME
    "Iron":      "PIORECR",  # $/dmt CFR China
    "Coal":      "PCOALAU",  # $/mt Australia
    "Cobalt":    "PCOBALT",  # $/mt LME
    "Phosphate": "PPHOSPH",  # $/mt DAP
    "Potash":    "PPOTASH",  # $/mt MOP
    "Uranium":   "PURANOSTR",# $/lb U3O8
    "Aluminum":  "PALUMAL",  # $/mt LME
}

def _fetch_imf_indicator(indicator: str) -> Optional[float]:
    cache_key = f"imf_{indicator}"
    cached = _cached(cache_key, ttl=IMF_CACHE_TTL)
    if cached:
        return cached.get("price")

    url = f"https://www.imf.org/external/datamapper/api/v1/{indicator}@PCPS"

    # Try direct (fast, free). If GCP Cloud Run IPs are geo-blocked by IMF,
    # fall back to ScraperAPI which rotates exit IPs and bypasses the block.
    raw = None
    try:
        r = requests.get(url, headers={"User-Agent": "XeltisMining/1.0"}, timeout=12)
        if r.status_code == 200:
            raw = r.text
    except Exception:
        pass

    if not raw:
        raw = _scrape(url, js_render=False, timeout=15)

    if raw:
        try:
            data = json.loads(raw)
            series = data.get("values", {}).get(indicator, {}).get("WLD", {})
            if series:
                years = sorted(y for y, v in series.items() if v is not None)
                if years:
                    price = series[years[-1]]
                    if price:
                        _store(cache_key, {"price": float(price)})
                        return float(price)
        except Exception as e:
            logger.warning(f"IMF {indicator} parse: {e}")
    logger.warning(f"IMF {indicator}: no data from direct or ScraperAPI")
    return None

def _fetch_all_imf() -> dict:
    result = {}
    with ThreadPoolExecutor(max_workers=4) as ex:  # 4 threads avoids IMF rate limiting
        futures = {
            ex.submit(_fetch_imf_indicator, ind): mineral
            for mineral, ind in IMF_INDICATORS.items()
        }
        for future in as_completed(futures):
            mineral = futures[future]
            try:
                price = future.result()
                if price:
                    result[mineral] = price
            except Exception:
                pass
    return result


# ─── Tier 1D: CNY/USD exchange rate ──────────────────────────────────────────

def _fetch_cny_rate() -> float:
    """Fetch live CNY per 1 USD rate. Falls back to 7.27 if unavailable."""
    rates = get_currency_rates()
    return rates.get("CNY", 7.27)


# ─── Tier 1E: vanadiumprice.com (real-time, no key) ─────────────────────────

def _fetch_vanadium() -> Optional[float]:
    cached = _cached("vanadium_price_com")
    if cached:
        return cached.get("price")
    html = _scrape("https://vanadiumprice.com", js_render=False)
    if not html:
        return None
    patterns = [
        r"\$\s*([\d,]+(?:\.\d+)?)\s*/\s*(?:kg|mt|t\b)",
        r"([\d,]+(?:\.\d+)?)\s*USD.*?(?:kg|mt|t)\b",
        r"V2O5[^\$<]*\$?\s*([\d,]+(?:\.\d+)?)",
        r'"price"\s*:\s*([\d.]+)',
        r">\s*\$?\s*([\d,]+(?:\.\d+)?)\s*<",
    ]
    for pat in patterns:
        m = re.search(pat, html, re.IGNORECASE)
        if m:
            try:
                price = float(m.group(1).replace(",", ""))
                if 0.1 < price < 100_000:
                    _store("vanadium_price_com", {"price": price})
                    return price
            except ValueError:
                pass
    return None


# ─── Tier 2: Trading Economics via ScraperAPI ────────────────────────────────
#
# Some TE pages are USD-quoted (Iron, Zinc, Nickel, Lead, Coal → working fine).
# Others reflect Chinese exchange prices in CNY.  We tag these and divide by the
# live CNY/USD rate before storing.
#
# Confirmed CNY-quoted on TE (2025-2026):
#   lithium  → SHFE Li carbonate (CNY/t)
#   cobalt   → SHFE Cobalt       (CNY/t)
#   manganese→ TE Mn ore         (CNY/dmtu)
#   graphite → SHFE Flake        (CNY/t)
#
# Sulfur uses its own _fetch_sulfur_live() which tries TE sulphur → IndexMundi → proxy.

TE_SLUGS = {
    # USD-quoted — confirmed working via direct HTML
    "Iron":       "iron-ore",    # $/dmt CFR China
    "Coal":       "coal",        # $/mt Newcastle
    "Zinc":       "zinc",        # $/mt LME
    "Nickel":     "nickel",      # $/mt LME
    "Lead":       "lead",        # $/mt LME
    "Tin":        "tin",         # $/mt LME
    "Aluminum":   "aluminum",    # $/mt LME
    "Platinum":   "platinum",    # $/oz — fallback if gold-api fails
    "Copper":     "copper",      # $/lb COMEX → convert ×2204.62 to get $/mt
    "Rhodium":    "rhodium",     # $/oz PGM
    "Uranium":    "uranium",     # $/lb U3O8
    "Indium":     "indium",      # CNY/kg → USD/kg
    # Fertilizer/agricultural — proxy-derived from Urea (only Urea has TE static data)
    "Urea":       "urea",        # $/mt (US Gulf, confirmed live in static HTML)
    # CNY-quoted — auto-converted using live USD/CNY rate
    "Lithium":    "lithium",     # CNY/t SHFE → USD/t
    "Cobalt":     "cobalt",      # CNY/t SHFE → USD/t
    "Manganese":  "manganese",   # CNY/dmtu → USD/dmtu
    "REE":        "neodymium",   # CNY/t → USD/t (Nd oxide)
    "Gallium":    "gallium",     # CNY/kg → USD/kg
    "Germanium":  "germanium",   # CNY/kg → USD/kg
    "Magnesium":  "magnesium",   # CNY/t → USD/t
    "Silicon":    "silicon",     # CNY/t → USD/t
    # May need ScraperAPI JS rendering — kept but lower priority
    "Graphite":   "graphite",    # CNY → USD (JS-rendered page)
    "Chromium":   "chromium-ore",# USD $/t (JS-rendered page)
    "Coltan":     "tantalum",    # USD $/kg (JS-rendered page)
    "Molybdenum": "molybdenum",  # USD $/t (JS-rendered page)
}

# Slugs returning CNY-denominated prices on TE — auto-converted to USD
TE_CNY_SLUGS = {
    "lithium", "cobalt", "manganese", "graphite",
    "gallium", "germanium", "magnesium", "silicon",
    "neodymium",  # REE Nd oxide in CNY/t
    "indium",     # CNY/kg
}

# Per-slug multipliers applied AFTER CNY conversion (or directly for USD slugs).
# Used when TE quotes a non-standard unit that differs from what we store.
TE_UNIT_MULTIPLIERS = {
    "copper": 2204.62,  # COMEX HG in $/lb → convert to $/mt (×2204.62 lb/mt)
}

def _parse_te_price(html: str) -> Optional[float]:
    """Extract the main commodity price from TE HTML."""
    # Most reliable: TEChartsMeta JSON block — first "value" key is the current price
    m = re.search(
        r'TEChartsMeta\s*=\s*\[.*?"value"\s*:\s*([\d.]+)',
        html, re.DOTALL
    )
    if m:
        try:
            val = float(m.group(1))
            if 0.001 < val < 100_000_000:
                return val
        except ValueError:
            pass

    # Next try: "last" in TEChartsMeta object (second occurrence after TEChartsMeta)
    m = re.search(
        r'TEChartsMeta\s*=\s*\[.*?"last"\s*:\s*([\d.]+)',
        html, re.DOTALL
    )
    if m:
        try:
            val = float(m.group(1))
            if 0.001 < val < 100_000_000:
                return val
        except ValueError:
            pass

    # HTML price element — allow surrounding whitespace (TE wraps price in newlines)
    for pat in [
        r'id=["\']p["\'][^>]*>\s*([\d,]+(?:\.\d+)?)\s*<',
        r'class=["\'][^"\']*nowPrice[^"\']*["\'][^>]*>\s*([\d,]+(?:\.\d+)?)\s*<',
        r'class=["\'][^"\']*market-widget-last[^"\']*["\'][^>]*>\s*([\d,]+(?:\.\d+)?)\s*<',
    ]:
        m = re.search(pat, html, re.IGNORECASE)
        if m:
            try:
                val = float(m.group(1).replace(",", ""))
                if 0.001 < val < 100_000_000:
                    return val
            except ValueError:
                pass
    return None

def _scrape_te_mineral(mineral: str, cny_rate: float = 7.27) -> Optional[float]:
    slug = TE_SLUGS.get(mineral)
    if not slug:
        return None
    cache_key = f"te_{slug}"
    cached = _cached(cache_key)
    if cached:
        return cached.get("price")

    url = f"https://tradingeconomics.com/commodity/{slug}"
    # Cascade: direct → ScraperAPI no-JS → ScraperAPI JS render.
    # Must cascade on PRICE failure (not just html failure) because TE pages
    # always include the TEChartsMeta variable even when it's empty — so
    # static HTML is returned but the price isn't embedded in it.
    price = None
    for html in (
        _scrape_direct(url),
        _scrape(url, js_render=False, timeout=8),
        _scrape(url, js_render=True, timeout=12),
    ):
        if html:
            price = _parse_te_price(html)
            if price:
                break
    if price:
        if slug in TE_CNY_SLUGS:
            price = price / cny_rate                      # CNY → USD
        multiplier = TE_UNIT_MULTIPLIERS.get(slug, 1.0)
        price = price * multiplier                        # unit conversion if needed
        _store(cache_key, {"price": price})
        return price
    return None

def _scrape_all_te(minerals: list, cny_rate: float = 7.27) -> dict:
    result = {}
    with ThreadPoolExecutor(max_workers=5) as ex:
        futures = {ex.submit(_scrape_te_mineral, m, cny_rate): m for m in minerals}
        for future in as_completed(futures):
            mineral = futures[future]
            try:
                price = future.result()
                if price:
                    result[mineral] = price
            except Exception:
                pass
    return result


# ─── Sulfur live feed: TE sulphur → IndexMundi (World Bank) → proxy ──────────
#
# Source priority:
#   1. Trading Economics /commodity/sulphur  (USD/t, CFR Tampa/Middle East)
#   2. IndexMundi /commodities/?commodity=sulphur  (World Bank sourced, monthly)
#   3. IMF PPHOSPH proxy (S ≈ 28% of DAP price, ICIS Tampa correlation)
#
# Market range 2024-2026: $80–$450/t (avg ~$120-180 CFR Tampa, $300-400 Middle
# East export). Sanity bounds (50, 500) already cover the full range.

def _fetch_sulfur_live() -> Optional[float]:
    """Try TE sulphur slug then IndexMundi; return None so caller falls back to proxy."""
    cached = _cached("sulfur_live")
    if cached:
        return cached.get("price")

    # — Source 1: Trading Economics /commodity/sulphur —
    te_url = "https://tradingeconomics.com/commodity/sulphur"
    for html in (
        _scrape_direct(te_url),
        _scrape(te_url, js_render=False, timeout=10),
        _scrape(te_url, js_render=True, timeout=20),
    ):
        if html:
            price = _parse_te_price(html)
            if price and 50 < price < 500:
                logger.info(f"Sulfur live from TE: {price}")
                _store("sulfur_live", {"price": price, "src": "Trading Economics"})
                return price

    # — Source 2: IndexMundi (World Bank sourced, updated monthly) —
    im_url = "https://www.indexmundi.com/commodities/?commodity=sulphur&months=6"
    for html in (
        _scrape_direct(im_url),
        _scrape(im_url, js_render=False, timeout=15),
    ):
        if not html:
            continue
        # IndexMundi table: most-recent row has a price like "125.00" after a month label
        # Pattern matches cells in the price column: Month | Price | Change
        patterns = [
            r'<td[^>]*>\s*([\d]+(?:\.\d+)?)\s*</td>\s*<td[^>]*>[+-]',   # price cell before change cell
            r'(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+([\d]+(?:\.\d+)?)',
            r'"price"\s*:\s*([\d.]+)',
        ]
        for pat in patterns:
            matches = re.findall(pat, html, re.IGNORECASE)
            if matches:
                try:
                    price = float(matches[-1])   # last = most recent row
                    if 50 < price < 500:
                        logger.info(f"Sulfur live from IndexMundi: {price}")
                        _store("sulfur_live", {"price": price, "src": "IndexMundi (World Bank)"})
                        return price
                except ValueError:
                    pass

    return None


def _sulfur_from_imf(imf_prices: dict) -> Optional[float]:
    """Fallback: elemental Sulfur CFR Tampa ≈ 28% of DAP (PPHOSPH) price (ICIS/IFA)."""
    pphosph = imf_prices.get("Phosphate")
    ppotash = imf_prices.get("Potash")
    if pphosph and ppotash:
        return round(pphosph * 0.28 * 0.7 + ppotash * 0.18 * 0.3, 2)
    if pphosph:
        return round(pphosph * 0.28, 2)
    if ppotash:
        return round(ppotash * 0.22, 2)
    return None


# ─── Bauxite proxy: IMF PALUMAL × 0.022 ─────────────────────────────────────
# Bauxite spot (FOB West Africa) ≈ 2.2% of LME Aluminium price historically.

def _bauxite_from_imf(imf_prices: dict) -> Optional[float]:
    al = imf_prices.get("Aluminum")
    if al:
        return round(al * 0.022, 2)
    return None


# ─── Price metadata ───────────────────────────────────────────────────────────

PRICE_META = {
    "Gold":      {"unit": "$/troy oz",        "source": "gold-api.com (real-time)"},
    "Silver":    {"unit": "$/troy oz",        "source": "gold-api.com (real-time)"},
    "Platinum":  {"unit": "$/troy oz",        "source": "gold-api.com (real-time)"},
    "Palladium": {"unit": "$/troy oz",        "source": "gold-api.com (real-time)"},
    "Copper":    {"unit": "$/t (LME)",        "source": "IMF PCOPP"},
    "Cobalt":    {"unit": "$/t (LME)",        "source": "IMF PCOBALT"},
    "Lithium":   {"unit": "$/t",              "source": "Trading Economics (SHFE Li carbonate, CNY→USD)"},
    "Iron":      {"unit": "$/dmt (CFR China)","source": "Trading Economics (IODEX)"},
    "Zinc":      {"unit": "$/t (LME)",        "source": "IMF PZINC"},
    "Nickel":    {"unit": "$/t (LME)",        "source": "IMF PNICK"},
    "Tin":       {"unit": "$/t (LME)",        "source": "IMF PTIN"},
    "Lead":      {"unit": "$/t (LME)",        "source": "IMF PLEAD"},
    "Manganese": {"unit": "$/dmtu (CIF TJ)", "source": "Trading Economics (CNY/dmtu → USD)"},
    "Chromium":  {"unit": "$/t",              "source": "Trading Economics (chromium ore)"},
    "Bauxite":   {"unit": "$/t",              "source": "IMF PALUMAL proxy (×0.022)"},
    "Vanadium":  {"unit": "$/kg (V2O5)",      "source": "vanadiumprice.com (real-time)"},
    "Uranium":   {"unit": "$/lb (U₃O₈)",     "source": "uranium.io / IMF PURANOSTR"},
    "Coal":      {"unit": "$/t (Newcastle)",  "source": "Trading Economics (thermal)"},
    "Sulfur":    {"unit": "$/t",              "source": "Trading Economics (sulphur) → IndexMundi (World Bank) → Phosphate proxy fallback"},
    "Urea":      {"unit": "$/t (US Gulf)",   "source": "Trading Economics (live)"},
    "Graphite":  {"unit": "$/t",              "source": "Trading Economics (SHFE flake, CNY→USD)"},
    "REE":       {"unit": "$/t (Nd oxide)",    "source": "Trading Economics (CNY→USD)"},
    "Phosphate": {"unit": "$/t (DAP)",        "source": "Urea proxy (DAP ≈ Urea × 0.83)"},
    "Potash":    {"unit": "$/t (MOP)",        "source": "Urea proxy (MOP ≈ Urea × 0.64)"},
    "Coltan":    {"unit": "$/kg",             "source": "Trading Economics (Tantalum)"},
    "Diamond":   {"unit": "$/ct (rough)",     "source": "IDEX average (static reference)"},
    "Aluminum":  {"unit": "$/t (LME)",        "source": "Trading Economics / IMF PALUMAL"},
    "Rhodium":    {"unit": "$/troy oz",    "source": "gold-api.com (real-time)"},
    "Iridium":    {"unit": "$/troy oz",    "source": "gold-api.com (real-time)"},
    "Molybdenum": {"unit": "$/t",          "source": "Trading Economics"},
    "Tungsten":   {"unit": "$/mtu",        "source": "Trading Economics (APT)"},
    "Antimony":   {"unit": "$/t",          "source": "Trading Economics"},
    "Titanium":   {"unit": "$/t (TiO₂)",  "source": "Trading Economics"},
    "Indium":     {"unit": "$/kg",         "source": "Trading Economics"},
    "Fluorspar":  {"unit": "$/t",          "source": "Trading Economics"},
    "Gallium":    {"unit": "$/kg",         "source": "Trading Economics (CNY→USD)"},
    "Germanium":  {"unit": "$/kg",         "source": "Trading Economics (CNY→USD)"},
    "Magnesium":  {"unit": "$/t",          "source": "Trading Economics (CNY→USD)"},
    "Silicon":    {"unit": "$/t",          "source": "Trading Economics (CNY→USD)"},
}

# Sanity bounds for each mineral (lo, hi in reported unit).
# Prices outside these are logged and dropped — prevents wrong-unit garbage.
_SANITY = {
    "Gold":      (1500,   8000),
    "Silver":    (15,     120),
    "Platinum":  (600,    3000),
    "Palladium": (500,    3000),
    "Copper":    (4000,   18000),
    "Cobalt":    (2000,   80000),   # post-2024 crash; was $30k, now ~$8k
    "Lithium":   (4000,   60000),
    "Iron":      (50,     220),
    "Zinc":      (1500,   6000),
    "Nickel":    (8000,   40000),
    "Tin":       (15000,  80000),
    "Lead":      (1000,   4000),
    "Manganese": (1,      30),       # $/dmtu
    "Chromium":  (100,    1500),
    "Bauxite":   (20,     150),
    "Vanadium":  (2,      50),       # $/kg
    "Uranium":   (30,     200),      # $/lb
    "Coal":      (50,     400),
    "Sulfur":    (50,     500),
    "Graphite":  (200,    4000),
    "REE":       (5000,   600000),   # $/t Nd oxide (CNY→USD/t from TE)
    "Phosphate": (150,    700),
    "Potash":    (100,    600),
    "Urea":      (150,    900),   # $/t US Gulf (typical range $200-700)
    "Coltan":    (20,     400),      # $/kg
    "Aluminum":  (1000,   5000),
    "Diamond":   (50,     100000),  # $/ct — wide range (industrial to gem)
    "Rhodium":    (500,   35000),   # $/oz (extremely volatile)
    "Iridium":    (500,   10000),   # $/oz
    "Molybdenum": (5000,  150000),  # $/t (varies by grade)
    "Tungsten":   (100,   700),     # $/mtu (APT)
    "Antimony":   (5000,  60000),   # $/t
    "Titanium":   (150,   800),     # $/t (TiO2 pigment)
    "Indium":     (50,    2000),    # $/kg (CNY→USD; volatile due to China supply)
    "Fluorspar":  (100,   800),     # $/t
    "Gallium":    (50,    2000),    # $/kg (post-2023 export controls)
    "Germanium":  (300,   4000),    # $/kg (post-2023 export controls)
    "Magnesium":  (1000,  12000),   # $/t
    "Silicon":    (500,   8000),    # $/t (silicon metal)
}

def _sane(mineral: str, price: float) -> bool:
    bounds = _SANITY.get(mineral)
    if not bounds:
        return True
    lo, hi = bounds
    ok = lo <= price <= hi
    if not ok:
        logger.warning(f"Sanity fail {mineral}: {price} not in [{lo}, {hi}]")
    return ok


# ─── Currency rates ────────────────────────────────────────────────────────────

def get_currency_rates() -> dict:
    """
    Returns {CURRENCY_CODE: rate} where rate = how many units of that currency per 1 USD.
    Example: {"EUR": 0.92, "CNY": 7.27, "GBP": 0.79, ...}
    Cached 6 hours. Source: fawazahmed0 currency API (CDN, no key).
    """
    cached = _cached("all_currency_rates")
    if cached:
        return cached
    try:
        r = requests.get(
            "https://cdn.jsdelivr.net/npm/@fawazahmed0/currency-api@latest/v1/currencies/usd.json",
            timeout=10,
        )
        if r.status_code == 200:
            raw = r.json().get("usd", {})
            rates = {k.upper(): float(v) for k, v in raw.items() if v}
            _store("all_currency_rates", rates)
            return rates
    except Exception as e:
        logger.warning(f"Currency rates fetch: {e}")
    return {}


# ─── Main entry point ─────────────────────────────────────────────────────────

def get_all_prices(use_scraper: bool = True) -> dict:
    """
    Returns {mineral: {price, unit, source, source_type, updated_at}}
    source_type: 'live' | 'monthly' | 'proxy' | 'static'
    """
    now = int(time.time())

    # ── Fetch all Tier-1 sources in parallel ──────────────────────────────────
    with ThreadPoolExecutor(max_workers=6) as ex:
        f_gold    = ex.submit(_fetch_gold_api)
        f_uranium = ex.submit(_fetch_uranium)
        f_imf     = ex.submit(_fetch_all_imf)
        f_cny     = ex.submit(_fetch_cny_rate)
        f_van     = ex.submit(_fetch_vanadium) if use_scraper else None

        gold_prices   = f_gold.result()
        uranium_price = f_uranium.result()
        imf_prices    = f_imf.result()
        cny_rate      = f_cny.result()
        vanadium_price = f_van.result() if f_van else None

    # ── Tier-2 TE scraping ────────────────────────────────────────────────────
    te_prices: dict = {}
    if use_scraper:
        te_prices = _scrape_all_te(list(TE_SLUGS.keys()), cny_rate=cny_rate)

    # ── Assemble result with explicit per-mineral source priority ─────────────
    result: dict = {}

    def _emit(mineral: str, price: Optional[float], source_type: str):
        if price and _sane(mineral, price):
            meta = PRICE_META.get(mineral, {})
            result[mineral] = {
                "price":       round(float(price), 4),
                "unit":        meta.get("unit", ""),
                "source":      meta.get("source", ""),
                "source_type": source_type,
                "updated_at":  now,
            }

    # Precious metals — gold-api.com (real-time)
    for mineral in ("Gold", "Silver", "Platinum", "Palladium"):
        p = gold_prices.get(mineral) or imf_prices.get(mineral)
        stype = "live" if gold_prices.get(mineral) else "monthly"
        _emit(mineral, p, stype)

    # Rhodium — TE (gold-api doesn't support XRH)
    _emit("Rhodium", te_prices.get("Rhodium"), "live")

    # Uranium — uranium.io → TE fallback → IMF fallback
    _emit("Uranium",
          uranium_price or te_prices.get("Uranium") or imf_prices.get("Uranium"),
          "live" if (uranium_price or te_prices.get("Uranium")) else "monthly")

    # Vanadium — vanadiumprice.com → TE fallback
    _emit("Vanadium",
          vanadium_price or te_prices.get("Vanadium"),
          "live")

    # Diamond — static reference (IDEX rough average; no live free API exists)
    _emit("Diamond", 800.0, "static")

    # Base metals — TE primary (IMF blocked from Cloud Run; TE is now sole source)
    for mineral in ("Copper", "Nickel", "Zinc", "Lead", "Tin", "Cobalt", "Aluminum"):
        imf_p = imf_prices.get(mineral)
        te_p  = te_prices.get(mineral)
        price = te_p or imf_p
        stype = "live" if te_p else "monthly"
        _emit(mineral, price, stype)

    # Bauxite proxy — Bauxite spot (FOB West Africa) ≈ 2.2% of LME Aluminium
    al_price = result.get("Aluminum", {}).get("price") or imf_prices.get("Aluminum")
    if al_price:
        _emit("Bauxite", round(float(al_price) * 0.022, 2), "proxy")

    # Urea — live from TE (confirmed static HTML data, US Gulf $/t)
    urea_p = te_prices.get("Urea")
    _emit("Urea", urea_p, "live")

    # Phosphate (DAP) and Potash (MOP) — TE pages require JS to load price data so
    # proxy from Urea using historical DAP/MOP to Urea ratios (IFA/CRU benchmarks).
    phosphate_p = round(urea_p * 0.83, 2) if urea_p else None
    potash_p    = round(urea_p * 0.64, 2) if urea_p else None
    _emit("Phosphate", phosphate_p, "proxy")
    _emit("Potash",    potash_p,    "proxy")

    # Sulfur — try live feed (TE sulphur → IndexMundi) then fall back to proxy.
    sulfur_live = _fetch_sulfur_live()
    if sulfur_live:
        _emit("Sulfur", sulfur_live, "live")
    else:
        phos = result.get("Phosphate", {}).get("price")
        pot  = result.get("Potash",    {}).get("price")
        sulfur_proxy = _sulfur_from_imf({"Phosphate": phos, "Potash": pot})
        _emit("Sulfur", sulfur_proxy, "proxy")

    # TE-primary minerals (USD-quoted, historically reliable)
    for mineral in ("Iron", "Coal"):
        te_p  = te_prices.get(mineral)
        imf_p = imf_prices.get(mineral)
        price = te_p or imf_p
        stype = "live" if te_p else "monthly"
        _emit(mineral, price, stype)

    # CNY-converted TE minerals (conversion baked in _scrape_te_mineral)
    for mineral in ("Lithium", "Manganese", "Graphite"):
        _emit(mineral, te_prices.get(mineral), "live")

    # TE-sourced minerals (CNY-converted where needed, unit-multiplied where needed)
    for mineral in (
        "REE", "Chromium", "Coltan",          # may need ScraperAPI JS
        "Indium", "Gallium", "Germanium",      # CNY→USD confirmed working
        "Magnesium", "Silicon",                # CNY→USD confirmed working
        "Molybdenum",                          # may need ScraperAPI JS
    ):
        _emit(mineral, te_prices.get(mineral), "live")

    return result


def get_price_for_mineral(mineral: str) -> Optional[dict]:
    """Convenience wrapper — returns price dict for a single mineral or None."""
    return get_all_prices().get(mineral)
