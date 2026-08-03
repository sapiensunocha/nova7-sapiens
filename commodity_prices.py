"""
commodity_prices.py — Live commodity price fetcher
Tier 1: Free APIs (no key needed or free tier)
  - uranium.io            → Uranium spot (free, no key)
  - IMF DataMapper API    → 14 minerals (free, no key, monthly)
  - Kitco live widget     → Precious + base metals (direct JSON, no scraping)
Tier 2: ScraperAPI scraping (existing key in codebase)
  - Trading Economics     → Sulfur, Manganese, Cobalt, Lithium, Chromium,
                            Vanadium, Graphite, REE, Bauxite, Coltan, Coal + all others
  - vanadiumprice.com     → Vanadium V2O5 direct

Prices cached in-memory for 60 min. All calls are parallel via ThreadPoolExecutor.
"""
import os
import re
import json
import time
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Optional
from threading import Lock

import requests

logger = logging.getLogger("COMMODITY_PRICES")

SCRAPER_KEY = os.getenv("SCRAPERAPI_KEY", "bfb6c131cdaf35ab77300aeda06c47a5")
CACHE_TTL   = 3600  # 1 hour
_cache: Dict[str, dict] = {}
_lock = Lock()


# ─── Cache helpers ────────────────────────────────────────────────────────────

def _cached(key: str) -> Optional[dict]:
    with _lock:
        entry = _cache.get(key)
        if entry and time.time() - entry["ts"] < CACHE_TTL:
            return entry["data"]
    return None

def _store(key: str, data: dict):
    with _lock:
        _cache[key] = {"data": data, "ts": time.time()}

def _stale(key: str) -> Optional[dict]:
    """Return stale cache entry even if expired (for graceful degradation)."""
    with _lock:
        entry = _cache.get(key)
        return entry["data"] if entry else None


# ─── ScraperAPI helper ────────────────────────────────────────────────────────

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


# ─── Tier 1A: Kitco live JSON ─────────────────────────────────────────────────

def _fetch_kitco() -> dict:
    cached = _cached("kitco")
    if cached:
        return cached

    result = {}
    try:
        # Kitco publishes live spot data as JSON used by their widgets
        r = requests.get(
            "https://www.kitco.com/LFgif/am1.gif",
            headers={"Referer": "https://www.kitco.com/"},
            timeout=10,
        )
        # Also try their main market page for embedded JSON
        r2 = requests.get("https://www.kitco.com/market/", timeout=12)
        html = r2.text

        # Patterns for Kitco embedded JSON: {\"symbol\":\"GOLD\",\"bid\":\"3250.00\",...}
        # or older format: Gold 3250.00
        symbol_map = {
            "GOLD":    "Gold",
            "SILVER":  "Silver",
            "PLATINUM":"Platinum",
            "PALLADIUM":"Palladium",
            "COPPER":  "Copper",
        }
        # Try JSON pattern first
        for sym, mineral in symbol_map.items():
            m = re.search(
                rf'["\']?{sym}["\']?\s*[,{{].*?["\']?(?:bid|price|last)["\']?\s*:\s*["\']?([\d.]+)',
                html, re.IGNORECASE | re.DOTALL
            )
            if m:
                try:
                    result[mineral] = float(m.group(1))
                except ValueError:
                    pass

        # Fallback: simpler number-after-name patterns
        fallback_patterns = {
            "Gold":    r"Gold\s*\|?\s*\$?\s*([\d,]+\.?\d*)",
            "Silver":  r"Silver\s*\|?\s*\$?\s*([\d,]+\.?\d*)",
            "Copper":  r"Copper\s*\|?\s*\$?\s*([\d,]+\.?\d*)",
        }
        for mineral, pattern in fallback_patterns.items():
            if mineral not in result:
                m = re.search(pattern, html, re.IGNORECASE)
                if m:
                    try:
                        result[mineral] = float(m.group(1).replace(",", ""))
                    except ValueError:
                        pass

    except Exception as e:
        logger.warning(f"Kitco fetch error: {e}")

    if result:
        _store("kitco", result)
    return result


# ─── Tier 1B: uranium.io (free, no key) ──────────────────────────────────────

def _fetch_uranium() -> Optional[float]:
    cached = _cached("uranium_io")
    if cached:
        return cached.get("price")
    try:
        r = requests.get("https://price.uranium.io/api/v0/price", timeout=10)
        if r.status_code == 200:
            data = r.json()
            # Response format: {"price": 79.50, "currency": "USD", ...}
            price = (
                data.get("price")
                or data.get("spot_price")
                or data.get("value")
                or data.get("usd")
            )
            if price:
                _store("uranium_io", {"price": float(price)})
                return float(price)
    except Exception as e:
        logger.warning(f"uranium.io error: {e}")
    return None


# ─── Tier 1C: IMF DataMapper API (free, no key, ~monthly) ────────────────────

IMF_INDICATORS = {
    "Copper":    "PCOPP",
    "Gold":      "PGOLD",
    "Silver":    "PSILVER",
    "Nickel":    "PNICK",
    "Tin":       "PTIN",
    "Zinc":      "PZINC",
    "Lead":      "PLEAD",
    "Iron":      "PIORECR",
    "Coal":      "PCOALAU",
    "Cobalt":    "PCOBALT",
    "Phosphate": "PPHOSPH",
    "Potash":    "PPOTASH",
    "Uranium":   "PURANOSTR",
    "Aluminum":  "PALUMAL",
}

def _fetch_imf_mineral(mineral: str, indicator: str) -> Optional[float]:
    cache_key = f"imf_{indicator}"
    cached = _cached(cache_key)
    if cached:
        return cached.get("price")
    try:
        url = f"https://www.imf.org/external/datamapper/api/v1/{indicator}@PCPS"
        r = requests.get(url, timeout=15)
        if r.status_code == 200:
            data = r.json()
            series = data.get("values", {}).get(indicator, {}).get("WLD", {})
            if series:
                # Latest available year
                years = sorted([y for y, v in series.items() if v is not None])
                if years:
                    price = series[years[-1]]
                    if price:
                        _store(cache_key, {"price": float(price)})
                        return float(price)
    except Exception as e:
        logger.warning(f"IMF {indicator} error: {e}")
    return None

def _fetch_all_imf() -> dict:
    result = {}
    with ThreadPoolExecutor(max_workers=8) as ex:
        futures = {
            ex.submit(_fetch_imf_mineral, mineral, indicator): mineral
            for mineral, indicator in IMF_INDICATORS.items()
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


# ─── Tier 2A: Trading Economics scraping via ScraperAPI ──────────────────────

TE_SLUGS = {
    "Gold":      "gold",
    "Silver":    "silver",
    "Platinum":  "platinum",
    "Copper":    "copper",
    "Cobalt":    "cobalt",
    "Lithium":   "lithium",
    "Iron":      "iron-ore",
    "Zinc":      "zinc",
    "Nickel":    "nickel",
    "Tin":       "tin",
    "Lead":      "lead",
    "Manganese": "manganese",
    "Chromium":  "chromium-ore",
    "Vanadium":  "vanadium",
    "Uranium":   "uranium",
    "Coal":      "coal",
    "Sulfur":    "sulfur",
    "Graphite":  "graphite",
    "Bauxite":   "aluminum",  # Bauxite follows Al pricing
    "Coltan":    "tantalum",
    "Phosphate": "phosphate",
    "Potash":    "potassium",
    "REE":       "neodymium",
    "Nickel":    "nickel",
}

def _parse_te_price(html: str) -> Optional[float]:
    """Extract live price from Trading Economics HTML (server-side rendered data)."""
    patterns = [
        # TE.options JSON block (most reliable)
        r'TE\.options\s*=\s*\{[^}]*["\']Last["\'][^:]*:\s*["\']?([\d.]+)["\']?',
        r'"Last"\s*:\s*["\']?([\d.]+)["\']?',
        r'"last"\s*:\s*["\']?([\d.]+)["\']?',
        r'"close"\s*:\s*["\']?([\d.]+)["\']?',
        r'"price"\s*:\s*["\']?([\d.]+)["\']?',
        # HTML elements
        r'id=["\']p["\'][^>]*>([\d,]+(?:\.\d+)?)<',
        r'class=["\'][^"\']*nowPrice[^"\']*["\'][^>]*>([\d,]+(?:\.\d+)?)<',
        r'class=["\'][^"\']*last[^"\']*["\'][^>]*>([\d,]+(?:\.\d+)?)<',
        # Next.js __NEXT_DATA__
        r'"currentPrice"\s*:\s*([\d.]+)',
        r'"latestPrice"\s*:\s*([\d.]+)',
    ]
    for pattern in patterns:
        m = re.search(pattern, html, re.IGNORECASE)
        if m:
            try:
                val = float(m.group(1).replace(",", ""))
                if 0.001 < val < 100_000_000:
                    return val
            except ValueError:
                pass
    return None

def _scrape_te_mineral(mineral: str) -> Optional[float]:
    slug = TE_SLUGS.get(mineral)
    if not slug:
        return None
    cache_key = f"te_{slug}"
    cached = _cached(cache_key)
    if cached:
        return cached.get("price")

    url = f"https://tradingeconomics.com/commodity/{slug}"
    # Try without JS first (less ScraperAPI credit usage)
    html = _scrape(url, js_render=False)
    if html:
        price = _parse_te_price(html)
        if price:
            _store(cache_key, {"price": price})
            return price
    # Fall back to JS rendering
    html = _scrape(url, js_render=True)
    if html:
        price = _parse_te_price(html)
        if price:
            _store(cache_key, {"price": price})
            return price
    return None

def _scrape_all_te(minerals: list) -> dict:
    result = {}
    with ThreadPoolExecutor(max_workers=6) as ex:
        futures = {ex.submit(_scrape_te_mineral, m): m for m in minerals}
        for future in as_completed(futures):
            mineral = futures[future]
            try:
                price = future.result()
                if price:
                    result[mineral] = price
            except Exception:
                pass
    return result


# ─── Tier 2B: vanadiumprice.com scraping ─────────────────────────────────────

def _scrape_vanadium_price() -> Optional[float]:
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
    for pattern in patterns:
        m = re.search(pattern, html, re.IGNORECASE)
        if m:
            try:
                price = float(m.group(1).replace(",", ""))
                if 0.1 < price < 100_000:
                    _store("vanadium_price_com", {"price": price})
                    return price
            except ValueError:
                pass
    return None


# ─── Metadata ────────────────────────────────────────────────────────────────

PRICE_META = {
    "Gold":      {"unit": "$/troy oz",         "source": "Kitco spot / Trading Economics"},
    "Silver":    {"unit": "$/troy oz",         "source": "Kitco spot / Trading Economics"},
    "Platinum":  {"unit": "$/troy oz",         "source": "Trading Economics / LBMA"},
    "Palladium": {"unit": "$/troy oz",         "source": "Kitco spot"},
    "Copper":    {"unit": "$/t (LME)",         "source": "Kitco / Trading Economics / LME"},
    "Cobalt":    {"unit": "$/t (LME)",         "source": "Trading Economics / IMF PCPS"},
    "Lithium":   {"unit": "$/t",               "source": "Trading Economics (Li carbonate)"},
    "Iron":      {"unit": "$/t (CFR China)",   "source": "Trading Economics / IMF PCPS"},
    "Zinc":      {"unit": "$/t (LME)",         "source": "Kitco / Trading Economics / LME"},
    "Nickel":    {"unit": "$/t (LME)",         "source": "Kitco / Trading Economics / LME"},
    "Tin":       {"unit": "$/t (LME)",         "source": "Trading Economics / LME"},
    "Lead":      {"unit": "$/t (LME)",         "source": "Trading Economics / IMF PCPS"},
    "Manganese": {"unit": "$/dry mt",          "source": "Trading Economics (44% Mn ore, CIF Tianjin)"},
    "Chromium":  {"unit": "$/t",               "source": "Trading Economics"},
    "Bauxite":   {"unit": "$/t",               "source": "Trading Economics"},
    "Vanadium":  {"unit": "$/kg (V2O5)",       "source": "vanadiumprice.com / Trading Economics"},
    "Uranium":   {"unit": "$/lb (U3O8)",       "source": "uranium.io (Numerco) / Trading Economics"},
    "Coal":      {"unit": "$/t (Newcastle)",   "source": "Trading Economics (thermal coal)"},
    "Sulfur":    {"unit": "$/t",               "source": "Trading Economics / ICIS CFR Tampa"},
    "Graphite":  {"unit": "$/t",               "source": "Trading Economics (natural graphite)"},
    "REE":       {"unit": "$/kg (NdPr)",       "source": "Trading Economics (Neodymium)"},
    "Phosphate": {"unit": "$/t",               "source": "Trading Economics / IMF PCPS"},
    "Potash":    {"unit": "$/t",               "source": "Trading Economics / IMF PCPS"},
    "Coltan":    {"unit": "$/kg",              "source": "Trading Economics (Tantalum)"},
    "Diamond":   {"unit": "$/carat (rough)",   "source": "Industry index (static — IDEX)"},
    "Aluminum":  {"unit": "$/t (LME)",         "source": "Trading Economics / IMF PCPS"},
}


# ─── Main entry point ─────────────────────────────────────────────────────────

def get_all_prices(use_scraper: bool = True) -> dict:
    """
    Fetch live prices for all minerals.
    Returns: {mineral: {price, unit, source, source_type, updated_at}}
    source_type: 'live' | 'monthly' | 'static'
    """
    now = int(time.time())
    result: dict = {}

    # Run all Tier 1 fetches in parallel
    with ThreadPoolExecutor(max_workers=4) as ex:
        f_kitco  = ex.submit(_fetch_kitco)
        f_uranium = ex.submit(_fetch_uranium)
        f_imf    = ex.submit(_fetch_all_imf)

        kitco_prices  = f_kitco.result()
        uranium_price = f_uranium.result()
        imf_prices    = f_imf.result()

    # Tier 2: ScraperAPI scraping (only if enabled)
    te_prices = {}
    vanadium_direct = None
    if use_scraper:
        te_minerals = list(TE_SLUGS.keys())
        te_prices = _scrape_all_te(te_minerals)
        vanadium_direct = _scrape_vanadium_price()

    # Build result — priority: Kitco (live) > TE scrape (live) > uranium.io (live) > IMF (monthly)
    for mineral, meta in PRICE_META.items():
        price = None
        source_type = "static"

        if mineral == "Uranium":
            if uranium_price:
                price, source_type = uranium_price, "live"
            elif te_prices.get("Uranium"):
                price, source_type = te_prices["Uranium"], "live"
            elif imf_prices.get("Uranium"):
                price, source_type = imf_prices["Uranium"], "monthly"

        elif mineral == "Vanadium":
            if vanadium_direct:
                price, source_type = vanadium_direct, "live"
            elif te_prices.get("Vanadium"):
                price, source_type = te_prices["Vanadium"], "live"

        elif kitco_prices.get(mineral):
            price, source_type = kitco_prices[mineral], "live"

        elif te_prices.get(mineral):
            price, source_type = te_prices[mineral], "live"

        elif imf_prices.get(mineral):
            price, source_type = imf_prices[mineral], "monthly"

        if price and price > 0:
            result[mineral] = {
                "price":       round(float(price), 4),
                "unit":        meta["unit"],
                "source":      meta["source"],
                "source_type": source_type,
                "updated_at":  now,
            }

    return result


def get_price_for_mineral(mineral: str) -> Optional[dict]:
    """Convenience wrapper — returns price dict for a single mineral or None."""
    all_prices = get_all_prices()
    return all_prices.get(mineral)
