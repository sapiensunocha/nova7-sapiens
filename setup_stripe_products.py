"""
Nova7 / Xeltis — Stripe Product & Price Setup
Run once (or whenever a product is missing) to populate Stripe with all
subscription and one-time products.  Idempotent: existing products are
reused, only missing ones are created.

Usage:
    python setup_stripe_products.py

Output:
    • Prints all price IDs to stdout
    • Writes stripe_price_ids.json to the project root
"""

import json
import os
import sys

import stripe
from dotenv import load_dotenv

load_dotenv()

STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY")
if not STRIPE_SECRET_KEY:
    sys.exit("ERROR: STRIPE_SECRET_KEY not found in environment / .env")

stripe.api_key = STRIPE_SECRET_KEY

# ── Product catalogue ─────────────────────────────────────────────────────────
# Format:
#   name          – unique product name used to look up existing products
#   description   – shown in Stripe dashboard and invoices
#   type          – 'recurring' | 'one_time'
#   amount        – price in USD cents
#   interval      – 'month' (recurring only)
#   price_id_key  – key written to stripe_price_ids.json and suggested for .env

PRODUCTS = [
    # ── Subscriptions ─────────────────────────────────────────────────────────
    {
        "name": "Scout",
        "description": "Entry-level mineral intelligence subscription — basic scans + community reports",
        "type": "recurring",
        "amount": 6500,       # $65.00
        "interval": "month",
        "price_id_key": "STRIPE_PRICE_SCOUT",
    },
    {
        "name": "Explorer",
        "description": "Professional mineral intelligence subscription — NI 43-101 + JORC reports",
        "type": "recurring",
        "amount": 19900,      # $199.00
        "interval": "month",
        "price_id_key": "STRIPE_PRICE_EXPLORER",
    },
    {
        "name": "Junior Miner",
        "description": "Full-access mineral intelligence subscription — all reports + polygon scans",
        "type": "recurring",
        "amount": 49900,      # $499.00
        "interval": "month",
        "price_id_key": "STRIPE_PRICE_JUNIOR_MINER",
    },

    # ── One-time products ─────────────────────────────────────────────────────
    {
        "name": "Basic Scan",
        "description": "Single-point mineral scan — MCDA confidence + indicator breakdown",
        "type": "one_time",
        "amount": 200,        # $2.00
        "price_id_key": "STRIPE_PRICE_BASIC_SCAN",
    },
    {
        "name": "NI 43-101 Report",
        "description": "NI 43-101 compliant mineral resource estimate report",
        "type": "one_time",
        "amount": 9900,       # $99.00
        "price_id_key": "STRIPE_PRICE_NI43101",
    },
    {
        "name": "JORC Report",
        "description": "JORC-compliant mineral resource classification report",
        "type": "one_time",
        "amount": 9900,       # $99.00
        "price_id_key": "STRIPE_PRICE_JORC",
    },
    {
        "name": "Dual Standard Report",
        "description": "Combined NI 43-101 + JORC dual-standard mineral report",
        "type": "one_time",
        "amount": 15000,      # $150.00
        "price_id_key": "STRIPE_PRICE_DUAL_STANDARD",
    },
    {
        "name": "Polygon Scan Small",
        "description": "Satellite mineral scan for small polygon area (up to 10 km²)",
        "type": "one_time",
        "amount": 7900,       # $79.00
        "price_id_key": "STRIPE_PRICE_POLYGON_SMALL",
    },
    {
        "name": "Polygon Scan Medium",
        "description": "Satellite mineral scan for medium polygon area (10–100 km²)",
        "type": "one_time",
        "amount": 19900,      # $199.00
        "price_id_key": "STRIPE_PRICE_POLYGON_MEDIUM",
    },
    {
        "name": "Polygon Scan Large",
        "description": "Satellite mineral scan for large polygon area (100+ km²)",
        "type": "one_time",
        "amount": 49900,      # $499.00
        "price_id_key": "STRIPE_PRICE_POLYGON_LARGE",
    },
    {
        "name": "Ground Truth Lite",
        "description": "On-the-ground verification field campaign — lite package",
        "type": "one_time",
        "amount": 4200000,    # $42,000.00
        "price_id_key": "STRIPE_PRICE_GROUND_TRUTH_LITE",
    },
    {
        "name": "Ground Truth Standard",
        "description": "Full on-the-ground verification field campaign — standard package",
        "type": "one_time",
        "amount": 14500000,   # $145,000.00
        "price_id_key": "STRIPE_PRICE_GROUND_TRUTH_STANDARD",
    },
]


# ── Helpers ───────────────────────────────────────────────────────────────────

def _find_existing_product(name: str):
    """Return the first active Stripe product whose name matches exactly, or None."""
    for product in stripe.Product.list(limit=100, active=True).auto_paging_iter():
        if product["name"] == name:
            return product
    return None


def _find_existing_price(product_id: str, amount: int, recurring: bool, interval: str = "month"):
    """Return the first active price on a product that matches amount + billing type."""
    for price in stripe.Price.list(product=product_id, active=True, limit=100).auto_paging_iter():
        if price["unit_amount"] != amount:
            continue
        if recurring and price.get("recurring", {}).get("interval") == interval:
            return price
        if not recurring and price.get("type") == "one_time":
            return price
    return None


def _get_or_create_product(spec: dict) -> stripe.Product:
    existing = _find_existing_product(spec["name"])
    if existing:
        print(f"  [exists]  Product: {spec['name']}  (id={existing['id']})")
        return existing
    product = stripe.Product.create(
        name=spec["name"],
        description=spec["description"],
    )
    print(f"  [created] Product: {spec['name']}  (id={product['id']})")
    return product


def _get_or_create_price(product: stripe.Product, spec: dict) -> stripe.Price:
    is_recurring = spec["type"] == "recurring"
    existing = _find_existing_price(
        product["id"],
        spec["amount"],
        is_recurring,
        spec.get("interval", "month"),
    )
    if existing:
        print(f"  [exists]  Price: ${spec['amount']/100:.2f}  (id={existing['id']})")
        return existing

    price_kwargs = {
        "product": product["id"],
        "unit_amount": spec["amount"],
        "currency": "usd",
    }
    if is_recurring:
        price_kwargs["recurring"] = {"interval": spec["interval"]}

    price = stripe.Price.create(**price_kwargs)
    print(f"  [created] Price: ${spec['amount']/100:.2f}  (id={price['id']})")
    return price


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    print("=" * 60)
    print("Nova7 Stripe Product Setup")
    print("=" * 60)

    results: dict[str, str] = {}

    for spec in PRODUCTS:
        print(f"\n── {spec['name']} ({'subscription' if spec['type'] == 'recurring' else 'one-time'})")
        product = _get_or_create_product(spec)
        price   = _get_or_create_price(product, spec)
        results[spec["price_id_key"]] = price["id"]

    # ── Summary ───────────────────────────────────────────────────────────────
    print("\n" + "=" * 60)
    print("All price IDs (add these to your .env):")
    print("=" * 60)
    for key, price_id in results.items():
        print(f"{key}={price_id}")

    # Write JSON output
    output_path = os.path.join(os.path.dirname(__file__), "stripe_price_ids.json")
    with open(output_path, "w") as fh:
        json.dump(results, fh, indent=2)
    print(f"\nSaved to: {output_path}")


if __name__ == "__main__":
    main()
