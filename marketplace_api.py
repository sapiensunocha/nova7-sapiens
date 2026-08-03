import os
import hashlib
import json
import logging
import requests as _http
from datetime import datetime, timedelta, timezone
from flask import Flask, jsonify, request

logger = logging.getLogger("XELTIS_MARKETPLACE")

app = Flask(__name__)

# ── Skyhol Delivery Integration ───────────────────────────────────────────────
SKYHOL_API_URL = "https://nfztdpyygfrpbjbhidxe.supabase.co/functions/v1/partner-api"
SKYHOL_API_KEY = os.environ.get("SKYHOL_API_KEY", "XLTMKT-94AFAB79-A33C-47D0-8141-90A0AC089CC6")

# ── Stripe setup (lazy import so engine loads even without stripe installed) ──
def get_stripe():
    try:
        import stripe
        stripe.api_key = os.environ.get("STRIPE_SECRET_KEY", "")
        return stripe
    except ImportError:
        logger.error("stripe package not installed — run: pip install stripe")
        return None

# ── Supabase admin client (service role) ──
def get_supabase():
    try:
        from supabase import create_client
        url  = os.environ.get("SUPABASE_URL", "https://weabfpujnqiefcoypybf.supabase.co")
        key  = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
        return create_client(url, key)
    except Exception as e:
        logger.error(f"Supabase admin client error: {e}")
        return None

# ── Blockchain helpers ────────────────────────────────────────────────────────
def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()

def create_blockchain_block(supabase, block_type: str, entity_id: str, entity_type: str, data: dict, verified_by: str = None):
    """Insert a new block into blockchain_blocks, chaining from the last block."""
    try:
        last = supabase.table("blockchain_blocks").select("block_number,block_hash").order("block_number", desc=True).limit(1).execute()
        if last.data:
            prev_block_number = last.data[0]["block_number"]
            prev_hash         = last.data[0]["block_hash"]
        else:
            prev_block_number = 0
            prev_hash         = "0" * 64  # genesis

        block_number = prev_block_number + 1
        timestamp    = datetime.now(timezone.utc).isoformat()
        raw          = f"{prev_hash}{block_type}{entity_id}{json.dumps(data, sort_keys=True)}{timestamp}"
        block_hash   = sha256_hex(raw)

        row = {
            "block_number": block_number,
            "block_hash":   block_hash,
            "prev_hash":    prev_hash,
            "block_type":   block_type,
            "entity_id":    entity_id,
            "entity_type":  entity_type,
            "data_json":    data,
            "created_at":   timestamp,
        }
        if verified_by:
            row["verified_by"] = verified_by
            row["verified_at"] = timestamp

        result = supabase.table("blockchain_blocks").insert(row).execute()
        return result.data[0] if result.data else None
    except Exception as e:
        logger.error(f"Blockchain block creation failed: {e}")
        return None

def calculate_transport_allocation(total_value: float) -> float:
    """Transport never exceeds 12% and seller always clears at least $500."""
    if total_value <= 0:
        return 0.0
    max_transport = min(total_value * 0.12, total_value - 500)
    return max(0.0, round(max_transport, 2))


def _dispatch_skyhol(order_id: str, title: str, from_address: str, to_address: str,
                     reward: float, mineral: str, quantity: float, unit: str) -> dict:
    """Post a delivery package to Skyhol's partner API. Returns {package_id, tracking_url} or {}."""
    try:
        body = {
            "title":        f"{quantity} {unit} of {mineral} — Xeltis Order #{order_id[:8]}",
            "from_address": from_address or "Seller location — to be confirmed",
            "to_address":   to_address   or "Buyer location — to be confirmed",
            "reward":       round(min(max(reward, 4.0), reward), 2),
            "description":  f"Mining commodity: {title}. Qty: {quantity} {unit}. Mineral: {mineral}. Order: {order_id}",
            "size":         "large" if quantity > 100 else "medium",
            "partner_ref":  order_id,
            "is_international": True,
            "customs_category": "Raw Minerals / Mining Commodities",
        }
        res = _http.post(
            f"{SKYHOL_API_URL}/packages",
            json=body,
            headers={"x-api-key": SKYHOL_API_KEY, "Content-Type": "application/json"},
            timeout=15,
        )
        if res.status_code == 200:
            data = res.json()
            logger.info(f"✅ Skyhol dispatch OK: {data.get('package_id')}")
            return {"package_id": data.get("package_id", ""), "tracking_url": data.get("tracking_url", "")}
        logger.warning(f"⚠️ Skyhol dispatch HTTP {res.status_code}: {res.text[:200]}")
        return {}
    except Exception as exc:
        logger.error(f"❌ Skyhol dispatch error: {exc}")
        return {}


# ── Pre-built product catalog ─────────────────────────────────────────────────
PRODUCT_CATALOG = [
    # Minerals
    {"category": "Minerals", "name": "Gold Dore Bar", "mineral_type": "Gold", "unit": "oz", "typical_price": 3300, "description": "Investment-grade gold dore bars, fire-assayed, 85–92% Au purity. LBMA-eligible after refining."},
    {"category": "Minerals", "name": "Copper Concentrate", "mineral_type": "Copper", "unit": "tonnes", "typical_price": 8200, "description": "High-grade copper concentrate, 28–35% Cu. Suitable for smelting. Certificates of analysis available."},
    {"category": "Minerals", "name": "LME Grade A Copper Cathode", "mineral_type": "Cathode", "unit": "tonnes", "typical_price": 9400, "description": "99.99% pure electrolytic copper cathode conforming to BS EN 1978:1998. LME registered brand available."},
    {"category": "Minerals", "name": "Cobalt Hydroxide", "mineral_type": "Cobalt", "unit": "tonnes", "typical_price": 26000, "description": "Battery-grade cobalt hydroxide, 38–42% Co. ICP-MS certified. Suitable for EV battery precursor."},
    {"category": "Minerals", "name": "Coltan (Tantalite-Columbite)", "mineral_type": "Coltan", "unit": "kg", "typical_price": 85, "description": "Mixed tantalite-columbite ore, 30%+ Ta₂O₅+Nb₂O₅ combined. Conflict-free certification available."},
    {"category": "Minerals", "name": "Spodumene Lithium Concentrate", "mineral_type": "Lithium", "unit": "tonnes", "typical_price": 1800, "description": "SC6 spodumene concentrate, 6% Li₂O. Battery-grade. Suitable for conversion to lithium hydroxide."},
    {"category": "Minerals", "name": "Rough Diamond Parcel", "mineral_type": "Diamond", "unit": "carats", "typical_price": 420, "description": "Rough gem-quality diamonds, 1–5ct range. KP-certified conflict-free. Graded by accredited gemologist."},
    {"category": "Minerals", "name": "Tin Concentrate", "mineral_type": "Tin", "unit": "tonnes", "typical_price": 31000, "description": "Tin concentrate, 60–72% Sn. LME-trackable. Full assay report and chain-of-custody documentation."},
    {"category": "Minerals", "name": "Iron Ore (DSO Fines)", "mineral_type": "Iron", "unit": "tonnes", "typical_price": 110, "description": "Direct Shipping Ore fines, 62–65% Fe. Low impurities. SGS-certified. FOB port pricing available."},
    {"category": "Minerals", "name": "Zinc Concentrate", "mineral_type": "Zinc", "unit": "tonnes", "typical_price": 2900, "description": "Zinc concentrate, 50–55% Zn. Penalty-free below benchmark. TC/RC negotiable. Assay split available."},
    {"category": "Minerals", "name": "Uranium Oxide (U₃O₈)", "mineral_type": "Uranium", "unit": "lbs", "typical_price": 90, "description": "Uranium oxide, nuclear-grade. IAEA safeguards documentation. NRC/export license required from buyer."},
    {"category": "Minerals", "name": "Mixed Rare Earth Carbonate", "mineral_type": "REE", "unit": "tonnes", "typical_price": 12000, "description": "Mixed rare earth carbonate, TREO 46–52%. Includes La, Ce, Nd, Pr. Suitable for separation plant feed."},
    {"category": "Minerals", "name": "Silver Grain", "mineral_type": "Other", "unit": "oz", "typical_price": 31, "description": "99.9% pure silver grain, London Good Delivery standard. Ideal for industrial buyers and investors."},
    {"category": "Minerals", "name": "Manganese Ore", "mineral_type": "Other", "unit": "tonnes", "typical_price": 340, "description": "Manganese ore, 42–48% Mn. Low Fe, Si. Suitable for ferroalloy production and steelmaking."},
    {"category": "Minerals", "name": "Nickel Sulphide Concentrate", "mineral_type": "Other", "unit": "tonnes", "typical_price": 14500, "description": "Pentlandite-rich nickel sulphide concentrate, 8–12% Ni. Battery-grade pathway available."},
    {"category": "Minerals", "name": "Bauxite Ore", "mineral_type": "Other", "unit": "tonnes", "typical_price": 55, "description": "Gibbsite bauxite, 45–50% Al₂O₃, <5% SiO₂. Suitable for alumina refinery direct feed."},
    # Equipment
    {"category": "Equipment", "name": "Portable XRF Analyser (Rental)", "mineral_type": "Other", "unit": "day", "typical_price": 380, "description": "Olympus Vanta handheld XRF for on-site elemental analysis. 2-second readings, 40+ element detection. Includes operator training."},
    {"category": "Equipment", "name": "Diamond Core Drill Rig (Rental)", "mineral_type": "Other", "unit": "day", "typical_price": 2400, "description": "Mobile diamond core drill rig, 300m depth capacity. HQ/NQ/PQ core sizes. Includes driller and helpers."},
    {"category": "Equipment", "name": "Gold Centrifugal Concentrator", "mineral_type": "Gold", "unit": "unit", "typical_price": 18500, "description": "Knelson-type centrifugal concentrator, 30 tph feed capacity. Recovers fine gold to 50 microns. CE certified."},
    {"category": "Equipment", "name": "Ball Mill (Used, 50 tpd)", "mineral_type": "Other", "unit": "unit", "typical_price": 42000, "description": "2.4m × 3.0m ball mill, overhauled 2024. 50 tpd grinding capacity. Girth gear inspected. FAT available."},
    {"category": "Equipment", "name": "Magnetic Separator (Wet LIMS)", "mineral_type": "Iron", "unit": "unit", "typical_price": 28000, "description": "Wet low-intensity magnetic separator for magnetite recovery. 100 tph capacity. Eriez-equivalent spec."},
    {"category": "Equipment", "name": "Drone Survey Package (LiDAR + Multispectral)", "mineral_type": "Other", "unit": "km²", "typical_price": 850, "description": "Full drone survey service: LiDAR DEM + multispectral imagery. Deliverables: DSM, orthomosaic, GeoTIFF, shapefile."},
    # Chemicals & Reagents
    {"category": "Chemicals", "name": "Sodium Cyanide (NaCN) Briquettes", "mineral_type": "Gold", "unit": "tonnes", "typical_price": 2800, "description": "98% purity NaCN, ISMC-certified. UN1689. ADR transport documentation included. Min order 5t."},
    {"category": "Chemicals", "name": "Lime (CaO) Quicklime for CIL", "mineral_type": "Gold", "unit": "tonnes", "typical_price": 180, "description": "High-calcium quicklime, 92% CaO. pH regulation for cyanide leach circuits. ISO 9001 supplier."},
    {"category": "Chemicals", "name": "Activated Carbon (Virgin, 2×4 mesh)", "mineral_type": "Gold", "unit": "kg", "typical_price": 4.2, "description": "Coconut shell activated carbon, 1100+ iodine number, 2×4 mesh. Carbon-in-leach and CIP circuits."},
    {"category": "Chemicals", "name": "Froth Flotation Reagent Kit", "mineral_type": "Copper", "unit": "kg", "typical_price": 12, "description": "PAX collector + MIBC frother + pH modifier kit for sulphide flotation. Technical datasheets included."},
    {"category": "Chemicals", "name": "Sulfuric Acid (H₂SO₄, 96%)", "mineral_type": "Copper", "unit": "tonnes", "typical_price": 240, "description": "96% technical-grade sulfuric acid for SX-EW copper leaching. UN1830. Min order 5t IBC."},
    # Lab Services
    {"category": "Lab Services", "name": "Gold Fire Assay (per sample)", "mineral_type": "Gold", "unit": "sample", "typical_price": 28, "description": "Gold fire assay by gravimetric finish, ±0.01 g/t LOD. Includes sample prep. 5-day turnaround. ISO 17025."},
    {"category": "Lab Services", "name": "ICP-MS Multi-Element Package (48 elements)", "mineral_type": "Other", "unit": "sample", "typical_price": 55, "description": "48-element ICP-MS scan, 4-acid digest. Li, Co, Ni, Cu, Zn, As, Mo, Ag, Sn, Sb, Ba, REE, Pb, Bi, U + more."},
    {"category": "Lab Services", "name": "XRD Mineralogy Analysis", "mineral_type": "Other", "unit": "sample", "typical_price": 120, "description": "Quantitative XRD mineralogy by Rietveld refinement. Phase ID and wt% for 10+ minerals. 7-day turnaround."},
    {"category": "Lab Services", "name": "Metallurgical Testwork (Gravity + CIL Bottle Roll)", "mineral_type": "Gold", "unit": "batch", "typical_price": 4500, "description": "Gravity recovery (Knelson) + 48h CIL bottle roll on composite sample. Full recovery curve, residue assays."},
    # Transport Services
    {"category": "Transport", "name": "Minerals Logistics (Road, Africa)", "mineral_type": "Other", "unit": "tonne", "typical_price": 85, "description": "Bonded road transport for minerals, DRC–port of Mombasa or Durban. Customs brokerage included. GPS tracked."},
    {"category": "Transport", "name": "Bulk Ore Charter (Handymax vessel)", "mineral_type": "Other", "unit": "tonne", "typical_price": 22, "description": "Spot bulk carrier charter, 20,000–35,000 DWT Handymax. West Africa–Asia or Europe. B/L and phytosanitary."},
]


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/api/marketplace/payment-intent", methods=["POST"])
def create_payment_intent():
    """
    Create a Stripe PaymentIntent with manual capture (escrow).
    Body: { listing_id, quantity, buyer_id, seller_id }
    """
    stripe = get_stripe()
    if not stripe or not stripe.api_key:
        return jsonify({"error": "Payment system not configured"}), 503

    supabase = get_supabase()
    data = request.get_json() or {}
    listing_id = data.get("listing_id")
    quantity   = float(data.get("quantity", 1))
    buyer_id   = data.get("buyer_id")
    seller_id  = data.get("seller_id")

    if not all([listing_id, buyer_id, seller_id, quantity > 0]):
        return jsonify({"error": "Missing required fields"}), 400

    try:
        # Fetch listing
        listing_resp = supabase.table("marketplace_listings").select("*").eq("id", listing_id).single().execute()
        if not listing_resp.data:
            return jsonify({"error": "Listing not found"}), 404

        listing = listing_resp.data
        if listing["status"] != "active":
            return jsonify({"error": "Listing is not active"}), 409
        if quantity > listing["quantity"]:
            return jsonify({"error": "Requested quantity exceeds available stock"}), 409

        price_per_unit = float(listing["price_per_unit"])
        total_value    = round(price_per_unit * quantity, 2)
        transport_amt  = calculate_transport_allocation(total_value)
        amount_cents   = int(total_value * 100)

        # Create PaymentIntent (manual capture = escrow)
        intent = stripe.PaymentIntent.create(
            amount=amount_cents,
            currency=listing.get("currency", "usd").lower(),
            capture_method="manual",
            metadata={
                "listing_id": listing_id,
                "buyer_id":   buyer_id,
                "seller_id":  seller_id,
                "quantity":   str(quantity),
                "mineral":    listing.get("mineral_type", ""),
            },
        )

        # Create order record
        order_data = {
            "listing_id":           listing_id,
            "buyer_id":             buyer_id,
            "seller_id":            seller_id,
            "quantity":             quantity,
            "total_price":          total_value,
            "transport_allocation": transport_amt,
            "stripe_payment_intent_id": intent.id,
            "stripe_status":        "requires_payment_method",
            "status":               "pending_payment",
        }
        order_resp = supabase.table("marketplace_orders").insert(order_data).execute()
        order      = order_resp.data[0] if order_resp.data else {}
        order_id   = order.get("id", "")

        # Smart contract
        auto_release = (datetime.now(timezone.utc) + timedelta(days=15)).isoformat()
        terms = {
            "listing_id": listing_id,
            "buyer_id":   buyer_id,
            "seller_id":  seller_id,
            "quantity":   quantity,
            "unit":       listing.get("unit"),
            "mineral":    listing.get("mineral_type"),
            "price_per_unit": price_per_unit,
            "total_value":    total_value,
            "transport":      transport_amt,
            "auto_release":   auto_release,
        }
        terms_hash = sha256_hex(json.dumps(terms, sort_keys=True))

        supabase.table("marketplace_contracts").insert({
            "order_id":           order_id,
            "buyer_id":           buyer_id,
            "seller_id":          seller_id,
            "mineral_type":       listing.get("mineral_type"),
            "quantity":           quantity,
            "unit":               listing.get("unit"),
            "price_per_unit":     price_per_unit,
            "total_value":        total_value,
            "transport_allocation": transport_amt,
            "escrow_amount":      total_value,
            "terms_hash":         terms_hash,
            "status":             "pending",
            "auto_release_at":    auto_release,
        }).execute()

        # First blockchain block
        if supabase and order_id:
            create_blockchain_block(
                supabase, "ORDER_CREATED", order_id, "order",
                {"order_id": order_id, "listing_id": listing_id,
                 "total_value": total_value, "mineral": listing.get("mineral_type"),
                 "quantity": quantity, "transport_allocation": transport_amt}
            )

        return jsonify({
            "client_secret":       intent.client_secret,
            "payment_intent_id":   intent.id,
            "order_id":            order_id,
            "total_price":         total_value,
            "transport_allocation":transport_amt,
            "terms_hash":          terms_hash,
            "auto_release_at":     auto_release,
        })

    except Exception as e:
        logger.error(f"Payment intent error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/confirm-payment", methods=["POST"])
def confirm_payment():
    """Called after Stripe payment confirmed on client. Captures the PaymentIntent."""
    stripe   = get_stripe()
    supabase = get_supabase()
    data = request.get_json() or {}
    payment_intent_id = data.get("payment_intent_id")
    order_id          = data.get("order_id")

    if not payment_intent_id or not order_id:
        return jsonify({"error": "Missing payment_intent_id or order_id"}), 400

    try:
        # Capture (escrow → held)
        intent = stripe.PaymentIntent.capture(payment_intent_id)

        supabase.table("marketplace_orders").update({
            "stripe_status": intent.status,
            "status":        "escrowed",
        }).eq("id", order_id).execute()

        supabase.table("marketplace_contracts").update({"status": "active"}).eq("order_id", order_id).execute()

        create_blockchain_block(
            supabase, "PAYMENT_ESCROWED", order_id, "order",
            {"payment_intent_id": payment_intent_id, "status": intent.status, "order_id": order_id}
        )

        # Reduce listing quantity
        order_resp = supabase.table("marketplace_orders").select("listing_id,quantity,total_price,transport_allocation,buyer_location,seller_location,marketplace_listings(title,mineral_type,unit)").eq("id", order_id).single().execute()
        skyhol_result = {}
        if order_resp.data:
            o2     = order_resp.data
            lid    = o2["listing_id"]
            qty    = o2["quantity"]
            listing_info = o2.get("marketplace_listings") or {}
            cur_listing = supabase.table("marketplace_listings").select("quantity").eq("id", lid).single().execute()
            if cur_listing.data:
                new_qty = max(0, cur_listing.data["quantity"] - qty)
                new_status = "sold" if new_qty == 0 else "active"
                supabase.table("marketplace_listings").update({"quantity": new_qty, "status": new_status}).eq("id", lid).execute()

            # Auto-dispatch delivery to Skyhol
            reward = calculate_transport_allocation(float(o2.get("total_price", 0)))
            skyhol_result = _dispatch_skyhol(
                order_id=order_id,
                title=listing_info.get("title", "Mining Commodity"),
                from_address=o2.get("seller_location") or "Seller — TBC",
                to_address=o2.get("buyer_location")   or "Buyer — TBC",
                reward=max(reward, 4.0),
                mineral=listing_info.get("mineral_type", "Mineral"),
                quantity=qty,
                unit=listing_info.get("unit", "unit"),
            )
            if skyhol_result.get("package_id"):
                supabase.table("marketplace_orders").update({
                    "skyhol_package_id":   skyhol_result["package_id"],
                    "skyhol_tracking_url": skyhol_result["tracking_url"],
                }).eq("id", order_id).execute()
                create_blockchain_block(
                    supabase, "DELIVERY_DISPATCHED", order_id, "order",
                    {"provider": "Skyhol", "package_id": skyhol_result["package_id"],
                     "tracking_url": skyhol_result["tracking_url"], "order_id": order_id}
                )

        return jsonify({
            "success": True,
            "status": intent.status,
            "order_id": order_id,
            "skyhol_dispatched": bool(skyhol_result.get("package_id")),
            "skyhol_tracking_url": skyhol_result.get("tracking_url", ""),
        })
    except Exception as e:
        logger.error(f"Confirm payment error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/assign-delivery", methods=["POST"])
def assign_delivery():
    """Accept a delivery bid and assign the provider."""
    supabase = get_supabase()
    data = request.get_json() or {}
    order_id    = data.get("order_id")
    bid_id      = data.get("bid_id")
    provider_id = data.get("provider_id")
    price       = data.get("price", 0)

    try:
        supabase.table("marketplace_orders").update({
            "delivery_provider_id": provider_id,
            "status":               "delivery_assigned",
        }).eq("id", order_id).execute()

        supabase.table("delivery_bids").update({"status": "accepted"}).eq("id", bid_id).execute()
        supabase.table("delivery_bids").update({"status": "rejected"}).eq("order_id", order_id).neq("id", bid_id).execute()

        create_blockchain_block(
            supabase, "DELIVERY_BID_ACCEPTED", order_id, "order",
            {"bid_id": bid_id, "provider_id": provider_id, "price": price, "order_id": order_id}
        )
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/checkpoint", methods=["POST"])
def add_checkpoint():
    """Delivery provider adds a checkpoint (location + notes)."""
    supabase = get_supabase()
    data = request.get_json() or {}
    order_id = data.get("order_id")
    payload  = {
        "order_id":    order_id,
        "lat":         data.get("lat"),
        "lng":         data.get("lng"),
        "location":    data.get("location_name"),
        "notes":       data.get("notes"),
        "provider_id": data.get("provider_id"),
        "timestamp":   datetime.now(timezone.utc).isoformat(),
    }

    # First checkpoint → mark in_transit
    order = supabase.table("marketplace_orders").select("status").eq("id", order_id).single().execute()
    if order.data and order.data["status"] == "delivery_assigned":
        supabase.table("marketplace_orders").update({"status": "in_transit"}).eq("id", order_id).execute()
        create_blockchain_block(supabase, "DELIVERY_PICKUP", order_id, "order", payload)
    else:
        create_blockchain_block(supabase, "DELIVERY_CHECKPOINT", order_id, "order", payload)

    return jsonify({"success": True})


@app.route("/api/marketplace/confirm-delivery", methods=["POST"])
def confirm_delivery():
    """Buyer confirms receipt → triggers fund release after grace period."""
    supabase = get_supabase()
    data = request.get_json() or {}
    order_id     = data.get("order_id")
    confirmed_by = data.get("confirmed_by")

    try:
        supabase.table("marketplace_orders").update({"status": "delivered"}).eq("id", order_id).execute()
        create_blockchain_block(
            supabase, "DELIVERY_COMPLETE", order_id, "order",
            {"confirmed_by": confirmed_by, "order_id": order_id,
             "timestamp": datetime.now(timezone.utc).isoformat()}
        )
        # Auto-release timer already set in smart_contract.auto_release_at (15 days)
        # In production: queue a Celery task or Cloud Scheduler job to call release-funds after 15 days
        return jsonify({"success": True, "message": "Funds will release in 15 days unless disputed"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/release-funds", methods=["POST"])
def release_funds():
    """Release escrowed funds to seller (called by auto-release job or manually after 15 days)."""
    stripe   = get_stripe()
    supabase = get_supabase()
    data = request.get_json() or {}
    order_id = data.get("order_id")

    try:
        order = supabase.table("marketplace_orders").select("*").eq("id", order_id).single().execute()
        if not order.data:
            return jsonify({"error": "Order not found"}), 404

        o = order.data
        if o["status"] not in ("delivered", "escrowed"):
            return jsonify({"error": f"Cannot release funds for order in status {o['status']}"}), 409

        # In full Stripe Connect implementation: stripe.Transfer.create(amount=..., destination=seller_stripe_account_id)
        # For now: mark as completed and create the blockchain event
        supabase.table("marketplace_orders").update({
            "status":       "completed",
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }).eq("id", order_id).execute()

        supabase.table("marketplace_contracts").update({"status": "completed"}).eq("order_id", order_id).execute()

        # Update seller stats
        supabase.table("user_profiles_extended").update(
            supabase.rpc("increment_sales", {"uid": o["seller_id"]})
        ) if False else None  # RPC call placeholder

        create_blockchain_block(
            supabase, "FUNDS_RELEASED", order_id, "order",
            {"order_id": order_id, "seller_id": o["seller_id"],
             "amount": o["total_price"], "transport": o["transport_allocation"]}
        )

        return jsonify({"success": True, "amount_released": o["total_price"]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/dispute", methods=["POST"])
def raise_dispute():
    """Buyer or seller raises a dispute."""
    supabase = get_supabase()
    data = request.get_json() or {}
    order_id   = data.get("order_id")
    reason     = data.get("reason", "")
    raised_by  = data.get("raised_by")

    try:
        supabase.table("marketplace_orders").update({"status": "disputed"}).eq("id", order_id).execute()
        supabase.table("marketplace_contracts").update({
            "status":            "disputed",
            "dispute_reason":    reason,
            "dispute_raised_at": datetime.now(timezone.utc).isoformat(),
        }).eq("order_id", order_id).execute()

        create_blockchain_block(
            supabase, "COMPLIANCE_CHECK", order_id, "order",
            {"event": "DISPUTE_RAISED", "raised_by": raised_by, "reason": reason, "order_id": order_id}
        )
        return jsonify({"success": True, "message": "Dispute filed. Xeltis team will review within 48h."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/bid", methods=["POST"])
def submit_delivery_bid():
    """Delivery provider submits a bid for an order."""
    supabase = get_supabase()
    data = request.get_json() or {}
    try:
        bid = supabase.table("delivery_bids").insert({
            "order_id":          data.get("order_id"),
            "bidder_id":         data.get("bidder_id"),
            "proposed_price":    data.get("proposed_price"),
            "estimated_days":    data.get("estimated_days"),
            "route_description": data.get("route_description", ""),
            "status":            "pending",
        }).execute()
        return jsonify({"success": True, "bid": bid.data[0] if bid.data else {}})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/transport-estimate", methods=["POST"])
def transport_estimate():
    """Calculate maximum transport allocation for a given order value."""
    data        = request.get_json() or {}
    total_value = float(data.get("total_value", 0))
    allocation  = calculate_transport_allocation(total_value)
    return jsonify({
        "total_value":           total_value,
        "transport_allocation":  allocation,
        "seller_minimum_net":    round(total_value - allocation, 2),
        "allocation_pct":        round((allocation / total_value * 100) if total_value > 0 else 0, 1),
    })


@app.route("/api/marketplace/validate-project-stage", methods=["POST"])
def validate_project_stage():
    """Superuser validates a mining project stage — creates blockchain block."""
    supabase = get_supabase()
    data = request.get_json() or {}
    stage_id     = data.get("stage_id")
    project_id   = data.get("project_id")
    validator_id = data.get("validator_id")
    stage_data   = data.get("stage_data", {})
    action       = data.get("action", "validate")  # validate or reject
    notes        = data.get("notes", "")

    try:
        now = datetime.now(timezone.utc).isoformat()
        new_status = "validated" if action == "validate" else "rejected"

        block = create_blockchain_block(
            supabase, "PROJECT_STAGE", stage_id, "stage",
            {"stage_id": stage_id, "project_id": project_id,
             "action": action, "validator": validator_id, "notes": notes, **stage_data}
        )

        supabase.table("project_stages").update({
            "status":           new_status,
            "validated_by":     validator_id,
            "validated_at":     now,
            "data_json":        stage_data,
            "blockchain_block_id": block["id"] if block else None,
        }).eq("id", stage_id).execute()

        # If validated, unlock next stage
        if action == "validate":
            stage_resp = supabase.table("project_stages").select("stage_number").eq("id", stage_id).single().execute()
            if stage_resp.data:
                next_num = stage_resp.data["stage_number"] + 1
                supabase.table("project_stages").update({"status": "in_progress"}).eq("project_id", project_id).eq("stage_number", next_num).execute()
                supabase.table("mining_projects").update({"current_stage": next_num}).eq("id", project_id).execute()

        if action == "validate" and stage_resp.data and stage_resp.data["stage_number"] == 14:
            create_blockchain_block(
                supabase, "CERTIFICATE_ISSUED", project_id, "project",
                {"project_id": project_id, "stage": "COMMERCIAL_SALE",
                 "certified_by": validator_id, "timestamp": now}
            )
            supabase.table("mining_projects").update({"status": "completed"}).eq("id", project_id).execute()

        return jsonify({"success": True, "block_hash": block["block_hash"] if block else None})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/blockchain/<entity_id>", methods=["GET"])
def get_blockchain(entity_id):
    """Return all blockchain blocks for an entity (order or project)."""
    supabase = get_supabase()
    try:
        blocks = supabase.table("blockchain_blocks").select("*").eq("entity_id", entity_id).order("block_number").execute()
        return jsonify({"blocks": blocks.data or [], "count": len(blocks.data or [])})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/verify-chain/<entity_id>", methods=["GET"])
def verify_chain(entity_id):
    """Re-hash every block and verify the chain integrity."""
    supabase = get_supabase()
    try:
        blocks = supabase.table("blockchain_blocks").select("*").eq("entity_id", entity_id).order("block_number").execute()
        chain  = blocks.data or []
        if not chain:
            return jsonify({"valid": True, "blocks": 0, "message": "No blocks found"})

        for i, block in enumerate(chain):
            raw = f"{block['prev_hash']}{block['block_type']}{block['entity_id']}{json.dumps(block['data_json'], sort_keys=True)}{block['created_at']}"
            expected = sha256_hex(raw)
            if expected != block["block_hash"]:
                return jsonify({"valid": False, "broken_at_block": block["block_number"],
                                "message": f"Hash mismatch at block #{block['block_number']}"})
            if i > 0 and block["prev_hash"] != chain[i-1]["block_hash"]:
                return jsonify({"valid": False, "broken_at_block": block["block_number"],
                                "message": f"Chain break at block #{block['block_number']}"})

        return jsonify({"valid": True, "blocks": len(chain),
                        "latest_hash": chain[-1]["block_hash"][:16] + "...",
                        "message": "Chain integrity verified ✓"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/skyhol-tracking/<order_id>", methods=["GET"])
def skyhol_tracking(order_id):
    """Proxy Skyhol live tracking data for an order."""
    supabase = get_supabase()
    try:
        order = supabase.table("marketplace_orders").select("skyhol_package_id,skyhol_tracking_url,status").eq("id", order_id).single().execute()
        if not order.data or not order.data.get("skyhol_package_id"):
            return jsonify({"dispatched": False, "message": "No Skyhol delivery linked to this order"})

        pkg_id = order.data["skyhol_package_id"]
        res = _http.get(
            f"{SKYHOL_API_URL}/package/{pkg_id}/track",
            headers={"x-api-key": SKYHOL_API_KEY},
            timeout=10,
        )
        if res.status_code == 200:
            tracking = res.json()
            return jsonify({
                "dispatched":    True,
                "tracking_url":  order.data.get("skyhol_tracking_url", ""),
                "package_id":    pkg_id,
                "skyhol_status": tracking.get("status"),
                "carrier":       tracking.get("carrier"),
                "checkpoints":   tracking.get("checkpoints", []),
                "delivery":      tracking.get("delivery", {}),
            })
        return jsonify({"dispatched": True, "tracking_url": order.data.get("skyhol_tracking_url", ""), "package_id": pkg_id, "skyhol_status": "pending"})
    except Exception as exc:
        logger.error(f"Skyhol tracking error: {exc}")
        return jsonify({"dispatched": False, "error": str(exc)}), 500


@app.route("/api/marketplace/catalog", methods=["GET"])
def get_catalog():
    """Return pre-built product catalog grouped by category."""
    category = request.args.get("category")
    if category:
        filtered = [p for p in PRODUCT_CATALOG if p["category"].lower() == category.lower()]
    else:
        filtered = PRODUCT_CATALOG

    by_category = {}
    for p in filtered:
        by_category.setdefault(p["category"], []).append(p)

    return jsonify({
        "catalog":    filtered,
        "categories": list(by_category.keys()),
        "by_category": by_category,
        "total":      len(filtered),
    })


@app.route("/api/marketplace/stripe-webhook", methods=["POST"])
def stripe_webhook():
    """Stripe webhook endpoint for async payment events."""
    stripe = get_stripe()
    payload   = request.data
    sig_header = request.headers.get("Stripe-Signature", "")
    webhook_secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "")

    try:
        if webhook_secret:
            event = stripe.Webhook.construct_event(payload, sig_header, webhook_secret)
        else:
            event = stripe.Event.construct_from(json.loads(payload), stripe.api_key)

        if event["type"] == "payment_intent.succeeded":
            pi = event["data"]["object"]
            order_id = pi["metadata"].get("listing_id")  # use to look up order
            logger.info(f"PaymentIntent succeeded: {pi['id']}")

        elif event["type"] == "payment_intent.payment_failed":
            pi = event["data"]["object"]
            logger.warning(f"PaymentIntent failed: {pi['id']}")

        return jsonify({"received": True})
    except Exception as e:
        logger.error(f"Webhook error: {e}")
        return jsonify({"error": str(e)}), 400
