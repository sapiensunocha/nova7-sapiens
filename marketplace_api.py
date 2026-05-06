import os
import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone
from flask import Flask, jsonify, request

logger = logging.getLogger("XELTIS_MARKETPLACE")

app = Flask(__name__)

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
        order_resp = supabase.table("marketplace_orders").select("listing_id,quantity").eq("id", order_id).single().execute()
        if order_resp.data:
            lid = order_resp.data["listing_id"]
            qty = order_resp.data["quantity"]
            listing = supabase.table("marketplace_listings").select("quantity").eq("id", lid).single().execute()
            if listing.data:
                new_qty = max(0, listing.data["quantity"] - qty)
                new_status = "sold" if new_qty == 0 else "active"
                supabase.table("marketplace_listings").update({"quantity": new_qty, "status": new_status}).eq("id", lid).execute()

        return jsonify({"success": True, "status": intent.status, "order_id": order_id})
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
