"""
deals_api.py — Commodity Deals Engine (Flask Blueprint)
Full pipeline: RFQ → Quote → Deal → IFB Escrow → Skyhol → Tracking → Release

Register in marketplace_api.py:
    from deals_api import deals_bp
    app.register_blueprint(deals_bp)
"""
import os
import logging
import requests
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request

logger = logging.getLogger("XELTIS_DEALS")

deals_bp = Blueprint("deals", __name__)

# ── External service credentials ──────────────────────────────────────────────
SUPABASE_URL  = os.environ.get("SUPABASE_URL", "")
SUPABASE_KEY  = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
IFB_API_URL   = os.environ.get("IFB_API_URL", "https://ifb-intelligence-core-382117221028.us-central1.run.app")
IFB_API_KEY   = os.environ.get("IFB_API_KEY", "USXM1AAQGFXZDRXNJHX2FRKBYT6UBURR25")
SKYHOL_URL    = os.environ.get("SKYHOL_API_URL", "https://nfztdpyygfrpbjbhidxe.supabase.co/functions/v1/partner-api")
SKYHOL_KEY    = os.environ.get("SKYHOL_API_KEY", "XLTMKT-94AFAB79-A33C-47D0-8141-90A0AC089CC6")

# Platform escrow merchant ID in IFB
IFB_ESCROW_MERCHANT = "XELTIS_MARKETPLACE_ESCROW"

ADMIN_EMAILS = {"michael@worlddisastercenter.org", "development@worlddisastercenter.org"}


# ── Supabase helpers ─────────────────────────────────────────────────────────

def _sb_headers():
    return {
        "apikey":        SUPABASE_KEY,
        "Authorization": f"Bearer {SUPABASE_KEY}",
        "Content-Type":  "application/json",
        "Prefer":        "return=representation",
    }

def _sb_get(table: str, params: dict = None):
    r = requests.get(f"{SUPABASE_URL}/rest/v1/{table}", headers=_sb_headers(), params=params, timeout=10)
    r.raise_for_status()
    return r.json()

def _sb_post(table: str, payload: dict):
    r = requests.post(f"{SUPABASE_URL}/rest/v1/{table}", headers=_sb_headers(), json=payload, timeout=10)
    r.raise_for_status()
    return r.json()

def _sb_patch(table: str, row_filter: str, payload: dict):
    url = f"{SUPABASE_URL}/rest/v1/{table}?{row_filter}"
    r = requests.patch(url, headers=_sb_headers(), json=payload, timeout=10)
    r.raise_for_status()
    return r.json()

def _sb_rpc(fn: str, payload: dict):
    r = requests.post(f"{SUPABASE_URL}/rest/v1/rpc/{fn}", headers=_sb_headers(), json=payload, timeout=10)
    r.raise_for_status()
    return r.json()


# ── Notification helper ───────────────────────────────────────────────────────

def _notify(user_id: str, type_: str, title: str, message: str, deal_id=None, rfq_id=None):
    try:
        row = {"user_id": user_id, "type": type_, "title": title, "message": message}
        if deal_id: row["deal_id"] = deal_id
        if rfq_id:  row["rfq_id"]  = rfq_id
        _sb_post("deal_notifications", row)
    except Exception as e:
        logger.warning(f"Notification failed: {e}")


# ── IFB Payment helpers ───────────────────────────────────────────────────────

def _ifb_create_intent(amount: float) -> dict:
    """Create an IFB payment intent for escrow. Buyer pays this intent."""
    r = requests.post(
        f"{IFB_API_URL}/api/network/create-intent",
        json={"merchantId": IFB_ESCROW_MERCHANT, "amount": amount},
        headers={"x-api-key": IFB_API_KEY},
        timeout=15,
    )
    r.raise_for_status()
    return r.json()

def _ifb_release_to_seller(seller_network_id: str, amount: float) -> dict:
    """Transfer escrowed funds to supplier's IFB account."""
    intent = _ifb_create_intent(amount)
    intent_id = intent["intentId"]
    r = requests.post(
        f"{IFB_API_URL}/api/network/process-payment",
        json={"intentId": intent_id, "userNetworkId": seller_network_id},
        headers={"x-api-key": IFB_API_KEY},
        timeout=15,
    )
    r.raise_for_status()
    return r.json()


# ── Skyhol dispatch ───────────────────────────────────────────────────────────

def _skyhol_dispatch(deal: dict) -> dict:
    payload = {
        "action":        "dispatch_order",
        "partner_key":   SKYHOL_KEY,
        "order_id":      f"DEAL-{deal['id'][:8]}",
        "reference_id":  deal["id"],
        "item_type":     "commodity_bulk",
        "mineral":       deal["mineral_type"],
        "quantity":      deal["quantity"],
        "unit":          deal["unit"],
        "pickup":        deal.get("port_of_loading", ""),
        "destination":   deal.get("destination_port", ""),
        "incoterms":     deal.get("incoterms", "CIF"),
        "buyer_id":      deal["buyer_id"],
        "supplier_id":   deal["supplier_id"],
        "metadata":      {"deal_id": deal["id"]},
    }
    r = requests.post(SKYHOL_URL, json=payload, headers={"x-api-key": SKYHOL_KEY}, timeout=20)
    return r.json()


# ══════════════════════════════════════════════════════════════════════════════
# RFQ ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@deals_bp.route("/api/deals/rfq", methods=["POST"])
def submit_rfq():
    """Buyer submits a Request for Quote."""
    body = request.json or {}
    required = ("buyer_id", "mineral_type", "quantity", "unit")
    if not all(body.get(k) for k in required):
        return jsonify({"error": f"Required: {required}"}), 400

    rfq = _sb_post("commodity_rfqs", {
        "buyer_id":              body["buyer_id"],
        "mineral_type":          body["mineral_type"],
        "quantity":              float(body["quantity"]),
        "unit":                  body["unit"],
        "purity_min":            body.get("purity_min"),
        "destination_country":   body.get("destination_country"),
        "destination_port":      body.get("destination_port"),
        "incoterms_preference":  body.get("incoterms_preference"),
        "budget_max_per_unit":   float(body["budget_max_per_unit"]) if body.get("budget_max_per_unit") else None,
        "description":           body.get("description"),
        "routing_notes":         body.get("routing_notes"),
    })

    rfq_row = rfq[0] if isinstance(rfq, list) else rfq
    rfq_id  = rfq_row.get("id")

    # Notify all sellers (send a general notification — real system would filter by mineral expertise)
    try:
        sellers = _sb_get("user_profiles_extended", {"is_seller": "eq.true", "select": "id"})
        for s in (sellers or []):
            _notify(
                s["id"], "rfq_posted",
                f"New RFQ: {body['mineral_type']} {body['quantity']} {body['unit']}",
                f"A buyer needs {body['quantity']} {body['unit']} of {body['mineral_type']}. Check RFQs.",
                rfq_id=rfq_id
            )
    except Exception as e:
        logger.warning(f"Seller notify error: {e}")

    return jsonify({"rfq": rfq_row, "ok": True}), 201


@deals_bp.route("/api/deals/rfqs/open", methods=["GET"])
def list_open_rfqs():
    """Suppliers see all open RFQs. Optional ?mineral=Sulfur filter."""
    mineral = request.args.get("mineral")
    params  = {"status": "eq.open", "order": "created_at.desc"}
    if mineral:
        params["mineral_type"] = f"eq.{mineral}"
    rfqs = _sb_get("commodity_rfqs", params)
    return jsonify({"rfqs": rfqs, "count": len(rfqs)})


@deals_bp.route("/api/deals/rfqs/mine", methods=["GET"])
def my_rfqs():
    """Buyer sees their own RFQs with quote counts."""
    buyer_id = request.args.get("buyer_id")
    if not buyer_id:
        return jsonify({"error": "buyer_id required"}), 400
    rfqs = _sb_get("commodity_rfqs", {"buyer_id": f"eq.{buyer_id}", "order": "created_at.desc"})
    for rfq in (rfqs or []):
        try:
            quotes = _sb_get("rfq_quotes", {"rfq_id": f"eq.{rfq['id']}", "select": "id,status"})
            rfq["quote_count"]    = len(quotes)
            rfq["pending_quotes"] = sum(1 for q in quotes if q["status"] == "pending")
        except Exception:
            rfq["quote_count"] = 0
    return jsonify({"rfqs": rfqs})


@deals_bp.route("/api/deals/rfq/<rfq_id>", methods=["GET"])
def get_rfq(rfq_id):
    """Get RFQ with all quotes."""
    rfqs = _sb_get("commodity_rfqs", {"id": f"eq.{rfq_id}"})
    if not rfqs:
        return jsonify({"error": "RFQ not found"}), 404
    rfq = rfqs[0]
    rfq["quotes"] = _sb_get("rfq_quotes", {"rfq_id": f"eq.{rfq_id}", "order": "price_per_unit.asc"})
    return jsonify({"rfq": rfq})


# ══════════════════════════════════════════════════════════════════════════════
# QUOTE ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@deals_bp.route("/api/deals/rfq/<rfq_id>/quote", methods=["POST"])
def submit_quote(rfq_id):
    """Supplier submits a quote for an RFQ."""
    body = request.json or {}
    required = ("supplier_id", "price_per_unit", "total_price")
    if not all(body.get(k) for k in required):
        return jsonify({"error": f"Required: {required}"}), 400

    # Verify RFQ exists and is open
    rfqs = _sb_get("commodity_rfqs", {"id": f"eq.{rfq_id}", "status": "eq.open"})
    if not rfqs:
        return jsonify({"error": "RFQ not found or not open"}), 404
    rfq = rfqs[0]

    quote = _sb_post("rfq_quotes", {
        "rfq_id":              rfq_id,
        "supplier_id":         body["supplier_id"],
        "price_per_unit":      float(body["price_per_unit"]),
        "total_price":         float(body["total_price"]),
        "currency":            body.get("currency", "USD"),
        "lead_time_days":      body.get("lead_time_days"),
        "port_of_loading":     body.get("port_of_loading"),
        "incoterms":           body.get("incoterms"),
        "purity_guaranteed":   body.get("purity_guaranteed"),
        "inspection_provider": body.get("inspection_provider"),
        "certificate_of_analysis": body.get("certificate_of_analysis", False),
        "war_zone_safe_route": body.get("war_zone_safe_route", False),
        "route_description":   body.get("route_description"),
        "notes":               body.get("notes"),
    })
    quote_row = quote[0] if isinstance(quote, list) else quote

    # Mark RFQ as 'quoted'
    _sb_patch("commodity_rfqs", f"id=eq.{rfq_id}", {"status": "quoted"})

    # Notify buyer
    _notify(
        rfq["buyer_id"], "quote_received",
        f"New quote for your {rfq['mineral_type']} RFQ",
        f"A supplier quoted ${float(body['price_per_unit']):,.2f}/{rfq['unit']} — {body.get('lead_time_days', '?')} days lead time.",
        rfq_id=rfq_id,
    )

    return jsonify({"quote": quote_row, "ok": True}), 201


@deals_bp.route("/api/deals/rfq/<rfq_id>/accept/<quote_id>", methods=["POST"])
def accept_quote(rfq_id, quote_id):
    """Buyer accepts a quote → creates a commodity deal."""
    body     = request.json or {}
    buyer_id = body.get("buyer_id")
    if not buyer_id:
        return jsonify({"error": "buyer_id required"}), 400

    rfqs   = _sb_get("commodity_rfqs", {"id": f"eq.{rfq_id}"})
    quotes = _sb_get("rfq_quotes",     {"id": f"eq.{quote_id}", "rfq_id": f"eq.{rfq_id}"})
    if not rfqs or not quotes:
        return jsonify({"error": "RFQ or quote not found"}), 404

    rfq   = rfqs[0]
    quote = quotes[0]

    # Create the deal
    deal = _sb_post("commodity_deals", {
        "rfq_id":           rfq_id,
        "quote_id":         quote_id,
        "buyer_id":         buyer_id,
        "supplier_id":      quote["supplier_id"],
        "mineral_type":     rfq["mineral_type"],
        "quantity":         rfq["quantity"],
        "unit":             rfq["unit"],
        "total_price":      quote["total_price"],
        "currency":         quote.get("currency", "USD"),
        "incoterms":        quote.get("incoterms"),
        "port_of_loading":  quote.get("port_of_loading"),
        "destination_port": rfq.get("destination_port"),
        "status":           "pending_payment",
    })
    deal_row = deal[0] if isinstance(deal, list) else deal
    deal_id  = deal_row.get("id")

    # Update statuses
    _sb_patch("commodity_rfqs",  f"id=eq.{rfq_id}",   {"status": "accepted"})
    _sb_patch("rfq_quotes",      f"id=eq.{quote_id}",  {"status": "accepted"})
    _sb_patch("rfq_quotes",      f"rfq_id=eq.{rfq_id}&id=neq.{quote_id}", {"status": "rejected"})

    # Notify supplier
    _notify(
        quote["supplier_id"], "deal_accepted",
        f"Your quote was accepted! Deal #{deal_id[:8]}",
        f"The buyer accepted your quote of ${quote['total_price']:,.0f} for {rfq['quantity']} {rfq['unit']} of {rfq['mineral_type']}.",
        deal_id=deal_id, rfq_id=rfq_id,
    )

    return jsonify({"deal": deal_row, "ok": True}), 201


# ══════════════════════════════════════════════════════════════════════════════
# PAYMENT ENDPOINTS (IFB/DEUS)
# ══════════════════════════════════════════════════════════════════════════════

@deals_bp.route("/api/deals/<deal_id>/initiate-payment", methods=["POST"])
def initiate_payment(deal_id):
    """
    Creates an IFB payment intent for the deal amount.
    Returns intentId to the frontend — buyer then completes payment in DEUS app.
    """
    body = request.json or {}
    deals = _sb_get("commodity_deals", {"id": f"eq.{deal_id}"})
    if not deals:
        return jsonify({"error": "Deal not found"}), 404
    deal = deals[0]

    if deal["status"] != "pending_payment":
        return jsonify({"error": f"Deal is already {deal['status']}"}), 400

    payment_method = body.get("payment_method", "deus_ifb")

    if payment_method == "deus_ifb":
        try:
            intent = _ifb_create_intent(float(deal["total_price"]))
            intent_id = intent.get("intentId") or intent.get("intent_id")

            _sb_patch("commodity_deals", f"id=eq.{deal_id}", {
                "payment_method":       "deus_ifb",
                "ifb_intent_id":        intent_id,
                "ifb_buyer_network_id": body.get("buyer_network_id"),
                "status":               "payment_processing",
                "escrow_amount":        float(deal["total_price"]),
            })

            return jsonify({
                "ok":             True,
                "payment_method": "deus_ifb",
                "intent_id":      intent_id,
                "amount":         deal["total_price"],
                "currency":       deal["currency"],
                "ifb_pay_url":    f"https://app.infinitefuturebank.org/pay?intent={intent_id}",
                "instruction":    "Open your DEUS app and confirm payment using the intent ID or scan the QR code.",
            })
        except Exception as e:
            logger.error(f"IFB intent creation failed: {e}")
            return jsonify({"error": f"IFB payment init failed: {e}"}), 502

    return jsonify({"error": "Unsupported payment method"}), 400


@deals_bp.route("/api/deals/<deal_id>/confirm-payment", methods=["POST"])
def confirm_payment(deal_id):
    """
    Called after buyer confirms payment in DEUS.
    Marks deal as escrowed and notifies supplier to prepare shipment.
    """
    body = request.json or {}
    deals = _sb_get("commodity_deals", {"id": f"eq.{deal_id}"})
    if not deals:
        return jsonify({"error": "Deal not found"}), 404
    deal = deals[0]

    _sb_patch("commodity_deals", f"id=eq.{deal_id}", {
        "status":                "escrowed",
        "payment_confirmed_at":  datetime.now(timezone.utc).isoformat(),
        "ifb_buyer_network_id":  body.get("buyer_network_id", deal.get("ifb_buyer_network_id")),
    })

    # Notify supplier to prepare shipment
    _notify(
        deal["supplier_id"], "payment_confirmed",
        f"Payment confirmed — prepare shipment #{deal_id[:8]}",
        f"${float(deal['total_price']):,.0f} is in escrow. Please prepare the shipment of "
        f"{deal['quantity']} {deal['unit']} of {deal['mineral_type']} for dispatch.",
        deal_id=deal_id,
    )

    # Notify admin
    for admin_email in ADMIN_EMAILS:
        logger.info(f"[ADMIN ALERT] Deal {deal_id[:8]} escrowed — ${deal['total_price']:,.0f}")

    return jsonify({"ok": True, "status": "escrowed", "message": "Payment confirmed. Funds held in escrow."})


# ══════════════════════════════════════════════════════════════════════════════
# LOGISTICS / SKYHOL ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@deals_bp.route("/api/deals/<deal_id>/dispatch", methods=["POST"])
def dispatch_deal(deal_id):
    """Supplier marks shipment ready → dispatch via Skyhol."""
    body = request.json or {}
    deals = _sb_get("commodity_deals", {"id": f"eq.{deal_id}"})
    if not deals:
        return jsonify({"error": "Deal not found"}), 404
    deal = deals[0]

    if deal["status"] not in ("escrowed", "supplier_preparing"):
        return jsonify({"error": f"Cannot dispatch from status: {deal['status']}"}), 400

    try:
        skyhol_res = _skyhol_dispatch(deal)
        skyhol_order_id  = skyhol_res.get("order_id") or skyhol_res.get("id") or f"SKY-{deal_id[:8]}"
        skyhol_track_url = skyhol_res.get("tracking_url") or f"https://skyhol.com/track/{skyhol_order_id}"
        est_days         = body.get("estimated_days", 21)
        from datetime import date, timedelta
        est_delivery = (date.today() + timedelta(days=est_days)).isoformat()

        _sb_patch("commodity_deals", f"id=eq.{deal_id}", {
            "status":                  "dispatched",
            "skyhol_order_id":         skyhol_order_id,
            "skyhol_tracking_url":     skyhol_track_url,
            "estimated_delivery_date": est_delivery,
        })

        # Log first tracking event
        _sb_post("deal_tracking_events", {
            "deal_id":       deal_id,
            "event_type":    "dispatched",
            "location_name": deal.get("port_of_loading", "Origin Port"),
            "vessel_name":   body.get("vessel_name"),
            "notes":         f"Shipment dispatched via Skyhol. Estimated delivery: {est_delivery}",
            "recorded_by":   body.get("supplier_id") or deal["supplier_id"],
        })

        # Notify buyer
        _notify(
            deal["buyer_id"], "dispatched",
            f"Your {deal['mineral_type']} shipment is on the way!",
            f"{deal['quantity']} {deal['unit']} of {deal['mineral_type']} dispatched. Est. delivery: {est_delivery}. Track: {skyhol_track_url}",
            deal_id=deal_id,
        )

        return jsonify({
            "ok":             True,
            "status":         "dispatched",
            "skyhol_order_id": skyhol_order_id,
            "tracking_url":   skyhol_track_url,
            "est_delivery":   est_delivery,
        })

    except Exception as e:
        logger.error(f"Skyhol dispatch error: {e}")
        # Still mark as supplier_preparing so flow can continue
        _sb_patch("commodity_deals", f"id=eq.{deal_id}", {"status": "supplier_preparing"})
        return jsonify({"error": str(e), "status": "supplier_preparing"}), 502


@deals_bp.route("/api/deals/<deal_id>/checkpoint", methods=["POST"])
def add_checkpoint(deal_id):
    """Add a real-time delivery checkpoint (called by Skyhol or supplier)."""
    body = request.json or {}
    event = _sb_post("deal_tracking_events", {
        "deal_id":       deal_id,
        "event_type":    body.get("event_type", "checkpoint"),
        "lat":           body.get("lat"),
        "lng":           body.get("lng"),
        "location_name": body.get("location_name"),
        "vessel_name":   body.get("vessel_name"),
        "notes":         body.get("notes"),
        "recorded_by":   body.get("recorded_by"),
    })

    # Update deal status if relevant
    et = body.get("event_type", "")
    if et in ("in_transit", "port_arrival", "customs", "arrived"):
        _sb_patch("commodity_deals", f"id=eq.{deal_id}", {"status": et})

    # Notify buyer
    try:
        deals = _sb_get("commodity_deals", {"id": f"eq.{deal_id}", "select": "buyer_id,mineral_type"})
        if deals:
            _notify(
                deals[0]["buyer_id"], "checkpoint",
                f"Shipment update — {body.get('location_name', 'en route')}",
                body.get("notes", "Your shipment has a new location update."),
                deal_id=deal_id,
            )
    except Exception:
        pass

    return jsonify({"ok": True, "event": event[0] if isinstance(event, list) else event})


@deals_bp.route("/api/deals/<deal_id>/tracking", methods=["GET"])
def get_tracking(deal_id):
    """Get all tracking events for a deal (buyer Uber-like view)."""
    deals  = _sb_get("commodity_deals", {"id": f"eq.{deal_id}"})
    events = _sb_get("deal_tracking_events", {"deal_id": f"eq.{deal_id}", "order": "created_at.asc"})
    if not deals:
        return jsonify({"error": "Deal not found"}), 404

    deal = deals[0]
    return jsonify({
        "deal":           deal,
        "tracking":       events,
        "tracking_url":   deal.get("skyhol_tracking_url"),
        "est_delivery":   deal.get("estimated_delivery_date"),
        "status":         deal.get("status"),
    })


@deals_bp.route("/api/deals/<deal_id>/confirm-delivery", methods=["POST"])
def confirm_delivery(deal_id):
    """
    Buyer confirms delivery → release escrow to supplier via IFB.
    This is the final step that completes the deal.
    """
    body = request.json or {}
    deals = _sb_get("commodity_deals", {"id": f"eq.{deal_id}"})
    if not deals:
        return jsonify({"error": "Deal not found"}), 404
    deal = deals[0]

    if deal["status"] not in ("dispatched", "in_transit", "arrived", "port_arrival", "customs"):
        return jsonify({"error": f"Cannot confirm delivery from status: {deal['status']}"}), 400

    now_iso = datetime.now(timezone.utc).isoformat()

    # Add delivery tracking event
    _sb_post("deal_tracking_events", {
        "deal_id":       deal_id,
        "event_type":    "delivered",
        "location_name": deal.get("destination_port", "Destination"),
        "notes":         "Delivery confirmed by buyer.",
        "recorded_by":   body.get("buyer_id") or deal["buyer_id"],
    })

    # Release escrow to supplier via IFB
    release_result = {"ok": False, "note": "IFB release pending admin approval"}
    seller_network_id = body.get("seller_network_id")
    if seller_network_id:
        try:
            release_result = _ifb_release_to_seller(seller_network_id, float(deal["total_price"]))
            release_result["ok"] = True
        except Exception as e:
            logger.error(f"IFB escrow release failed: {e}")
            release_result = {"ok": False, "error": str(e)}

    _sb_patch("commodity_deals", f"id=eq.{deal_id}", {
        "status":               "completed",
        "actual_delivery_date": now_iso[:10],
        "delivery_confirmed_at": now_iso,
        "delivery_confirmed_by": body.get("buyer_id") or deal["buyer_id"],
        "escrow_released_at":   now_iso if release_result.get("ok") else None,
    })

    # Notify supplier
    _notify(
        deal["supplier_id"], "escrow_released",
        f"Deal complete! Funds released — ${float(deal['total_price']):,.0f}",
        f"The buyer has confirmed delivery. Your payment of ${float(deal['total_price']):,.0f} has been released from escrow.",
        deal_id=deal_id,
    )

    return jsonify({
        "ok":            True,
        "status":        "completed",
        "escrow_release": release_result,
    })


# ══════════════════════════════════════════════════════════════════════════════
# DEAL MANAGEMENT
# ══════════════════════════════════════════════════════════════════════════════

@deals_bp.route("/api/deals/mine", methods=["GET"])
def my_deals():
    """User's deals — both as buyer and supplier."""
    user_id = request.args.get("user_id")
    if not user_id:
        return jsonify({"error": "user_id required"}), 400

    # Fetch as buyer
    as_buyer = _sb_get("commodity_deals", {
        "buyer_id": f"eq.{user_id}",
        "order":    "created_at.desc",
    }) or []

    # Fetch as supplier
    as_supplier = _sb_get("commodity_deals", {
        "supplier_id": f"eq.{user_id}",
        "order":       "created_at.desc",
    }) or []

    # Enrich with latest tracking event
    all_deals = {d["id"]: d for d in as_buyer + as_supplier}
    for deal_id, deal in all_deals.items():
        try:
            events = _sb_get("deal_tracking_events", {
                "deal_id": f"eq.{deal_id}",
                "order":   "created_at.desc",
                "limit":   "1",
            })
            deal["latest_checkpoint"] = events[0] if events else None
        except Exception:
            deal["latest_checkpoint"] = None

    return jsonify({
        "as_buyer":    as_buyer,
        "as_supplier": as_supplier,
    })


@deals_bp.route("/api/deals/<deal_id>/dispute", methods=["POST"])
def raise_dispute(deal_id):
    """Raise a dispute on a deal."""
    body = request.json or {}
    reason   = body.get("reason", "No reason provided")
    raised_by = body.get("raised_by")

    _sb_patch("commodity_deals", f"id=eq.{deal_id}", {
        "status":           "disputed",
        "dispute_reason":   reason,
        "dispute_raised_by": raised_by,
        "dispute_raised_at": datetime.now(timezone.utc).isoformat(),
    })

    deals = _sb_get("commodity_deals", {"id": f"eq.{deal_id}"})
    if deals:
        deal = deals[0]
        other = deal["supplier_id"] if raised_by == deal["buyer_id"] else deal["buyer_id"]
        _notify(other, "dispute_raised", f"Dispute raised on deal #{deal_id[:8]}", reason, deal_id=deal_id)

    return jsonify({"ok": True, "status": "disputed"})


# ══════════════════════════════════════════════════════════════════════════════
# NOTIFICATIONS
# ══════════════════════════════════════════════════════════════════════════════

@deals_bp.route("/api/deals/notifications", methods=["GET"])
def get_notifications():
    user_id = request.args.get("user_id")
    if not user_id:
        return jsonify({"error": "user_id required"}), 400
    notifs = _sb_get("deal_notifications", {
        "user_id": f"eq.{user_id}",
        "order":   "created_at.desc",
        "limit":   "50",
    })
    unread = sum(1 for n in (notifs or []) if not n.get("read"))
    return jsonify({"notifications": notifs, "unread": unread})


@deals_bp.route("/api/deals/notifications/mark-read", methods=["POST"])
def mark_read():
    body = request.json or {}
    user_id = body.get("user_id")
    if not user_id:
        return jsonify({"error": "user_id required"}), 400
    _sb_patch("deal_notifications", f"user_id=eq.{user_id}&read=eq.false", {"read": True})
    return jsonify({"ok": True})


# ══════════════════════════════════════════════════════════════════════════════
# ADMIN ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@deals_bp.route("/api/deals/admin/overview", methods=["GET"])
def admin_overview():
    """Admin dashboard — all deals, stats, pipeline overview."""
    statuses = [
        "pending_payment", "payment_processing", "escrowed",
        "supplier_preparing", "dispatched", "in_transit",
        "arrived", "delivered", "completed", "disputed", "cancelled",
    ]
    all_deals = _sb_get("commodity_deals", {"order": "created_at.desc"}) or []
    all_rfqs  = _sb_get("commodity_rfqs",  {"order": "created_at.desc", "limit": "100"}) or []

    stats = {s: 0 for s in statuses}
    total_value = 0.0
    for d in all_deals:
        stats[d.get("status", "unknown")] = stats.get(d.get("status", ""), 0) + 1
        total_value += float(d.get("total_price", 0))

    # Deals needing admin action
    attention = [
        d for d in all_deals
        if d.get("status") in ("disputed", "payment_processing")
    ]

    return jsonify({
        "stats":       stats,
        "total_value": total_value,
        "deals":       all_deals,
        "rfqs":        all_rfqs,
        "needs_attention": attention,
        "pipeline": {
            "escrowed":   stats.get("escrowed", 0),
            "in_transit": stats.get("dispatched", 0) + stats.get("in_transit", 0),
            "disputed":   stats.get("disputed", 0),
            "completed":  stats.get("completed", 0),
        },
    })


@deals_bp.route("/api/deals/<deal_id>/admin-action", methods=["POST"])
def admin_action(deal_id):
    """Admin can override deal status, release escrow, or resolve disputes."""
    body   = request.json or {}
    action = body.get("action")
    note   = body.get("note", "")

    deals = _sb_get("commodity_deals", {"id": f"eq.{deal_id}"})
    if not deals:
        return jsonify({"error": "Deal not found"}), 404
    deal = deals[0]

    if action == "release_escrow":
        seller_network_id = body.get("seller_network_id")
        if not seller_network_id:
            return jsonify({"error": "seller_network_id required for escrow release"}), 400
        try:
            result = _ifb_release_to_seller(seller_network_id, float(deal["total_price"]))
            _sb_patch("commodity_deals", f"id=eq.{deal_id}", {
                "status": "completed",
                "escrow_released_at": datetime.now(timezone.utc).isoformat(),
                "admin_notes": note,
            })
            _notify(deal["supplier_id"], "escrow_released",
                    "Escrow released by admin", f"${float(deal['total_price']):,.0f} released.", deal_id=deal_id)
            return jsonify({"ok": True, "action": "release_escrow", "result": result})
        except Exception as e:
            return jsonify({"error": str(e)}), 502

    elif action == "resolve_dispute":
        resolution = body.get("resolution", "buyer")  # 'buyer' | 'supplier'
        new_status = "cancelled" if resolution == "buyer" else "completed"
        _sb_patch("commodity_deals", f"id=eq.{deal_id}", {
            "status":      new_status,
            "admin_notes": f"Dispute resolved in favor of {resolution}. {note}",
        })
        for uid in (deal["buyer_id"], deal["supplier_id"]):
            _notify(uid, "dispute_resolved", f"Dispute resolved — favor: {resolution}",
                    f"Admin resolved dispute. Outcome: {new_status}.", deal_id=deal_id)
        return jsonify({"ok": True, "action": "resolve_dispute", "new_status": new_status})

    elif action == "update_status":
        new_status = body.get("status")
        if not new_status:
            return jsonify({"error": "status required"}), 400
        _sb_patch("commodity_deals", f"id=eq.{deal_id}", {
            "status": new_status,
            "admin_notes": note,
        })
        return jsonify({"ok": True, "action": "update_status", "new_status": new_status})

    return jsonify({"error": f"Unknown action: {action}"}), 400


@deals_bp.route("/api/deals/<deal_id>/admin-checkpoint", methods=["POST"])
def admin_checkpoint(deal_id):
    """Admin adds a tracking event on behalf of a party."""
    body = request.json or {}
    event = _sb_post("deal_tracking_events", {
        "deal_id":       deal_id,
        "event_type":    body.get("event_type", "checkpoint"),
        "location_name": body.get("location_name"),
        "lat":           body.get("lat"),
        "lng":           body.get("lng"),
        "vessel_name":   body.get("vessel_name"),
        "notes":         body.get("notes"),
        "recorded_by":   body.get("admin_id"),
    })
    return jsonify({"ok": True, "event": event[0] if isinstance(event, list) else event})
