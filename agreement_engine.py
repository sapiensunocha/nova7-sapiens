"""
Xeltis Agreement Engine

Records user acceptance of the Platform Data & Confidentiality Agreement.
Every SmartGridMap session triggers an acceptance record.

Endpoints:
  POST /api/agreement/accept   — record acceptance (called from frontend)
  GET  /api/agreement/status   — check last acceptance for a user
  GET  /api/agreement/log      — admin: list all acceptances
"""

import os
import logging
import datetime
import requests as _req
from flask import Flask, request, jsonify

logger = logging.getLogger(__name__)
agreement_app = Flask(__name__)

AGREEMENT_VERSION = "v1.0"

_sb = None
def _supabase():
    global _sb
    if _sb is None:
        try:
            from supabase import create_client
            url = os.getenv("SUPABASE_URL", "")
            key = os.getenv("SUPABASE_SERVICE_ROLE_KEY") or os.getenv("SUPABASE_SERVICE_KEY") or os.getenv("SUPABASE_KEY", "")
            if url and key:
                _sb = create_client(url, key)
        except Exception as e:
            logger.warning(f"Supabase init failed: {e}")
    return _sb

_ADMIN_EMAILS = {
    "sapiens@xeltis.org",
    "sndatabaye@worlddisastercenter.org",
    "development@worlddisastercenter.org",
}

def _admin_email():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    try:
        import base64, json as _j
        seg = auth[7:].split(".")[1]
        pad = 4 - len(seg) % 4
        payload = _j.loads(base64.urlsafe_b64decode(seg + "=" * pad))
        email = (payload.get("email") or "").strip().lower()
        return email if email in _ADMIN_EMAILS else None
    except Exception:
        return None


@agreement_app.route("/api/agreement/accept", methods=["POST"])
def accept_agreement():
    body = request.get_json(silent=True) or {}
    email = (body.get("email") or "").strip().lower()
    user_id = body.get("user_id")
    session_id = body.get("session_id", "")

    if not email:
        return jsonify({"error": "email required"}), 400

    record = {
        "user_email": email,
        "user_id": user_id,
        "agreement_type": "platform_nda",
        "agreement_version": AGREEMENT_VERSION,
        "ip_address": request.remote_addr,
        "user_agent": request.headers.get("User-Agent", "")[:255],
        "session_id": session_id,
    }

    sb = _supabase()
    if sb:
        try:
            sb.table("user_agreements").insert(record).execute()
        except Exception as e:
            logger.error(f"Agreement insert failed: {e}")
            return jsonify({"error": "Database error"}), 500

    return jsonify({
        "ok": True,
        "agreed_at": datetime.datetime.utcnow().isoformat() + "Z",
        "version": AGREEMENT_VERSION,
    })


@agreement_app.route("/api/agreement/status", methods=["GET"])
def agreement_status():
    email = (request.args.get("email") or "").strip().lower()
    if not email:
        return jsonify({"error": "email required"}), 400

    sb = _supabase()
    if not sb:
        return jsonify({"accepted": False, "note": "db offline"})

    try:
        res = (
            sb.table("user_agreements")
            .select("agreed_at,agreement_version")
            .eq("user_email", email)
            .order("agreed_at", desc=True)
            .limit(1)
            .execute()
        )
        if res.data:
            return jsonify({"accepted": True, "last_accepted": res.data[0]["agreed_at"], "version": res.data[0]["agreement_version"]})
        return jsonify({"accepted": False})
    except Exception as e:
        return jsonify({"accepted": False, "error": str(e)})


@agreement_app.route("/api/agreement/log", methods=["GET"])
def agreement_log():
    admin = _admin_email()
    if not admin:
        return jsonify({"error": "Admin access required"}), 403

    sb = _supabase()
    if not sb:
        return jsonify({"records": []})

    try:
        res = (
            sb.table("user_agreements")
            .select("*")
            .order("agreed_at", desc=True)
            .limit(500)
            .execute()
        )
        return jsonify({"records": res.data or [], "total": len(res.data or [])})
    except Exception as e:
        return jsonify({"error": str(e)}), 500
