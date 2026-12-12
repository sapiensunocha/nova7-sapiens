"""
xeltis_evidence.py — XELTIS STANDARD: Evidence Management System
Flask Blueprint — register in app.py via merge_apps / register_blueprint
"""
import os
import hashlib
import logging
import uuid
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request
import requests as _http

logger = logging.getLogger("XELTIS_EVIDENCE")

app = Blueprint("xeltis_evidence", __name__)

_SB_URL = os.environ.get("SUPABASE_URL", "")
_SB_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")

# ── Evidence types ────────────────────────────────────────────────────────────

EVIDENCE_TYPES = [
    "FIELD_SAMPLE",
    "DRILL_CORE",
    "ASSAY_CERTIFICATE",
    "SURVEY_REPORT",
    "QUALIFIED_PERSON_REPORT",
    "REGULATORY_PERMIT",
    "COMMUNITY_CONSENT",
    "ESG_ASSESSMENT",
    "CHAIN_OF_CUSTODY",
    "SATELLITE_SCAN",
    "THIRD_PARTY_AUDIT",
]

EVIDENCE_TYPE_SET = set(EVIDENCE_TYPES)

VERIFICATION_STATUSES = ["PENDING", "VERIFIED", "REJECTED"]
VERIFICATION_STATUS_SET = set(VERIFICATION_STATUSES)


def _sb_headers():
    return {
        "apikey": _SB_KEY,
        "Authorization": f"Bearer {_SB_KEY}",
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }


def _sb_get(table, params=None):
    if not _SB_URL:
        return []
    try:
        r = _http.get(f"{_SB_URL}/rest/v1/{table}", headers=_sb_headers(), params=params, timeout=10)
        if r.status_code == 404:
            return []
        r.raise_for_status()
        return r.json()
    except Exception:
        return []


def _sb_post(table, payload):
    if not _SB_URL:
        return [payload] if isinstance(payload, dict) else payload
    try:
        r = _http.post(f"{_SB_URL}/rest/v1/{table}", headers=_sb_headers(), json=payload, timeout=10)
        if r.status_code == 404:
            return [payload] if isinstance(payload, dict) else payload
        r.raise_for_status()
        return r.json()
    except Exception:
        return [payload] if isinstance(payload, dict) else payload


def _sb_patch(table, row_filter, payload):
    if not _SB_URL:
        return [payload] if isinstance(payload, dict) else payload
    try:
        url = f"{_SB_URL}/rest/v1/{table}?{row_filter}"
        r = _http.patch(url, headers=_sb_headers(), json=payload, timeout=10)
        if r.status_code == 404:
            return [payload] if isinstance(payload, dict) else payload
        r.raise_for_status()
        return r.json()
    except Exception:
        return [payload] if isinstance(payload, dict) else payload


_EVIDENCE_MEM: dict = {}


def _compute_hash(content: str) -> str:
    """SHA-256 hash of string content."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


# ── REST Endpoints ────────────────────────────────────────────────────────────

@app.route("/api/evidence/submit", methods=["POST"])
def submit_evidence():
    try:
        body = request.get_json(silent=True) or {}
        project_id = body.get("project_id")
        evidence_type = body.get("evidence_type")
        submitted_by = body.get("submitted_by", "system")
        file_url = body.get("file_url", "")
        file_content = body.get("file_content", "")  # optional raw content for hashing
        metadata = body.get("metadata", {})

        if not project_id:
            return jsonify({"error": "project_id is required"}), 400
        if not evidence_type:
            return jsonify({"error": "evidence_type is required"}), 400
        if evidence_type not in EVIDENCE_TYPE_SET:
            return jsonify({
                "error": f"Invalid evidence_type: {evidence_type}",
                "valid_types": EVIDENCE_TYPES,
            }), 400

        # Compute file hash — from provided content or from URL string as fallback
        hash_input = file_content if file_content else (file_url + submitted_by)
        file_hash = _compute_hash(hash_input)

        payload = {
            "id": str(uuid.uuid4()),
            "project_id": project_id,
            "evidence_type": evidence_type,
            "submitted_by": submitted_by,
            "submitted_at": datetime.now(timezone.utc).isoformat(),
            "file_hash": file_hash,
            "file_url": file_url,
            "verification_status": "PENDING",
            "verified_by": None,
            "metadata": metadata,
        }

        result = _sb_post("xeltis_evidence", payload)
        evidence = result[0] if isinstance(result, list) else result
        _EVIDENCE_MEM[payload["id"]] = payload
        return jsonify({"evidence": evidence}), 201
    except Exception as e:
        logger.error(f"submit_evidence error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/evidence/<evidence_id>", methods=["GET"])
def get_evidence(evidence_id):
    try:
        result = _sb_get("xeltis_evidence", {"id": f"eq.{evidence_id}"})
        if not result and evidence_id in _EVIDENCE_MEM:
            return jsonify({"evidence": _EVIDENCE_MEM[evidence_id]}), 200
        if not result:
            return jsonify({"error": "Evidence record not found"}), 404
        return jsonify({"evidence": result[0]}), 200
    except Exception as e:
        logger.error(f"get_evidence error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/evidence/<evidence_id>/verify", methods=["PUT"])
def verify_evidence(evidence_id):
    try:
        body = request.get_json(silent=True) or {}
        verification_status = body.get("verification_status")
        verified_by = body.get("verified_by", "system")
        rejection_reason = body.get("rejection_reason", "")

        if not verification_status:
            return jsonify({"error": "verification_status is required"}), 400
        if verification_status not in VERIFICATION_STATUS_SET:
            return jsonify({
                "error": f"Invalid verification_status: {verification_status}",
                "valid_statuses": VERIFICATION_STATUSES,
            }), 400
        if verification_status == "PENDING":
            return jsonify({"error": "Cannot set status back to PENDING"}), 400

        # Confirm record exists
        existing = _sb_get("xeltis_evidence", {"id": f"eq.{evidence_id}"})
        if not existing and evidence_id in _EVIDENCE_MEM:
            existing = [_EVIDENCE_MEM[evidence_id]]
        if not existing:
            return jsonify({"error": "Evidence record not found"}), 404

        update_payload = {
            "verification_status": verification_status,
            "verified_by": verified_by,
        }
        if rejection_reason:
            existing_meta = existing[0].get("metadata") or {}
            existing_meta["rejection_reason"] = rejection_reason
            update_payload["metadata"] = existing_meta

        result = _sb_patch("xeltis_evidence", f"id=eq.{evidence_id}", update_payload)
        updated = result[0] if isinstance(result, list) else result
        return jsonify({"evidence": updated}), 200
    except Exception as e:
        logger.error(f"verify_evidence error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/evidence/project/<project_id>", methods=["GET"])
def get_project_evidence(project_id):
    try:
        evidence_type_filter = request.args.get("evidence_type")
        status_filter = request.args.get("verification_status")

        params = {"project_id": f"eq.{project_id}", "order": "submitted_at.desc"}
        if evidence_type_filter:
            if evidence_type_filter not in EVIDENCE_TYPE_SET:
                return jsonify({"error": f"Invalid evidence_type: {evidence_type_filter}"}), 400
            params["evidence_type"] = f"eq.{evidence_type_filter}"
        if status_filter:
            if status_filter not in VERIFICATION_STATUS_SET:
                return jsonify({"error": f"Invalid verification_status: {status_filter}"}), 400
            params["verification_status"] = f"eq.{status_filter}"

        result = _sb_get("xeltis_evidence", params)
        if not result:
            result = [v for v in _EVIDENCE_MEM.values() if v.get("project_id") == project_id]
        evidence_list = result or []

        # Group by type for summary
        type_summary = {}
        for ev in evidence_list:
            et = ev.get("evidence_type", "UNKNOWN")
            vs = ev.get("verification_status", "PENDING")
            if et not in type_summary:
                type_summary[et] = {"total": 0, "PENDING": 0, "VERIFIED": 0, "REJECTED": 0}
            type_summary[et]["total"] += 1
            type_summary[et][vs] = type_summary[et].get(vs, 0) + 1

        return jsonify({
            "project_id": project_id,
            "evidence": evidence_list,
            "count": len(evidence_list),
            "summary_by_type": type_summary,
        }), 200
    except Exception as e:
        logger.error(f"get_project_evidence error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/evidence/types", methods=["GET"])
def list_evidence_types():
    try:
        type_descriptions = {
            "FIELD_SAMPLE": "Physical sample collected in the field with chain-of-custody documentation",
            "DRILL_CORE": "Drill core or chip samples with recovery and RQD data",
            "ASSAY_CERTIFICATE": "Laboratory assay certificate from accredited laboratory",
            "SURVEY_REPORT": "Geophysical, geochemical, or geological survey report",
            "QUALIFIED_PERSON_REPORT": "Technical report signed by a Qualified/Competent Person",
            "REGULATORY_PERMIT": "Government-issued permit, licence, or regulatory approval",
            "COMMUNITY_CONSENT": "Community consent document, FPIC record, or engagement minutes",
            "ESG_ASSESSMENT": "Environmental, Social and Governance assessment or report",
            "CHAIN_OF_CUSTODY": "Chain-of-custody documentation for samples or mineral products",
            "SATELLITE_SCAN": "Satellite remote sensing scan and analysis output",
            "THIRD_PARTY_AUDIT": "Independent third-party audit report",
        }
        return jsonify({
            "evidence_types": EVIDENCE_TYPES,
            "descriptions": type_descriptions,
            "verification_statuses": VERIFICATION_STATUSES,
        }), 200
    except Exception as e:
        logger.error(f"list_evidence_types error: {e}")
        return jsonify({"error": str(e)}), 500
