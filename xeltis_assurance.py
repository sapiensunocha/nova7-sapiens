"""
xeltis_assurance.py — XELTIS ASSURANCE: Professional Verification & Qualification Barriers
Flask Blueprint — register in app.py via merge_apps / register_blueprint
"""
import os
import hashlib
import json
import logging
import uuid
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request
import requests as _http

logger = logging.getLogger("XELTIS_ASSURANCE")

app = Blueprint("xeltis_assurance", __name__)

_SB_URL = os.environ.get("SUPABASE_URL", "https://weabfpujnqiefcoypybf.supabase.co")
try:
    from xeltis_secrets import get_secret as _get_secret
    _SB_KEY = _get_secret("SUPABASE_SERVICE_ROLE_KEY") or os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
except Exception:
    _SB_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")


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


_REVIEWS_MEM: dict = {}


def _make_cert_hash(review_id: str, project_id: str, qp_name: str, review_date: str) -> str:
    content = f"{review_id}|{project_id}|{qp_name}|{review_date}"
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


# ── Review types ──────────────────────────────────────────────────────────────

REVIEW_TYPES = ["TECHNICAL", "RESOURCE_ESTIMATE", "FINANCIAL", "ESG"]
REVIEW_TYPE_SET = set(REVIEW_TYPES)

SIGN_OFF_STATUSES = ["PENDING", "APPROVED", "CONDITIONAL", "REJECTED"]
SIGN_OFF_STATUS_SET = set(SIGN_OFF_STATUSES)

# ── QB01-QB20: Qualification Barriers Checklist ───────────────────────────────

QUALIFICATION_BARRIERS = [
    {
        "id": "QB01",
        "name": "Professional Registration",
        "description": "QP holds current registration with a recognised professional body (e.g. AIG, AusIMM, SME, APEGBC, SACNASP)",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB02",
        "name": "Relevant Experience",
        "description": "QP has minimum 5 years of experience relevant to the commodity and deposit type being reported",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB03",
        "name": "Site Visit",
        "description": "QP has visited the project site within 12 months of the report effective date",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB04",
        "name": "Independence Declaration",
        "description": "QP has declared any relationships that could constitute a conflict of interest",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB05",
        "name": "Professional Indemnity Insurance",
        "description": "QP holds valid professional indemnity (PI) insurance covering the scope of this engagement",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB06",
        "name": "Continuing Professional Development",
        "description": "QP has met CPD requirements of their professional body for the current cycle",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB07",
        "name": "Reporting Code Competence",
        "description": "QP demonstrates competence in the applicable reporting code (JORC, NI43-101, PERC, SAMREC)",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB08",
        "name": "Data Access",
        "description": "QP had unrestricted access to all underlying data, drilling logs, and assay databases",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT", "CHAIN_OF_CUSTODY"],
    },
    {
        "id": "QB09",
        "name": "Sampling Supervision",
        "description": "QP supervised or directly reviewed all material sampling and assaying procedures",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB10",
        "name": "Estimation Competence",
        "description": "QP has demonstrated competence in the resource estimation method applied (kriging, ID, etc.)",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB11",
        "name": "Economic Assumptions Review",
        "description": "QP has reviewed and considers reasonable the commodity price, cost, and cut-off grade assumptions",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB12",
        "name": "Environmental Limitations Disclosure",
        "description": "QP has documented any environmental or permitting risks that may affect the resource",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT", "ESG_ASSESSMENT"],
    },
    {
        "id": "QB13",
        "name": "Legal Tenure Verification",
        "description": "QP has confirmed that mineral tenure is in good standing and covers the reported area",
        "mandatory": True,
        "evidence_required": ["REGULATORY_PERMIT"],
    },
    {
        "id": "QB14",
        "name": "QAQC Review",
        "description": "QP has reviewed and is satisfied with the QAQC program including duplicates, standards, and blanks",
        "mandatory": True,
        "evidence_required": ["ASSAY_CERTIFICATE"],
    },
    {
        "id": "QB15",
        "name": "Physical Signature",
        "description": "QP report carries the original physical or legally recognised digital signature of the QP",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB16",
        "name": "Report Currency",
        "description": "The effective date of the QP report is within 12 months of the public disclosure date",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB17",
        "name": "Scope Completeness",
        "description": "QP has reviewed all sections of the report relevant to their scope (geology, sampling, estimation)",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB18",
        "name": "Securities Law Awareness",
        "description": "QP acknowledges awareness of applicable securities legislation and obligations of continuous disclosure",
        "mandatory": True,
        "evidence_required": ["QUALIFIED_PERSON_REPORT"],
    },
    {
        "id": "QB19",
        "name": "Satellite Data Validation",
        "description": "Where satellite data is used as an input, the QP has validated the AI-generated results against field data",
        "mandatory": False,
        "evidence_required": ["SATELLITE_SCAN", "FIELD_SAMPLE"],
    },
    {
        "id": "QB20",
        "name": "Third-Party Audit Acknowledgement",
        "description": "QP acknowledges that the XELTIS Assurance certificate is subject to periodic third-party audit",
        "mandatory": True,
        "evidence_required": ["THIRD_PARTY_AUDIT"],
    },
]

QB_BY_ID = {qb["id"]: qb for qb in QUALIFICATION_BARRIERS}


# ── REST Endpoints ────────────────────────────────────────────────────────────

@app.route("/api/assurance/review", methods=["POST"])
def submit_review():
    try:
        body = request.get_json(silent=True) or {}
        project_id = body.get("project_id")
        qp_name = body.get("qp_name")
        review_type = body.get("review_type")

        if not project_id:
            return jsonify({"error": "project_id is required"}), 400
        if not qp_name:
            return jsonify({"error": "qp_name is required"}), 400
        if not review_type:
            return jsonify({"error": "review_type is required"}), 400
        if review_type not in REVIEW_TYPE_SET:
            return jsonify({
                "error": f"Invalid review_type: {review_type}",
                "valid_types": REVIEW_TYPES,
            }), 400

        review_id = str(uuid.uuid4())
        review_date = body.get("review_date", datetime.now(timezone.utc).date().isoformat())

        # Validate QB checklist if provided
        qb_responses = body.get("qualification_barrier_responses", {})
        qb_issues = []
        for qb in QUALIFICATION_BARRIERS:
            if qb["mandatory"]:
                resp = qb_responses.get(qb["id"])
                if resp is None:
                    qb_issues.append(f"{qb['id']}: response not provided (mandatory)")
                elif resp is False:
                    qb_issues.append(f"{qb['id']}: {qb['name']} — FAILED (mandatory barrier)")

        # Determine sign-off status
        if qb_issues:
            sign_off_status = "CONDITIONAL"
        else:
            sign_off_status = body.get("sign_off_status", "PENDING")

        if sign_off_status not in SIGN_OFF_STATUS_SET:
            return jsonify({
                "error": f"Invalid sign_off_status: {sign_off_status}",
                "valid_statuses": SIGN_OFF_STATUSES,
            }), 400

        metadata = body.get("metadata", {})
        metadata["qualification_barrier_responses"] = qb_responses
        if qb_issues:
            metadata["qualification_barrier_issues"] = qb_issues

        payload = {
            "id": review_id,
            "project_id": project_id,
            "qp_name": qp_name,
            "qp_credentials": body.get("qp_credentials", ""),
            "qp_organization": body.get("qp_organization", ""),
            "qp_registration_number": body.get("qp_registration_number", ""),
            "qp_jurisdiction": body.get("qp_jurisdiction", ""),
            "review_type": review_type,
            "review_date": review_date,
            "sign_off_status": sign_off_status,
            "limitations": body.get("limitations", ""),
            "certificate_hash": None,
            "metadata": metadata,
        }

        result = _sb_post("xeltis_assurance_reviews", payload)
        review = result[0] if isinstance(result, list) else result
        _REVIEWS_MEM[review_id] = payload  # in-memory fallback

        return jsonify({
            "review": review,
            "qualification_barrier_issues": qb_issues,
            "sign_off_status": sign_off_status,
        }), 201
    except Exception as e:
        logger.error(f"submit_review error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/assurance/project/<project_id>", methods=["GET"])
def get_project_reviews(project_id):
    try:
        result = _sb_get("xeltis_assurance_reviews", {
            "project_id": f"eq.{project_id}",
            "order": "review_date.desc",
        })
        reviews = result or []

        # Group by review type
        by_type = {}
        for rv in reviews:
            rt = rv.get("review_type", "UNKNOWN")
            by_type.setdefault(rt, []).append(rv)

        return jsonify({
            "project_id": project_id,
            "reviews": reviews,
            "count": len(reviews),
            "by_review_type": by_type,
        }), 200
    except Exception as e:
        logger.error(f"get_project_reviews error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/assurance/certificate/<review_id>", methods=["POST"])
def issue_certificate(review_id):
    try:
        body = request.get_json(silent=True) or {}
        issued_by = body.get("issued_by", "system")

        # Fetch review
        result = _sb_get("xeltis_assurance_reviews", {"id": f"eq.{review_id}"})
        if not result and review_id in _REVIEWS_MEM:
            result = [_REVIEWS_MEM[review_id]]
        if not result:
            return jsonify({"error": "Review not found"}), 404

        review = result[0]
        sign_off_status = review.get("sign_off_status")
        if sign_off_status not in ("APPROVED", "CONDITIONAL"):
            return jsonify({
                "error": f"Certificate can only be issued for APPROVED or CONDITIONAL reviews. Current status: {sign_off_status}",
            }), 400

        qp_name = review.get("qp_name", "")
        project_id = review.get("project_id", "")
        review_date = review.get("review_date", "")

        cert_hash = _make_cert_hash(review_id, project_id, qp_name, review_date)
        issued_at = datetime.now(timezone.utc).isoformat()

        # Update review with certificate hash
        update_payload = {"certificate_hash": cert_hash}
        updated = _sb_patch("xeltis_assurance_reviews", f"id=eq.{review_id}", update_payload)
        updated_review = updated[0] if isinstance(updated, list) else updated
        # Keep in-memory store in sync
        if review_id in _REVIEWS_MEM:
            _REVIEWS_MEM[review_id]["certificate_hash"] = cert_hash

        certificate = {
            "certificate_id": f"XELTIS-CERT-{review_id[:8].upper()}",
            "review_id": review_id,
            "project_id": project_id,
            "qp_name": qp_name,
            "qp_credentials": review.get("qp_credentials", ""),
            "qp_organization": review.get("qp_organization", ""),
            "qp_registration_number": review.get("qp_registration_number", ""),
            "qp_jurisdiction": review.get("qp_jurisdiction", ""),
            "review_type": review.get("review_type"),
            "review_date": review_date,
            "sign_off_status": sign_off_status,
            "limitations": review.get("limitations", ""),
            "certificate_hash": cert_hash,
            "issued_at": issued_at,
            "issued_by": issued_by,
            "standard": "XELTIS STANDARD v1.0",
            "verify_url": f"https://app.xeltis.org/verify/{cert_hash[:16]}",
        }

        return jsonify({"certificate": certificate, "review": updated_review}), 201
    except Exception as e:
        logger.error(f"issue_certificate error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/assurance/qualification-barriers", methods=["GET"])
def list_qualification_barriers():
    try:
        return jsonify({
            "qualification_barriers": QUALIFICATION_BARRIERS,
            "total": len(QUALIFICATION_BARRIERS),
            "mandatory_count": sum(1 for qb in QUALIFICATION_BARRIERS if qb["mandatory"]),
            "optional_count": sum(1 for qb in QUALIFICATION_BARRIERS if not qb["mandatory"]),
        }), 200
    except Exception as e:
        logger.error(f"list_qualification_barriers error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/assurance/verify/<cert_hash_prefix>", methods=["GET"])
def verify_certificate(cert_hash_prefix):
    try:
        # Find review by certificate hash prefix
        result = _sb_get("xeltis_assurance_reviews", {
            "certificate_hash": f"like.{cert_hash_prefix}%",
            "limit": "1",
        })
        if not result:
            # Fallback: search in-memory store
            for rv in _REVIEWS_MEM.values():
                h = rv.get("certificate_hash") or ""
                if h.startswith(cert_hash_prefix):
                    result = [rv]
                    break
        if not result:
            return jsonify({"valid": False, "message": "Certificate not found"}), 404

        review = result[0]
        return jsonify({
            "valid": True,
            "certificate_id": f"XELTIS-CERT-{review['id'][:8].upper()}",
            "project_id": review.get("project_id"),
            "qp_name": review.get("qp_name"),
            "review_type": review.get("review_type"),
            "review_date": review.get("review_date"),
            "sign_off_status": review.get("sign_off_status"),
            "certificate_hash": review.get("certificate_hash"),
        }), 200
    except Exception as e:
        logger.error(f"verify_certificate error: {e}")
        return jsonify({"error": str(e)}), 500
