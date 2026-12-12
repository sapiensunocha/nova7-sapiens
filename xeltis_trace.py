import uuid
import logging
from collections import defaultdict
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request

logger = logging.getLogger("XELTIS_TRACE")

app = Blueprint("xeltis_trace", __name__)

# ── In-memory trace store (replace with DB in production) ─────────────────────
_TRACES = {}

# ── CAHRA country codes (shared with guardian, defined locally to stay independent) ──
_CAHRA_CODES = {
    "CD", "CF", "SS", "SO", "ML", "NE", "BF", "MR", "NG", "SD", "ET", "ER",
}

# ── Regulated minerals and applicable frameworks ──────────────────────────────
REGULATED_MINERALS = {
    "tantalum": {
        "symbol": "Ta",
        "common_name": "Tantalum",
        "category": "3TG",
        "frameworks": ["ITSCI", "RMAP", "EU Conflict Minerals Regulation", "US Dodd-Frank Section 1502"],
        "due_diligence_tiers": 5,
        "documentation_required": [
            "Mine site registration",
            "Bag-and-tag with ITSCI tags",
            "Chain of custody forms at each trading hub",
            "Smelter/refiner declaration",
            "RMAP-conformant audit report",
        ],
    },
    "tungsten": {
        "symbol": "W",
        "common_name": "Tungsten",
        "category": "3TG",
        "frameworks": ["ITSCI", "RMAP", "EU Conflict Minerals Regulation", "US Dodd-Frank Section 1502"],
        "due_diligence_tiers": 5,
        "documentation_required": [
            "Mine site registration",
            "Bag-and-tag with ITSCI tags",
            "Chain of custody forms at each trading hub",
            "Smelter/refiner declaration",
            "RMAP-conformant audit report",
        ],
    },
    "tin": {
        "symbol": "Sn",
        "common_name": "Tin",
        "category": "3TG",
        "frameworks": ["ITSCI", "RMAP", "EU Conflict Minerals Regulation", "US Dodd-Frank Section 1502"],
        "due_diligence_tiers": 5,
        "documentation_required": [
            "Mine site registration",
            "Bag-and-tag with ITSCI tags",
            "Chain of custody forms at each trading hub",
            "Smelter/refiner declaration",
            "RMAP-conformant audit report",
        ],
    },
    "gold": {
        "symbol": "Au",
        "common_name": "Gold",
        "category": "3TG",
        "frameworks": ["ITSCI", "RMAP", "LBMA Responsible Gold", "RJC", "EU Conflict Minerals Regulation", "US Dodd-Frank Section 1502"],
        "due_diligence_tiers": 5,
        "documentation_required": [
            "Mine site registration",
            "Refiner KYC file",
            "LBMA Good Delivery List or RMAP conformance",
            "Chain of custody from mine to refinery",
            "Gold DNA or isotopic fingerprinting (recommended)",
        ],
    },
    "cobalt": {
        "symbol": "Co",
        "common_name": "Cobalt",
        "category": "Battery minerals",
        "frameworks": ["OECD DDG", "RMAP Cobalt", "Fair Cobalt Alliance", "EU Battery Regulation 2023/1542"],
        "due_diligence_tiers": 4,
        "documentation_required": [
            "Mine site GPS coordinates",
            "ASM vs LSM origin declaration",
            "Child labour due diligence (UNICEF/ILO framework)",
            "Processor/refiner supply chain disclosure",
        ],
    },
    "diamond": {
        "symbol": "C (gem)",
        "common_name": "Diamond",
        "category": "Gemstone",
        "frameworks": ["Kimberley Process Certification Scheme (KPCS)", "RJC"],
        "due_diligence_tiers": 3,
        "documentation_required": [
            "Kimberley Process Certificate",
            "Diamond Dossier or equivalent lot documentation",
            "Country of origin declaration",
        ],
    },
}

# Certification schemes that satisfy ITSCI/RMAP requirements for CAHRA purposes
_CAHRA_VALID_SCHEMES = {"ITSCI", "RMAP", "LBMA", "RJC", "KPCS"}


def _classify_risk(origin_country, certifications, documentation_complete):
    """
    Determine risk level based on origin, certifications, and documentation completeness.
    Returns one of: "LOW", "MEDIUM", "HIGH", "PROHIBITED"
    """
    is_cahra = (origin_country or "").upper() in _CAHRA_CODES

    # Check for valid CAHRA-qualifying certifications
    valid_cert_schemes = {
        (c.get("scheme") or "").upper()
        for c in (certifications or [])
        if c.get("certificate_number") and c.get("valid_until")
    }
    has_valid_cert = bool(valid_cert_schemes & {s.upper() for s in _CAHRA_VALID_SCHEMES})

    if not origin_country:
        return "HIGH"

    if is_cahra and not has_valid_cert:
        return "PROHIBITED"

    if is_cahra and has_valid_cert and not documentation_complete:
        return "HIGH"

    if is_cahra and has_valid_cert and documentation_complete:
        return "MEDIUM"  # CAHRA always carries residual medium risk even with certs

    if not is_cahra and not documentation_complete:
        return "MEDIUM"

    return "LOW"


def _auto_flags(origin_country, certifications, mineral):
    """Generate automatic flags based on origin and certifications."""
    flags = []
    is_cahra = (origin_country or "").upper() in _CAHRA_CODES

    if not origin_country:
        flags.append("Origin country not declared — unable to assess CAHRA status")

    if is_cahra:
        flags.append(f"Origin country ({origin_country}) is a CAHRA country")
        cert_schemes = {(c.get("scheme") or "").upper() for c in (certifications or [])}
        has_itsci_rmap = bool(cert_schemes & {"ITSCI", "RMAP"})
        if not has_itsci_rmap:
            flags.append("CAHRA origin without ITSCI or RMAP certification — supply chain non-conformant")

    mineral_lower = (mineral or "").lower()
    if mineral_lower in ("tantalum", "tungsten", "tin", "gold") and not certifications:
        flags.append("3TG mineral with no certifications — Dodd-Frank/EU CMR reporting required")

    if mineral_lower == "cobalt" and is_cahra:
        flags.append("Cobalt from CAHRA — EU Battery Regulation enhanced due diligence required")

    if mineral_lower == "diamond":
        cert_schemes = {(c.get("scheme") or "").upper() for c in (certifications or [])}
        if "KPCS" not in cert_schemes:
            flags.append("Diamond without Kimberley Process Certificate — illegal to trade in KPCS member states")

    return flags


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.route("/api/trace/register", methods=["POST"])
def register_consignment():
    body = request.get_json(silent=True) or {}

    mineral      = (body.get("mineral") or "").lower().strip()
    if mineral not in REGULATED_MINERALS:
        return jsonify({
            "error": f"Mineral '{mineral}' is not regulated. Valid options: {list(REGULATED_MINERALS.keys())}"
        }), 400

    origin_country  = (body.get("origin_country") or "").strip().upper() or None
    mine_site_id    = (body.get("mine_site_id") or "").strip()
    mine_site_name  = (body.get("mine_site_name") or "").strip()
    production_date = (body.get("production_date") or "").strip()
    weight_kg       = body.get("weight_kg")
    assay_grade     = body.get("assay_grade")
    bag_tag_numbers = body.get("bag_tag_numbers") or []
    chain_of_custody = body.get("chain_of_custody") or []
    certifications  = body.get("certifications") or []
    project_id      = (body.get("project_id") or "").strip() or None

    documentation_complete = bool(
        origin_country and mine_site_id and mine_site_name and production_date
        and weight_kg is not None
    )

    risk_level = _classify_risk(origin_country, certifications, documentation_complete)
    flags      = _auto_flags(origin_country, certifications, mineral)

    trace_id = str(uuid.uuid4())
    record = {
        "trace_id":         trace_id,
        "project_id":       project_id,
        "mineral":          mineral,
        "origin_country":   origin_country,
        "mine_site_id":     mine_site_id,
        "mine_site_name":   mine_site_name,
        "production_date":  production_date,
        "weight_kg":        weight_kg,
        "assay_grade":      assay_grade,
        "bag_tag_numbers":  bag_tag_numbers,
        "chain_of_custody": chain_of_custody,
        "certifications":   certifications,
        "risk_level":       risk_level,
        "flags":            flags,
        "registered_at":    datetime.now(timezone.utc).isoformat(),
    }
    _TRACES[trace_id] = record
    logger.info(f"Trace registered: {trace_id} mineral={mineral} origin={origin_country} risk={risk_level}")

    return jsonify({
        "trace_id":   trace_id,
        "risk_level": risk_level,
        "flags":      flags,
        "registered_at": record["registered_at"],
    }), 201


@app.route("/api/trace/<trace_id>", methods=["GET"])
def get_trace(trace_id):
    record = _TRACES.get(trace_id)
    if not record:
        return jsonify({"error": "Trace record not found"}), 404
    return jsonify(record)


@app.route("/api/trace/<trace_id>/custody", methods=["POST"])
def append_custody(trace_id):
    record = _TRACES.get(trace_id)
    if not record:
        return jsonify({"error": "Trace record not found"}), 404

    body = request.get_json(silent=True) or {}
    actor               = (body.get("actor") or "").strip()
    location            = (body.get("location") or "").strip()
    action              = (body.get("action") or "").strip()
    verification_method = (body.get("verification_method") or "").strip()
    timestamp           = body.get("timestamp") or datetime.now(timezone.utc).isoformat()

    if not actor or not action:
        return jsonify({"error": "actor and action are required"}), 400

    event = {
        "actor":               actor,
        "location":            location,
        "timestamp":           timestamp,
        "action":              action,
        "verification_method": verification_method,
    }
    record["chain_of_custody"].append(event)

    # Re-evaluate risk after custody update (documentation may now be more complete)
    documentation_complete = bool(
        record.get("origin_country") and record.get("mine_site_id")
        and record.get("mine_site_name") and record.get("production_date")
        and record.get("weight_kg") is not None
    )
    record["risk_level"] = _classify_risk(
        record.get("origin_country"),
        record.get("certifications") or [],
        documentation_complete,
    )

    return jsonify({
        "trace_id":          trace_id,
        "custody_events":    len(record["chain_of_custody"]),
        "latest_event":      event,
        "risk_level":        record["risk_level"],
    })


@app.route("/api/trace/project/<project_id>", methods=["GET"])
def project_traces(project_id):
    records = [r for r in _TRACES.values() if r.get("project_id") == project_id]
    return jsonify({"project_id": project_id, "records": records, "total": len(records)})


@app.route("/api/trace/minerals", methods=["GET"])
def list_minerals():
    return jsonify({"regulated_minerals": REGULATED_MINERALS, "total": len(REGULATED_MINERALS)})


@app.route("/api/trace/stats", methods=["GET"])
def trace_stats():
    risk_counts    = defaultdict(int)
    mineral_counts = defaultdict(int)

    for record in _TRACES.values():
        risk_counts[record["risk_level"]] += 1
        mineral_counts[record["mineral"]] += 1

    return jsonify({
        "total_records":    len(_TRACES),
        "by_risk_level":    dict(risk_counts),
        "by_mineral":       dict(mineral_counts),
        "cahra_records":    sum(
            1 for r in _TRACES.values()
            if (r.get("origin_country") or "") in _CAHRA_CODES
        ),
        "prohibited_count": risk_counts.get("PROHIBITED", 0),
    })
