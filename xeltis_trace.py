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

# ── Configurable commodity framework (20+ minerals) ──────────────────────────
# regulated=True means mandatory due diligence frameworks currently apply.
# Only 3TG, cobalt, and diamond are subject to binding mandatory schemes as of 2026.
# All other entries reflect voluntary or sector-specific guidance only.
COMMODITY_FRAMEWORK = {
    "tantalum": {
        "mineral_id": "tantalum",
        "name": "Tantalum",
        "symbol": "Ta",
        "category": "strategic",
        "regulated": True,
        "applicable_frameworks": ["ITSCI", "RMAP", "EU Conflict Minerals Regulation", "US Dodd-Frank Section 1502"],
        "documentation_requirements": [
            "Mine site registration",
            "Bag-and-tag with ITSCI tags",
            "Chain of custody forms at each trading hub",
            "Smelter/refiner declaration",
            "RMAP-conformant audit report",
        ],
        "risk_level_default": "HIGH",
        "due_diligence_tiers": 5,
    },
    "tungsten": {
        "mineral_id": "tungsten",
        "name": "Tungsten",
        "symbol": "W",
        "category": "strategic",
        "regulated": True,
        "applicable_frameworks": ["ITSCI", "RMAP", "EU Conflict Minerals Regulation", "US Dodd-Frank Section 1502"],
        "documentation_requirements": [
            "Mine site registration",
            "Bag-and-tag with ITSCI tags",
            "Chain of custody forms at each trading hub",
            "Smelter/refiner declaration",
            "RMAP-conformant audit report",
        ],
        "risk_level_default": "HIGH",
        "due_diligence_tiers": 5,
    },
    "tin": {
        "mineral_id": "tin",
        "name": "Tin",
        "symbol": "Sn",
        "category": "strategic",
        "regulated": True,
        "applicable_frameworks": ["ITSCI", "RMAP", "EU Conflict Minerals Regulation", "US Dodd-Frank Section 1502"],
        "documentation_requirements": [
            "Mine site registration",
            "Bag-and-tag with ITSCI tags",
            "Chain of custody forms at each trading hub",
            "Smelter/refiner declaration",
            "RMAP-conformant audit report",
        ],
        "risk_level_default": "HIGH",
        "due_diligence_tiers": 5,
    },
    "gold": {
        "mineral_id": "gold",
        "name": "Gold",
        "symbol": "Au",
        "category": "precious",
        "regulated": True,
        "applicable_frameworks": [
            "ITSCI", "RMAP", "LBMA Responsible Gold", "RJC",
            "EU Conflict Minerals Regulation", "US Dodd-Frank Section 1502",
        ],
        "documentation_requirements": [
            "Mine site registration",
            "Refiner KYC file",
            "LBMA Good Delivery List or RMAP conformance",
            "Chain of custody from mine to refinery",
            "Gold DNA or isotopic fingerprinting (recommended)",
        ],
        "risk_level_default": "HIGH",
        "due_diligence_tiers": 5,
    },
    "cobalt": {
        "mineral_id": "cobalt",
        "name": "Cobalt",
        "symbol": "Co",
        "category": "battery",
        "regulated": True,
        "applicable_frameworks": [
            "OECD DDG", "RMAP Cobalt", "Fair Cobalt Alliance", "EU Battery Regulation 2023/1542",
        ],
        "documentation_requirements": [
            "Mine site GPS coordinates",
            "ASM vs LSM origin declaration",
            "Child labour due diligence (UNICEF/ILO framework)",
            "Processor/refiner supply chain disclosure",
        ],
        "risk_level_default": "HIGH",
        "due_diligence_tiers": 4,
    },
    "diamond": {
        "mineral_id": "diamond",
        "name": "Diamond",
        "symbol": "C (gem)",
        "category": "precious",
        "regulated": True,
        "applicable_frameworks": ["Kimberley Process Certification Scheme (KPCS)", "RJC"],
        "documentation_requirements": [
            "Kimberley Process Certificate",
            "Diamond Dossier or equivalent lot documentation",
            "Country of origin declaration",
        ],
        "risk_level_default": "MEDIUM",
        "due_diligence_tiers": 3,
    },
    "copper": {
        "mineral_id": "copper",
        "name": "Copper",
        "symbol": "Cu",
        "category": "base",
        "regulated": False,
        "applicable_frameworks": ["OECD DDG (voluntary)", "RMI Responsible Minerals Assurance Process"],
        "documentation_requirements": [
            "Mine site identification",
            "Smelter disclosure (voluntary)",
            "Environmental compliance documentation",
        ],
        "risk_level_default": "LOW",
        "due_diligence_tiers": 2,
    },
    "nickel": {
        "mineral_id": "nickel",
        "name": "Nickel",
        "symbol": "Ni",
        "category": "battery",
        "regulated": False,
        "applicable_frameworks": ["OECD DDG (voluntary)", "EU Battery Regulation 2023/1542 (supply chain disclosure)"],
        "documentation_requirements": [
            "Mine site identification",
            "Supply chain disclosure",
            "Environmental and social impact assessment",
        ],
        "risk_level_default": "LOW",
        "due_diligence_tiers": 2,
    },
    "lithium": {
        "mineral_id": "lithium",
        "name": "Lithium",
        "symbol": "Li",
        "category": "battery",
        "regulated": False,
        "applicable_frameworks": ["EU Battery Regulation 2023/1542 (supply chain disclosure)", "IRMA Standard"],
        "documentation_requirements": [
            "Mine site identification",
            "Water use and brine management disclosure",
            "Supply chain traceability to cell manufacturer",
        ],
        "risk_level_default": "LOW",
        "due_diligence_tiers": 2,
    },
    "manganese": {
        "mineral_id": "manganese",
        "name": "Manganese",
        "symbol": "Mn",
        "category": "battery",
        "regulated": False,
        "applicable_frameworks": ["OECD DDG (voluntary)"],
        "documentation_requirements": [
            "Mine site identification",
            "Processor disclosure",
        ],
        "risk_level_default": "LOW",
        "due_diligence_tiers": 1,
    },
    "chromite": {
        "mineral_id": "chromite",
        "name": "Chromite",
        "symbol": "Cr2O3",
        "category": "strategic",
        "regulated": False,
        "applicable_frameworks": ["OECD DDG (voluntary)", "RMI RMAP (voluntary)"],
        "documentation_requirements": [
            "Mine site identification",
            "Ferrochrome smelter declaration",
            "Environmental compliance",
        ],
        "risk_level_default": "MEDIUM",
        "due_diligence_tiers": 2,
    },
    "bauxite": {
        "mineral_id": "bauxite",
        "name": "Bauxite (Aluminium ore)",
        "symbol": "Al2O3",
        "category": "bulk",
        "regulated": False,
        "applicable_frameworks": ["Aluminium Stewardship Initiative (ASI)", "OECD DDG (voluntary)"],
        "documentation_requirements": [
            "Mine site identification",
            "Refinery and smelter disclosure",
            "Land rights and community consent documentation",
        ],
        "risk_level_default": "LOW",
        "due_diligence_tiers": 1,
    },
    "iron_ore": {
        "mineral_id": "iron_ore",
        "name": "Iron Ore",
        "symbol": "Fe2O3",
        "category": "bulk",
        "regulated": False,
        "applicable_frameworks": ["Responsible Steel Standard (voluntary)"],
        "documentation_requirements": [
            "Mine site identification",
            "Grade and quality certificate",
        ],
        "risk_level_default": "LOW",
        "due_diligence_tiers": 1,
    },
    "uranium": {
        "mineral_id": "uranium",
        "name": "Uranium",
        "symbol": "U",
        "category": "radioactive",
        "regulated": False,  # Regulated by nuclear authorities, not conflict-mineral frameworks
        "applicable_frameworks": [
            "IAEA Safeguards",
            "Nuclear Non-Proliferation Treaty obligations",
            "National nuclear regulatory authority licences",
        ],
        "documentation_requirements": [
            "IAEA safeguards declaration",
            "National nuclear authority licence",
            "Yellow cake assay certificate",
            "Radiation protection plan",
            "Export/import permit",
        ],
        "risk_level_default": "HIGH",
        "due_diligence_tiers": 5,
    },
    "vanadium": {
        "mineral_id": "vanadium",
        "name": "Vanadium",
        "symbol": "V",
        "category": "strategic",
        "regulated": False,
        "applicable_frameworks": ["OECD DDG (voluntary)"],
        "documentation_requirements": [
            "Mine site identification",
            "Processor disclosure",
        ],
        "risk_level_default": "LOW",
        "due_diligence_tiers": 1,
    },
    "rare_earth_elements": {
        "mineral_id": "rare_earth_elements",
        "name": "Rare Earth Elements (REE)",
        "symbol": "REE",
        "category": "rare_earth",
        "regulated": False,
        "applicable_frameworks": [
            "OECD DDG (voluntary)",
            "EU Critical Raw Materials Act due diligence (proposed)",
        ],
        "documentation_requirements": [
            "Mine site and processing facility identification",
            "Radioactive tailings management plan (REEs often co-occur with thorium/uranium)",
            "Country of origin declaration",
        ],
        "risk_level_default": "MEDIUM",
        "due_diligence_tiers": 2,
    },
    "platinum_group_metals": {
        "mineral_id": "platinum_group_metals",
        "name": "Platinum Group Metals (PGM)",
        "symbol": "PGM",
        "category": "precious",
        "regulated": False,
        "applicable_frameworks": ["RJC Code of Practices", "LBMA Responsible Platinum & Palladium (voluntary)"],
        "documentation_requirements": [
            "Mine site identification",
            "Refinery disclosure",
            "Chain of custody to end user",
        ],
        "risk_level_default": "MEDIUM",
        "due_diligence_tiers": 3,
    },
    "silver": {
        "mineral_id": "silver",
        "name": "Silver",
        "symbol": "Ag",
        "category": "precious",
        "regulated": False,
        "applicable_frameworks": ["LBMA Responsible Silver (voluntary)", "RJC"],
        "documentation_requirements": [
            "Refiner KYC file",
            "Chain of custody documentation",
        ],
        "risk_level_default": "LOW",
        "due_diligence_tiers": 2,
    },
    "zinc": {
        "mineral_id": "zinc",
        "name": "Zinc",
        "symbol": "Zn",
        "category": "base",
        "regulated": False,
        "applicable_frameworks": ["OECD DDG (voluntary)"],
        "documentation_requirements": [
            "Mine site identification",
            "Smelter disclosure",
        ],
        "risk_level_default": "LOW",
        "due_diligence_tiers": 1,
    },
    "lead": {
        "mineral_id": "lead",
        "name": "Lead",
        "symbol": "Pb",
        "category": "base",
        "regulated": False,
        "applicable_frameworks": ["OECD DDG (voluntary)"],
        "documentation_requirements": [
            "Mine site identification",
            "Smelter disclosure",
            "Environmental compliance (lead is a hazardous substance)",
        ],
        "risk_level_default": "MEDIUM",
        "due_diligence_tiers": 2,
    },
}

# Keep backward-compatible alias for code that references REGULATED_MINERALS directly
REGULATED_MINERALS = {k: v for k, v in COMMODITY_FRAMEWORK.items() if v["regulated"]}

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
    if mineral not in COMMODITY_FRAMEWORK:
        return jsonify({
            "error": (
                f"Mineral '{mineral}' is not in the commodity framework. "
                f"Valid options: {sorted(COMMODITY_FRAMEWORK.keys())}. "
                "To add a custom commodity, use POST /api/trace/commodity first."
            )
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
    """Legacy endpoint: returns regulated minerals only (backward compatible)."""
    return jsonify({"regulated_minerals": REGULATED_MINERALS, "total": len(REGULATED_MINERALS)})


@app.route("/api/trace/commodities", methods=["GET"])
def list_commodities():
    """List all supported commodities — regulated and non-regulated."""
    regulated   = {k: v for k, v in COMMODITY_FRAMEWORK.items() if v["regulated"]}
    unregulated = {k: v for k, v in COMMODITY_FRAMEWORK.items() if not v["regulated"]}
    return jsonify({
        "commodities":          COMMODITY_FRAMEWORK,
        "total":                len(COMMODITY_FRAMEWORK),
        "regulated_count":      len(regulated),
        "unregulated_count":    len(unregulated),
        "categories":           sorted({v["category"] for v in COMMODITY_FRAMEWORK.values()}),
    })


@app.route("/api/trace/commodity", methods=["POST"])
def register_commodity():
    """Register a custom commodity to extend the framework."""
    body = request.get_json(silent=True) or {}
    mineral_id   = (body.get("mineral_id") or "").lower().strip().replace(" ", "_")
    name         = (body.get("name") or "").strip()
    symbol       = (body.get("symbol") or "").strip()
    category     = (body.get("category") or "base").strip()
    regulated    = bool(body.get("regulated", False))
    frameworks   = body.get("applicable_frameworks") or []
    docs         = body.get("documentation_requirements") or []
    risk_default = (body.get("risk_level_default") or "LOW").upper().strip()

    if not mineral_id:
        return jsonify({"error": "mineral_id is required"}), 400
    if not name:
        return jsonify({"error": "name is required"}), 400
    if mineral_id in COMMODITY_FRAMEWORK:
        return jsonify({"error": f"Commodity '{mineral_id}' already exists in the framework"}), 409
    if risk_default not in ("LOW", "MEDIUM", "HIGH"):
        return jsonify({"error": "risk_level_default must be LOW, MEDIUM, or HIGH"}), 400

    COMMODITY_FRAMEWORK[mineral_id] = {
        "mineral_id":               mineral_id,
        "name":                     name,
        "symbol":                   symbol,
        "category":                 category,
        "regulated":                regulated,
        "applicable_frameworks":    frameworks,
        "documentation_requirements": docs,
        "risk_level_default":       risk_default,
        "due_diligence_tiers":      body.get("due_diligence_tiers", 1),
        "custom":                   True,
    }
    logger.info(f"Custom commodity registered: {mineral_id}")
    return jsonify({
        "mineral_id": mineral_id,
        "name":       name,
        "created":    True,
    }), 201


@app.route("/api/trace/<trace_id>/split", methods=["POST"])
def split_consignment(trace_id):
    """
    Split a consignment into two sub-batches.
    weight_a + weight_b must equal the original weight (± 0.001 kg).
    """
    record = _TRACES.get(trace_id)
    if not record:
        return jsonify({"error": "Trace record not found"}), 404

    body     = request.get_json(silent=True) or {}
    weight_a = body.get("weight_a")
    weight_b = body.get("weight_b")

    if weight_a is None or weight_b is None:
        return jsonify({"error": "weight_a and weight_b are required"}), 400

    try:
        weight_a = float(weight_a)
        weight_b = float(weight_b)
    except (TypeError, ValueError):
        return jsonify({"error": "weight_a and weight_b must be numeric"}), 400

    original_weight = record.get("weight_kg")
    if original_weight is None:
        return jsonify({"error": "Original consignment has no weight_kg — cannot reconcile split"}), 400

    total = weight_a + weight_b
    if abs(total - original_weight) > 0.001:
        return jsonify({
            "error": "Weight reconciliation failed",
            "detail": (
                f"weight_a ({weight_a} kg) + weight_b ({weight_b} kg) = {total:.4f} kg, "
                f"but original weight is {original_weight} kg. "
                f"Difference: {abs(total - original_weight):.4f} kg (tolerance ± 0.001 kg)."
            ),
        }), 400

    now = datetime.now(timezone.utc).isoformat()

    def _make_sub(label, weight):
        sub_id = str(uuid.uuid4())
        sub = {**record,
               "trace_id":        sub_id,
               "weight_kg":       weight,
               "parent_trace_id": trace_id,
               "split_label":     label,
               "registered_at":   now,
               "chain_of_custody": list(record.get("chain_of_custody", [])),
               "flags":           list(record.get("flags", [])),
        }
        sub["flags"].append(f"Split from parent consignment {trace_id} — {label}")
        _TRACES[sub_id] = sub
        return sub_id

    id_a = _make_sub("A", weight_a)
    id_b = _make_sub("B", weight_b)

    record["split_into"] = [id_a, id_b]
    record["split_at"]   = now

    logger.info(f"Consignment {trace_id} split into {id_a} ({weight_a} kg) and {id_b} ({weight_b} kg)")
    return jsonify({
        "parent_trace_id":    trace_id,
        "batch_a":            {"trace_id": id_a, "weight_kg": weight_a},
        "batch_b":            {"trace_id": id_b, "weight_kg": weight_b},
        "reconciliation_ok":  True,
        "split_at":           now,
    }), 201


@app.route("/api/trace/batch-merge", methods=["POST"])
def batch_merge():
    """
    Merge multiple trace records into a consolidated batch.
    All records must share the same mineral and origin_country.
    Total weight is computed automatically.
    """
    body      = request.get_json(silent=True) or {}
    trace_ids = body.get("trace_ids") or []
    actor     = (body.get("actor") or "").strip()

    if len(trace_ids) < 2:
        return jsonify({"error": "At least two trace_ids are required for a merge"}), 400
    if not actor:
        return jsonify({"error": "actor is required"}), 400

    records = []
    missing = []
    for tid in trace_ids:
        r = _TRACES.get(str(tid))
        if r:
            records.append(r)
        else:
            missing.append(tid)

    if missing:
        return jsonify({"error": "Some trace_ids not found", "missing": missing}), 404

    # Validate same mineral
    minerals = {r["mineral"] for r in records}
    if len(minerals) > 1:
        return jsonify({
            "error": "Cannot merge consignments of different minerals",
            "minerals_found": sorted(minerals),
        }), 400

    # Validate same origin
    origins = {r.get("origin_country") for r in records}
    if len(origins) > 1:
        return jsonify({
            "error": "Cannot merge consignments from different origin countries",
            "origins_found": sorted(str(o) for o in origins),
        }), 400

    # Check all weights are present
    weights = []
    for r in records:
        if r.get("weight_kg") is None:
            return jsonify({
                "error": f"Consignment {r['trace_id']} has no weight_kg — cannot compute merge total",
            }), 400
        weights.append(float(r["weight_kg"]))

    total_weight = sum(weights)
    mineral      = records[0]["mineral"]
    origin       = records[0].get("origin_country")
    now          = datetime.now(timezone.utc).isoformat()

    merged_id = str(uuid.uuid4())

    # Collect all certifications (deduplicated by certificate_number)
    seen_certs = set()
    merged_certs = []
    for r in records:
        for c in (r.get("certifications") or []):
            key = c.get("certificate_number") or str(c)
            if key not in seen_certs:
                seen_certs.add(key)
                merged_certs.append(c)

    merged_coc = []
    for r in records:
        merged_coc.extend(r.get("chain_of_custody") or [])
    merged_coc.append({
        "actor":    actor,
        "action":   "BATCH_MERGED",
        "timestamp": now,
        "location": "",
        "verification_method": "system",
    })

    documentation_complete = bool(origin and mineral)
    risk_level = _classify_risk(origin, merged_certs, documentation_complete)
    flags      = _auto_flags(origin, merged_certs, mineral)
    flags.append(f"Merged from {len(records)} consignments: {', '.join(trace_ids)}")

    merged_record = {
        "trace_id":         merged_id,
        "project_id":       records[0].get("project_id"),
        "mineral":          mineral,
        "origin_country":   origin,
        "mine_site_id":     records[0].get("mine_site_id", ""),
        "mine_site_name":   records[0].get("mine_site_name", ""),
        "production_date":  now[:10],
        "weight_kg":        total_weight,
        "assay_grade":      None,
        "bag_tag_numbers":  [],
        "chain_of_custody": merged_coc,
        "certifications":   merged_certs,
        "risk_level":       risk_level,
        "flags":            flags,
        "registered_at":    now,
        "merged_from":      trace_ids,
        "component_weights": dict(zip(trace_ids, weights)),
    }
    _TRACES[merged_id] = merged_record
    logger.info(f"Batch merge: {len(records)} consignments → {merged_id} ({total_weight} kg {mineral})")

    return jsonify({
        "merged_trace_id":   merged_id,
        "mineral":           mineral,
        "origin_country":    origin,
        "total_weight_kg":   total_weight,
        "source_count":      len(records),
        "source_trace_ids":  trace_ids,
        "risk_level":        risk_level,
        "registered_at":     now,
    }), 201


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
