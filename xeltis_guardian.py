import uuid
import logging
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request

logger = logging.getLogger("XELTIS_GUARDIAN")

app = Blueprint("xeltis_guardian", __name__)

# ── In-memory audit store (replace with DB in production) ─────────────────────
_AUDITS = {}

# ── CAHRA country codes → names ───────────────────────────────────────────────
CAHRA_COUNTRIES = {
    "CD": "Democratic Republic of the Congo",
    "CF": "Central African Republic",
    "SS": "South Sudan",
    "SO": "Somalia",
    "ML": "Mali",
    "NE": "Niger",
    "BF": "Burkina Faso",
    "MR": "Mauritania",
    "NG": "Nigeria",
    "SD": "Sudan",
    "ET": "Ethiopia",
    "ER": "Eritrea",
}

# ── 25 ESG/Human Rights categories (R01-R25) ─────────────────────────────────
# scoring_weight values sum to 1.0 across all 25 categories
CATEGORIES = [
    {
        "category_id": "R01",
        "name": "Artisanal & Small-Scale Mining (ASM) engagement",
        "oecd_reference": "OECD DDG Step 1 — Establish strong company management systems; Annex II Section A",
        "mandatory": True,
        "evidence_required": [
            "ASM mapping study",
            "Engagement plan with ASM communities",
            "Formal coexistence or relocation agreement",
        ],
        "scoring_weight": 0.045,
        "risk_indicators": [
            "No ASM survey conducted",
            "Active conflict with ASM miners documented",
            "ASM miners displaced without compensation",
        ],
    },
    {
        "category_id": "R02",
        "name": "Child labour prohibition",
        "oecd_reference": "OECD DDG Annex II Section A(1); ILO Convention 138",
        "mandatory": True,
        "evidence_required": [
            "Written child labour prohibition policy",
            "Age verification procedures for all workers",
            "Third-party audit confirming no child labour",
        ],
        "scoring_weight": 0.055,
        "risk_indicators": [
            "No minimum age policy documented",
            "Children observed at mine site",
            "No age verification records",
        ],
    },
    {
        "category_id": "R03",
        "name": "Forced/compulsory labour prohibition",
        "oecd_reference": "OECD DDG Annex II Section A(1); ILO Convention 29",
        "mandatory": True,
        "evidence_required": [
            "Anti-forced labour policy",
            "Freedom of movement confirmation for all workers",
            "Signed employment contracts with termination rights",
        ],
        "scoring_weight": 0.05,
        "risk_indicators": [
            "Workers report debt bondage",
            "Identity documents withheld by employer",
            "Workers unable to terminate employment freely",
        ],
    },
    {
        "category_id": "R04",
        "name": "Worst forms of child labour (ILO Convention 182)",
        "oecd_reference": "OECD DDG Annex II Section A(1); ILO Convention 182",
        "mandatory": True,
        "evidence_required": [
            "Policy explicitly referencing ILO C182 worst forms",
            "Supplier commitment on child trafficking",
            "Incident reporting mechanism for child labour violations",
        ],
        "scoring_weight": 0.045,
        "risk_indicators": [
            "Hazardous work performed by minors",
            "Child trafficking allegations unaddressed",
            "No C182 reference in company policy",
        ],
    },
    {
        "category_id": "R05",
        "name": "Non-state armed group financing",
        "oecd_reference": "OECD DDG Annex II Section A(2); Step 3 — Risk assessment",
        "mandatory": True,
        "evidence_required": [
            "Conflict financing risk assessment",
            "Supply chain mapping to mine of origin",
            "Payments to armed groups screening records",
        ],
        "scoring_weight": 0.055,
        "risk_indicators": [
            "Payments or in-kind transfers to armed groups",
            "Mine site controlled or taxed by NSAG",
            "No conflict financing risk assessment conducted",
        ],
    },
    {
        "category_id": "R06",
        "name": "Public or private security forces conduct",
        "oecd_reference": "OECD DDG Annex II Section A(3); Voluntary Principles on Security and Human Rights",
        "mandatory": True,
        "evidence_required": [
            "Security provider human rights screening records",
            "Security conduct code of conduct signed",
            "Incident log for security-related events",
        ],
        "scoring_weight": 0.04,
        "risk_indicators": [
            "Security forces implicated in human rights abuses",
            "No vetting process for security personnel",
            "Excessive force incidents undocumented",
        ],
    },
    {
        "category_id": "R07",
        "name": "Bribery and corrupt practices",
        "oecd_reference": "OECD DDG Step 1 — Management systems; OECD Anti-Bribery Convention",
        "mandatory": True,
        "evidence_required": [
            "Anti-bribery policy aligned with FCPA/UK Bribery Act",
            "Training records on anti-corruption",
            "Whistleblower protection mechanism",
        ],
        "scoring_weight": 0.04,
        "risk_indicators": [
            "Facilitation payments recorded",
            "Bribery allegations not investigated",
            "No anti-bribery training for procurement staff",
        ],
    },
    {
        "category_id": "R08",
        "name": "Money laundering",
        "oecd_reference": "OECD DDG Step 1 — Annex II; FATF Recommendations",
        "mandatory": True,
        "evidence_required": [
            "AML/KYC procedures for buyers and trading partners",
            "Beneficial ownership disclosure of key suppliers",
            "Suspicious transaction reporting process",
        ],
        "scoring_weight": 0.035,
        "risk_indicators": [
            "Cash-only transactions with no audit trail",
            "Shell company intermediaries in supply chain",
            "No beneficial ownership records",
        ],
    },
    {
        "category_id": "R09",
        "name": "Tax transparency and payments",
        "oecd_reference": "OECD DDG Step 1; EITI Standard",
        "mandatory": False,
        "evidence_required": [
            "EITI report or equivalent tax payment disclosure",
            "Royalty payment records to host government",
            "Country-by-country reporting (if applicable)",
        ],
        "scoring_weight": 0.03,
        "risk_indicators": [
            "Royalties unpaid or disputed by government",
            "No tax transparency disclosure",
            "Transfer pricing arrangements obscuring profit",
        ],
    },
    {
        "category_id": "R10",
        "name": "Environmental impact assessment (EIA)",
        "oecd_reference": "OECD DDG Step 1; IFC Performance Standard 1",
        "mandatory": True,
        "evidence_required": [
            "Approved EIA from competent authority",
            "Environmental management plan",
            "Monitoring reports (semi-annual minimum)",
        ],
        "scoring_weight": 0.045,
        "risk_indicators": [
            "Operations commenced before EIA approval",
            "EIA findings not incorporated into mining plan",
            "No environmental monitoring data available",
        ],
    },
    {
        "category_id": "R11",
        "name": "Biodiversity and protected areas",
        "oecd_reference": "OECD DDG Step 1; IFC Performance Standard 6; CBD",
        "mandatory": True,
        "evidence_required": [
            "Biodiversity baseline survey",
            "Offset or no-net-loss commitments",
            "Protected area proximity assessment",
        ],
        "scoring_weight": 0.035,
        "risk_indicators": [
            "Operations within UNESCO World Heritage Site buffer",
            "Critically endangered species habitat destroyed",
            "No biodiversity survey conducted",
        ],
    },
    {
        "category_id": "R12",
        "name": "Water use and pollution",
        "oecd_reference": "OECD DDG Step 1; IFC Performance Standard 3 & 6",
        "mandatory": True,
        "evidence_required": [
            "Water use permit from competent authority",
            "Effluent discharge monitoring records",
            "Tailings management plan",
        ],
        "scoring_weight": 0.04,
        "risk_indicators": [
            "Tailings dam failure risk unassessed",
            "Downstream community water quality complaints",
            "Permit limits exceeded without remediation",
        ],
    },
    {
        "category_id": "R13",
        "name": "Air quality and dust",
        "oecd_reference": "OECD DDG Step 1; IFC Performance Standard 3",
        "mandatory": False,
        "evidence_required": [
            "Air quality baseline measurements",
            "Dust suppression plan",
            "Community complaint register for dust/air",
        ],
        "scoring_weight": 0.025,
        "risk_indicators": [
            "Silica dust exposure above OSHA/WHO limits",
            "No dust suppression measures on haulage roads",
            "Community respiratory illness cluster reported",
        ],
    },
    {
        "category_id": "R14",
        "name": "Land rights and resettlement",
        "oecd_reference": "OECD DDG Step 1; IFC Performance Standard 5; World Bank OP 4.12",
        "mandatory": True,
        "evidence_required": [
            "Land tenure and customary rights mapping",
            "Resettlement action plan (if applicable)",
            "Compensation payment records",
        ],
        "scoring_weight": 0.04,
        "risk_indicators": [
            "Forced evictions without compensation",
            "Title disputes not legally resolved",
            "Resettlement completed without host community plan",
        ],
    },
    {
        "category_id": "R15",
        "name": "Indigenous peoples' rights (UNDRIP)",
        "oecd_reference": "OECD DDG Step 1; UNDRIP; IFC Performance Standard 7",
        "mandatory": True,
        "evidence_required": [
            "Indigenous peoples identification study",
            "FPIC process records",
            "Benefit-sharing agreement with indigenous communities",
        ],
        "scoring_weight": 0.045,
        "risk_indicators": [
            "Indigenous lands expropriated without FPIC",
            "Sacred sites destroyed or inaccessible",
            "No indigenous peoples identification conducted",
        ],
    },
    {
        "category_id": "R16",
        "name": "Community consultation and consent (FPIC)",
        "oecd_reference": "OECD DDG Step 1; IFC Performance Standard 1 & 7; UNDRIP Art. 32",
        "mandatory": True,
        "evidence_required": [
            "Community consultation records (meeting minutes, attendance)",
            "Consent documentation or objection management plan",
            "Ongoing engagement schedule",
        ],
        "scoring_weight": 0.04,
        "risk_indicators": [
            "Project commenced before community consultation",
            "Consultation process not inclusive of women/minorities",
            "FPIC withheld but project proceeded",
        ],
    },
    {
        "category_id": "R17",
        "name": "Grievance mechanisms",
        "oecd_reference": "OECD DDG Step 5 — Remediation; UN Guiding Principles OP III",
        "mandatory": True,
        "evidence_required": [
            "Operational-level grievance mechanism accessible to community",
            "Grievance log with resolution timelines",
            "Anonymity and non-retaliation guarantees",
        ],
        "scoring_weight": 0.035,
        "risk_indicators": [
            "No grievance mechanism exists",
            "Grievances closed without resolution",
            "Complainants report retaliation",
        ],
    },
    {
        "category_id": "R18",
        "name": "Occupational health and safety",
        "oecd_reference": "OECD DDG Step 1; IFC Performance Standard 2; ILO C176",
        "mandatory": True,
        "evidence_required": [
            "OHS management system (ISO 45001 or equivalent)",
            "Lost-time injury frequency rate (LTIFR) records",
            "Emergency response plan",
        ],
        "scoring_weight": 0.04,
        "risk_indicators": [
            "Fatality rate above industry benchmark",
            "No personal protective equipment provided",
            "Emergency response plan not tested",
        ],
    },
    {
        "category_id": "R19",
        "name": "Worker rights and fair wages",
        "oecd_reference": "OECD DDG Step 1; IFC Performance Standard 2; ILO Core Conventions",
        "mandatory": True,
        "evidence_required": [
            "Employment contracts meeting legal minimum wage",
            "Freedom of association policy",
            "Payroll audit records",
        ],
        "scoring_weight": 0.035,
        "risk_indicators": [
            "Wages below national minimum",
            "Union organizers dismissed",
            "No formal employment contracts",
        ],
    },
    {
        "category_id": "R20",
        "name": "Gender equity",
        "oecd_reference": "OECD DDG Step 1; IFC Performance Standard 2; CEDAW",
        "mandatory": False,
        "evidence_required": [
            "Gender disaggregated workforce data",
            "Sexual harassment prevention policy",
            "Gender action plan or targets",
        ],
        "scoring_weight": 0.03,
        "risk_indicators": [
            "Gender-based violence incidents unreported",
            "Female workers excluded from skilled roles",
            "No sexual harassment reporting channel",
        ],
    },
    {
        "category_id": "R21",
        "name": "Supply chain transparency (1-tier)",
        "oecd_reference": "OECD DDG Step 2 — Map and assess supply chain; Annex II",
        "mandatory": True,
        "evidence_required": [
            "List of direct suppliers with country of origin",
            "Direct supplier due diligence questionnaires",
            "Supplier code of conduct signed by all tier-1",
        ],
        "scoring_weight": 0.04,
        "risk_indicators": [
            "Tier-1 supplier identities unknown",
            "No supplier code of conduct",
            "Direct supplier from CAHRA with no due diligence",
        ],
    },
    {
        "category_id": "R22",
        "name": "Supply chain transparency (2-tier)",
        "oecd_reference": "OECD DDG Step 2 — Extended supply chain mapping",
        "mandatory": False,
        "evidence_required": [
            "Tier-2 supplier mapping",
            "Mine-of-origin traceability data",
            "Third-party supply chain audit",
        ],
        "scoring_weight": 0.03,
        "risk_indicators": [
            "Tier-2 sources unknown in high-risk categories",
            "No mine-of-origin data for 3TG/cobalt",
            "Supply chain audit findings unaddressed",
        ],
    },
    {
        "category_id": "R23",
        "name": "Product certification (RMI, LBMA, etc.)",
        "oecd_reference": "OECD DDG Step 4 — Third-party audit; RMAP/LBMA Good Delivery",
        "mandatory": False,
        "evidence_required": [
            "Valid RMAP, LBMA, RJC, or equivalent certificate",
            "Certification scope covering relevant minerals",
            "Certificate expiry and renewal schedule",
        ],
        "scoring_weight": 0.03,
        "risk_indicators": [
            "Certificate expired with no renewal in progress",
            "Certificate scope excludes key minerals traded",
            "Audit findings from certifier unresolved",
        ],
    },
    {
        "category_id": "R24",
        "name": "Conflict-affected and high-risk areas (CAHRA) screening",
        "oecd_reference": "OECD DDG Step 3 — Risk assessment; Annex II Section B",
        "mandatory": True,
        "evidence_required": [
            "CAHRA designation assessment with rationale",
            "Enhanced due diligence plan for CAHRA operations",
            "Senior management sign-off on CAHRA risk",
        ],
        "scoring_weight": 0.05,
        "risk_indicators": [
            "Operations in CAHRA without enhanced due diligence",
            "CAHRA status not disclosed to buyers",
            "No management escalation path for CAHRA risks",
        ],
    },
    {
        "category_id": "R25",
        "name": "National development contribution (royalties, local hiring)",
        "oecd_reference": "OECD DDG Step 1 — Management systems; EITI",
        "mandatory": False,
        "evidence_required": [
            "Local content policy with targets",
            "Royalty and tax payment schedule",
            "Local procurement spend report",
        ],
        "scoring_weight": 0.03,
        "risk_indicators": [
            "Local hiring below legal minimum",
            "Royalty arrears exceeding 90 days",
            "Local procurement policy absent",
        ],
    },
]

# Build lookup dict for fast access
_CAT_BY_ID = {c["category_id"]: c for c in CATEGORIES}

# Valid status values
_VALID_STATUSES = {"COMPLIANT", "PARTIAL", "NON_COMPLIANT", "NOT_APPLICABLE"}

# OECD step thresholds (score 0-100)
def _oecd_step(score):
    if score >= 90:
        return 5
    if score >= 75:
        return 4
    if score >= 55:
        return 3
    if score >= 35:
        return 2
    return 1


def _category_score(status):
    return {"COMPLIANT": 1.0, "PARTIAL": 0.5, "NON_COMPLIANT": 0.0, "NOT_APPLICABLE": None}.get(status)


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.route("/api/guardian/categories", methods=["GET"])
def list_categories():
    return jsonify({"categories": CATEGORIES, "total": len(CATEGORIES)})


@app.route("/api/guardian/categories/<category_id>", methods=["GET"])
def get_category(category_id):
    cat = _CAT_BY_ID.get(category_id.upper())
    if not cat:
        return jsonify({"error": f"Category {category_id} not found"}), 404
    return jsonify(cat)


@app.route("/api/guardian/audit", methods=["POST"])
def submit_audit():
    body = request.get_json(silent=True) or {}
    project_id    = (body.get("project_id") or "").strip()
    assessor_name = (body.get("assessor_name") or "").strip()
    assessor_org  = (body.get("assessor_org") or "").strip()
    country_code  = (body.get("country_code") or "").strip().upper()
    responses     = body.get("responses") or {}

    if not project_id or not assessor_name or not country_code:
        return jsonify({"error": "project_id, assessor_name, and country_code are required"}), 400

    category_scores = {}
    weighted_total  = 0.0
    risk_flags      = []

    for cat in CATEGORIES:
        cid  = cat["category_id"]
        resp = responses.get(cid) or {}
        status = (resp.get("status") or "").upper()

        if status not in _VALID_STATUSES:
            status = "NON_COMPLIANT"  # treat missing/invalid as non-compliant

        score = _category_score(status)
        category_scores[cid] = {
            "status":         status,
            "score":          score,
            "evidence_links": resp.get("evidence_links") or [],
            "notes":          resp.get("notes") or "",
        }

        # Accumulate weighted score (NOT_APPLICABLE contributes 0 to numerator and denominator)
        if score is not None:
            weighted_total += score * cat["scoring_weight"] * 100

        # Trigger risk indicators on non-compliant or partial
        if status in ("NON_COMPLIANT", "PARTIAL"):
            risk_flags.extend(cat["risk_indicators"])

    cahra_applicable = country_code in CAHRA_COUNTRIES

    # Additional CAHRA risk flag if applicable and R24 is non-compliant
    if cahra_applicable and category_scores.get("R24", {}).get("status") != "COMPLIANT":
        if "Operations in CAHRA without enhanced due diligence" not in risk_flags:
            risk_flags.append("Operations in CAHRA without enhanced due diligence")

    audit_id = str(uuid.uuid4())
    result = {
        "audit_id":        audit_id,
        "project_id":      project_id,
        "assessor_name":   assessor_name,
        "assessor_org":    assessor_org,
        "country_code":    country_code,
        "weighted_total":  round(weighted_total, 2),
        "oecd_step":       _oecd_step(weighted_total),
        "cahra_applicable": cahra_applicable,
        "risk_flags":      list(dict.fromkeys(risk_flags)),  # deduplicate, preserve order
        "category_scores": category_scores,
        "submitted_at":    datetime.now(timezone.utc).isoformat(),
    }
    _AUDITS[audit_id] = result
    logger.info(f"Guardian audit submitted: {audit_id} project={project_id} score={weighted_total:.1f}")

    return jsonify({
        "audit_id":         audit_id,
        "weighted_total":   round(weighted_total, 2),
        "oecd_step":        result["oecd_step"],
        "cahra_applicable": cahra_applicable,
        "risk_flags":       result["risk_flags"],
        "category_scores":  category_scores,
        "submitted_at":     result["submitted_at"],
    })


@app.route("/api/guardian/audit/<audit_id>", methods=["GET"])
def get_audit(audit_id):
    audit = _AUDITS.get(audit_id)
    if not audit:
        return jsonify({"error": "Audit not found"}), 404
    return jsonify(audit)


@app.route("/api/guardian/cahra-countries", methods=["GET"])
def cahra_countries():
    return jsonify({
        "cahra_countries": [{"code": k, "name": v} for k, v in CAHRA_COUNTRIES.items()],
        "total": len(CAHRA_COUNTRIES),
    })
