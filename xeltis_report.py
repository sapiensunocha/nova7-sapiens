"""
xeltis_report.py — XELTIS Unified Report Engine.

Generates structured report data for JORC, NI 43-101, XELTIS STANDARD,
and ESG compliance reports from aggregated scan and project data.
Report content is data-driven — no fabricated values, no LLM-generated findings.
"""

import uuid
import math
import logging
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify

logger = logging.getLogger("XELTIS_REPORT")
report_app = Blueprint("report", __name__)

_reports: dict = {}  # report_id → report record

# ─── Report type catalogue ───────────────────────────────────────────────────

REPORT_TYPES = {
    "JORC_2012": {
        "name": "JORC Code 2012 — Australasian Resources Report",
        "standard": "JORC 2012",
        "jurisdiction": ["AU", "NZ", "ZA", "GH", "ZM", "TZ", "CD"],
        "mandatory_sections": [
            "Executive Summary",
            "Project Location and Access",
            "Geological Setting",
            "Exploration History",
            "Geological Interpretation",
            "Drilling and Sampling",
            "Data Quality and QAQC",
            "Mineral Resource Estimate",
            "Modifying Factors",
            "Competent Person Statement",
        ],
        "appendices": [
            "Drill Collar Table",
            "Assay Results Table",
            "Geological Map",
            "Resource Classification Plan",
        ],
    },
    "NI_43101": {
        "name": "NI 43-101 — Canadian Securities Mineral Property Technical Report",
        "standard": "NI 43-101",
        "jurisdiction": ["CA", "US"],
        "mandatory_sections": [
            "Executive Summary",
            "Introduction and Terms of Reference",
            "Reliance on Other Experts",
            "Property Description and Location",
            "Accessibility, Climate, Local Resources, Infrastructure and Physiography",
            "History",
            "Geological Setting and Mineralisation",
            "Deposit Types",
            "Exploration",
            "Drilling",
            "Sample Preparation, Analyses and Security",
            "Data Verification",
            "Mineral Processing and Metallurgical Testing",
            "Mineral Resource Estimates",
            "Mineral Reserve Estimates",
            "Mining Methods",
            "Recovery Methods",
            "Project Infrastructure",
            "Market Studies and Contracts",
            "Environmental Studies, Permitting and Plans",
            "Capital and Operating Costs",
            "Economic Analysis",
            "Adjacent Properties",
            "Other Relevant Data and Information",
            "Interpretations and Conclusions",
            "Recommendations",
            "References",
            "Certificates and Consents of Qualified Persons",
        ],
        "appendices": [
            "Property Location Map",
            "Geological Map",
            "Drill Collar and Survey Data",
            "Assay Certificates",
            "Laboratory QAQC Reports",
            "Resource Block Model Parameters",
            "Economic Model Inputs",
            "Environmental Baseline Summary",
        ],
    },
    "XELTIS_STANDARD": {
        "name": "XELTIS STANDARD — Comprehensive Mineral Intelligence Report",
        "standard": "XELTIS-2026",
        "jurisdiction": ["*"],
        "mandatory_sections": [
            "Executive Summary",
            "Project Overview and Qualification Status",
            "Satellite Remote Sensing Analysis",
            "Spectral Mineral Indicators",
            "Multi-Criteria Decision Analysis (MCDA)",
            "Geological Interpretation",
            "Field Verification Summary",
            "Drillhole Data and Composites",
            "Mineral Resource Classification",
            "Financial Analysis (NPV/IRR/Monte Carlo)",
            "ESG and Human Rights Assessment",
            "Supply Chain Traceability",
            "XELTIS STANDARD Pillar Scores",
            "Workflow Stage and Evidence Register",
            "Risk Register (R01-R25)",
            "Qualification Barriers (QB01-QB20)",
            "Recommendations",
            "Competent Person / Qualified Person Declarations",
            "References",
            "Certificate of Assurance",
        ],
        "appendices": [
            "Satellite Image Archive",
            "Spectral Index Maps",
            "Change Detection Analysis",
            "MCDA Weight Table",
            "Drillhole Collar and Survey Table",
            "Assay Data Table",
            "Block Model Parameters",
            "Financial Model Inputs and Assumptions",
            "Monte Carlo Simulation Results",
            "ESG Category Scores",
            "Traceability Chain Records",
            "Evidence Register",
            "XELTIS Standard Criteria Assessment",
            "Qualification Barrier Checklist",
            "Workflow History Log",
            "GEE Data Provenance",
            "SAR Preprocessing Parameters",
            "IGRF Global Core Field Reference Values",  # IGRF is a global geomagnetic reference model, not deposit-scale
            "Risk Register Detail",
            "Mineral Processing Parameters",
            "Water Balance",
            "Tailings Management Plan",
            "Rehabilitation Bond Estimate",
            "Community Consultation Records",
            "Indigenous Rights Assessment",
            "Grievance Register",
            "Occupational Health and Safety Plan",
            "Environmental Management Plan",
            "Permit Status Register",
            "Laboratory QAQC Summary",
            "Qualified Person Certificates",
            "Glossary of Terms",
            "Abbreviations",
            "Index",
        ],
    },
    "ESG_DISCLOSURE": {
        "name": "ESG and Responsible Mining Disclosure Report",
        "standard": "OECD-DDG + GRI 207",
        "jurisdiction": ["*"],
        "mandatory_sections": [
            "Executive Summary",
            "Corporate Governance",
            "OECD Five-Step Due Diligence",
            "Human Rights Risk Assessment",
            "Environmental Management",
            "Community Relations and Social Performance",
            "Supply Chain Due Diligence",
            "Conflict Minerals Compliance",
            "Grievance and Remedy Mechanisms",
            "Performance Data Summary",
        ],
        "appendices": [
            "CAHRA Country Assessment",
            "Site-Level ESG Scorecard",
            "Third-Party Audit Findings",
            "Community Investment Log",
            "Environmental Incidents Register",
        ],
    },
}

# ─── Section content builders ────────────────────────────────────────────────

def _build_executive_summary(project_data, scan_data, financial_data):
    scan = scan_data or {}
    fin = financial_data or {}
    analysis = scan.get("analysis", {})
    indicators = analysis.get("Indicators", {})

    summary = {
        "project_name": project_data.get("project_name", "Unnamed Project"),
        "commodity": project_data.get("commodity", "Unknown"),
        "country": project_data.get("country", "Unknown"),
        "report_date": datetime.now(timezone.utc).date().isoformat(),
        "scan_confidence_pct": analysis.get("Confidence"),
        "deposit_type": indicators.get("Deposit_Type"),
        "iron_oxide_index": indicators.get("Iron"),
        "silica_index": indicators.get("Silica"),
        "depth_estimate_m": scan.get("Depth_Estimate", {}).get("Depth_m"),
        "estimated_tonnes": scan.get("Depth_Estimate", {}).get("Estimated_Tonnes"),
        "npv_p50_musd": fin.get("npv_p50_musd"),
        "irr_pct": fin.get("irr_pct"),
        "payback_years": fin.get("payback_years"),
        "data_sources": ["Sentinel-2 SR (ESA Copernicus)", "Sentinel-1 GRD IW (ESA)",
                         "USGS SRTM DEM", "ASTER GED"],
        "caveats": [
            "Spectral indices are exploration proxies only — not direct mineral identification.",
            "Resource estimates require independent Competent/Qualified Person verification.",
            "Financial projections are illustrative; commodity prices are volatile.",
            "No physical field sampling data has been incorporated unless explicitly provided.",
        ],
    }
    return summary


def _build_spectral_section(scan_data):
    if not scan_data:
        return {"status": "NO_SCAN_DATA", "message": "Run /api/analyze to generate spectral indices."}
    analysis = scan_data.get("analysis", {})
    indicators = analysis.get("Indicators", {})
    return {
        "data_source": "Sentinel-2 SR Harmonized (COPERNICUS/S2_SR_HARMONIZED)",
        "cloud_masking": "QA60 bit 10 (opaque cloud) + bit 11 (cirrus) + SCL class 3 (cloud shadow)",
        "composite_method": "Median composite, dynamic date range",
        "indices_computed": {
            "Iron_Oxide": {
                "formula": "B4 / B2",
                "value": indicators.get("Iron"),
                "interpretation": "Fe-oxide surface expression proxy; values >1.0 indicate iron-stained alteration",
                "reference": "Loughlin 1991; Sabins 1999",
            },
            "Hydroxyl_Index": {
                "formula": "B11 / B12",
                "value": indicators.get("Clay"),
                "interpretation": "Clay/hydroxyl mineral proxy (ASTER CMR equivalent); phyllosilicate/carbonate alteration",
                "reference": "USGS Spectral Library v7; Crosta et al. 2003",
            },
            "Silica_Index": {
                "formula": "B12 / B11",
                "value": indicators.get("Silica"),
                "interpretation": "Silicification proxy; high values indicate quartz-flooded zones",
                "reference": "Kaufmann & Drury 1984",
            },
            "NDVI": {
                "formula": "(B8 - B4) / (B8 + B4)",
                "value": indicators.get("NDVI"),
                "interpretation": "Vegetation density; low NDVI over non-vegetated terrain may indicate bare rock/soil",
                "note": "NOT a mineral indicator — vegetation stress in isolation has no mineralogical meaning",
            },
        },
        "mcda_confidence_pct": analysis.get("Confidence"),
        "deposit_type_inferred": indicators.get("Deposit_Type"),
        "limitations": [
            "Canopy cover suppresses spectral signal from underlying rock.",
            "Soil moisture and seasonality affect SWIR bands (B11, B12).",
            "Spatial resolution 20m (B11, B12) limits sub-outcrop mapping.",
            "Field calibration required before resource classification.",
        ],
    }


def _build_financial_section(financial_data):
    if not financial_data:
        return {"status": "NO_FINANCIAL_DATA",
                "message": "Run /api/financial/economics to generate financial projections."}
    return {
        "methodology": "Discounted Cash Flow (DCF) with Monte Carlo sensitivity",
        "irr_method": "Newton-Raphson iteration (bisection fallback), tolerance 1e-6",
        "monte_carlo_runs": 5000,
        "uncertainty_parameters": {
            "commodity_price": "±30% triangular distribution",
            "recovery_rate": "±5pp triangular",
            "capex": "±25% triangular",
            "opex": "±20% triangular",
        },
        "results": financial_data,
        "disclaimer": (
            "Financial projections are for illustrative purposes only. "
            "Commodity prices used are spot prices at time of analysis and are highly volatile. "
            "Independent technical and financial review required before investment decisions."
        ),
    }


# ─── Endpoints ───────────────────────────────────────────────────────────────

@report_app.route("/api/report/types", methods=["GET"])
def report_types():
    return jsonify({
        rt: {
            "name": v["name"],
            "standard": v["standard"],
            "section_count": len(v["mandatory_sections"]),
            "appendix_count": len(v["appendices"]),
            "jurisdiction": v["jurisdiction"],
        }
        for rt, v in REPORT_TYPES.items()
    })


@report_app.route("/api/report/template/<report_type>", methods=["GET"])
def report_template(report_type):
    rt = report_type.upper()
    if rt not in REPORT_TYPES:
        return jsonify({"error": f"Unknown report_type. Valid: {list(REPORT_TYPES.keys())}"}), 404
    return jsonify(REPORT_TYPES[rt])


@report_app.route("/api/report/generate", methods=["POST"])
def generate_report():
    body = request.get_json(silent=True) or {}
    report_type = body.get("report_type", "XELTIS_STANDARD").upper()
    project_data = body.get("project", {})
    scan_data = body.get("scan_data")
    financial_data = body.get("financial_data")
    esg_data = body.get("esg_data")
    drillhole_data = body.get("drillhole_data")
    workflow_data = body.get("workflow_data")
    evidence_data = body.get("evidence_data")
    assurance_data = body.get("assurance_data")

    if report_type not in REPORT_TYPES:
        return jsonify({"error": f"Unknown report_type. Valid: {list(REPORT_TYPES.keys())}"}), 400

    template = REPORT_TYPES[report_type]
    report_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()

    sections = {}
    data_completeness = {}

    for section_name in template["mandatory_sections"]:
        key = section_name.lower().replace(" ", "_").replace("/", "_").replace("(", "").replace(")", "").replace(",", "").replace("-", "_")

        if "executive_summary" in key:
            sections[section_name] = _build_executive_summary(project_data, scan_data, financial_data)
            data_completeness[section_name] = "POPULATED" if scan_data else "STUB"

        elif "spectral" in key or "satellite" in key:
            sections[section_name] = _build_spectral_section(scan_data)
            data_completeness[section_name] = "POPULATED" if scan_data else "STUB"

        elif "financial" in key or "economic" in key or "npv" in key or "irr" in key:
            sections[section_name] = _build_financial_section(financial_data)
            data_completeness[section_name] = "POPULATED" if financial_data else "STUB"

        elif "esg" in key or "human_rights" in key or "guardian" in key:
            sections[section_name] = esg_data or {"status": "STUB", "message": "Run /api/guardian/audit to generate ESG assessment."}
            data_completeness[section_name] = "POPULATED" if esg_data else "STUB"

        elif "drillhole" in key or "drilling" in key or "sample" in key:
            sections[section_name] = drillhole_data or {"status": "STUB", "message": "Submit drillhole data via /api/drillhole endpoints."}
            data_completeness[section_name] = "POPULATED" if drillhole_data else "STUB"

        elif "workflow" in key or "evidence" in key:
            sections[section_name] = workflow_data or {"status": "STUB", "message": "Project workflow data via /api/workflow endpoints."}
            data_completeness[section_name] = "POPULATED" if workflow_data else "STUB"

        elif "assurance" in key or "qualification" in key or "certificate" in key:
            sections[section_name] = assurance_data or {"status": "STUB", "message": "Assurance review via /api/assurance endpoints."}
            data_completeness[section_name] = "POPULATED" if assurance_data else "STUB"

        elif "traceability" in key or "supply_chain" in key:
            sections[section_name] = {"status": "STUB", "message": "Traceability data via /api/trace endpoints."}
            data_completeness[section_name] = "STUB"

        elif "geological" in key or "mineralisation" in key or "deposit" in key:
            geo = {}
            if scan_data:
                analysis = scan_data.get("analysis", {})
                geo = {
                    "deposit_type": analysis.get("Indicators", {}).get("Deposit_Type"),
                    "structural_complexity": analysis.get("Indicators", {}).get("Structure"),
                    "active_tuning_profile": analysis.get("Indicators", {}).get("Active_Tuning_Profile"),
                    "data_source": "Sentinel-2 + Sentinel-1 spectral-structural analysis",
                    "note": "Geological interpretation from remote sensing is indicative only. Field mapping required.",
                }
            sections[section_name] = geo or {"status": "STUB", "message": "Geological data from /api/analyze."}
            data_completeness[section_name] = "POPULATED" if geo else "STUB"

        else:
            sections[section_name] = {
                "status": "STUB",
                "message": f"Section '{section_name}' — provide data in POST body under appropriate key.",
            }
            data_completeness[section_name] = "STUB"

    populated = sum(1 for v in data_completeness.values() if v == "POPULATED")
    total = len(data_completeness)
    completeness_pct = round(100 * populated / max(1, total), 1)

    report = {
        "report_id": report_id,
        "report_type": report_type,
        "standard": template["standard"],
        "project": project_data,
        "generated_at": now,
        "completeness_pct": completeness_pct,
        "sections_populated": populated,
        "sections_total": total,
        "data_completeness": data_completeness,
        "sections": sections,
        "appendix_list": template["appendices"],
        "disclaimer": (
            "This report was generated by the XELTIS platform from satellite remote sensing data "
            "and user-submitted project information. It does not constitute a Competent Person Report "
            "(JORC) or Qualified Person Technical Report (NI 43-101) unless signed by an appropriately "
            "qualified and independent professional. All resource estimates and financial projections are "
            "preliminary and require independent verification before use in investment decisions or "
            "securities filings."
        ),
    }

    _reports[report_id] = report
    return jsonify({
        "report_id": report_id,
        "completeness_pct": completeness_pct,
        "sections_populated": populated,
        "sections_total": total,
        "report_type": report_type,
        "generated_at": now,
    }), 201


@report_app.route("/api/report/<report_id>", methods=["GET"])
def get_report(report_id):
    report = _reports.get(report_id)
    if not report:
        return jsonify({"error": "Report not found"}), 404
    section = request.args.get("section")
    if section:
        content = report["sections"].get(section)
        if content is None:
            return jsonify({"error": f"Section '{section}' not found in report"}), 404
        return jsonify({"report_id": report_id, "section": section, "content": content})
    return jsonify(report)


@report_app.route("/api/report/<report_id>/sections", methods=["GET"])
def list_sections(report_id):
    report = _reports.get(report_id)
    if not report:
        return jsonify({"error": "Report not found"}), 404
    return jsonify({
        "report_id": report_id,
        "report_type": report["report_type"],
        "completeness_pct": report["completeness_pct"],
        "sections": report["data_completeness"],
        "appendix_list": report["appendix_list"],
    })


@report_app.route("/api/report/generate_all", methods=["POST"])
def generate_all_reports():
    """Generate JORC_2012, NI_43101, and XELTIS_STANDARD from one payload.
    Returns all three report IDs and completeness scores without repeating analysis.
    """
    body = request.get_json(silent=True) or {}
    project_data   = body.get("project", {})
    scan_data      = body.get("scan_data")
    financial_data = body.get("financial_data")
    esg_data       = body.get("esg_data")
    drillhole_data = body.get("drillhole_data")
    workflow_data  = body.get("workflow_data")
    evidence_data  = body.get("evidence_data")
    assurance_data = body.get("assurance_data")

    results = {}
    for rt in ["JORC_2012", "NI_43101", "XELTIS_STANDARD"]:
        template = REPORT_TYPES[rt]
        report_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        sections = {}
        data_completeness = {}

        for section_name in template["mandatory_sections"]:
            key = section_name.lower().replace(" ", "_").replace("/", "_").replace("(", "").replace(")", "").replace(",", "").replace("-", "_")
            if "executive_summary" in key:
                sections[section_name] = _build_executive_summary(project_data, scan_data, financial_data)
                data_completeness[section_name] = "POPULATED" if scan_data else "STUB"
            elif "spectral" in key or "satellite" in key:
                sections[section_name] = _build_spectral_section(scan_data)
                data_completeness[section_name] = "POPULATED" if scan_data else "STUB"
            elif "financial" in key or "economic" in key or "npv" in key or "irr" in key:
                sections[section_name] = _build_financial_section(financial_data)
                data_completeness[section_name] = "POPULATED" if financial_data else "STUB"
            elif "esg" in key or "human_rights" in key or "guardian" in key:
                sections[section_name] = esg_data or {"status": "STUB"}
                data_completeness[section_name] = "POPULATED" if esg_data else "STUB"
            elif "drillhole" in key or "drilling" in key or "sample" in key:
                sections[section_name] = drillhole_data or {"status": "STUB"}
                data_completeness[section_name] = "POPULATED" if drillhole_data else "STUB"
            elif "workflow" in key or "evidence" in key:
                sections[section_name] = workflow_data or {"status": "STUB"}
                data_completeness[section_name] = "POPULATED" if workflow_data else "STUB"
            elif "assurance" in key or "qualification" in key or "certificate" in key:
                sections[section_name] = assurance_data or {"status": "STUB"}
                data_completeness[section_name] = "POPULATED" if assurance_data else "STUB"
            elif "geological" in key or "mineralisation" in key or "deposit" in key:
                geo = {}
                if scan_data:
                    analysis = scan_data.get("analysis", {})
                    geo = {
                        "deposit_type": analysis.get("Indicators", {}).get("Deposit_Type"),
                        "structural_complexity": analysis.get("Indicators", {}).get("Structure"),
                        "data_source": "Sentinel-2 + Sentinel-1 spectral-structural analysis",
                    }
                sections[section_name] = geo or {"status": "STUB"}
                data_completeness[section_name] = "POPULATED" if geo else "STUB"
            else:
                sections[section_name] = {"status": "STUB"}
                data_completeness[section_name] = "STUB"

        populated = sum(1 for v in data_completeness.values() if v == "POPULATED")
        total = len(data_completeness)
        completeness_pct = round(100 * populated / max(1, total), 1)

        report = {
            "report_id": report_id,
            "report_type": rt,
            "standard": template["standard"],
            "project": project_data,
            "generated_at": now,
            "completeness_pct": completeness_pct,
            "sections_populated": populated,
            "sections_total": total,
            "data_completeness": data_completeness,
            "sections": sections,
            "appendix_list": template["appendices"],
            "disclaimer": (
                "Generated by XELTIS from satellite remote sensing data. "
                "Requires independent Competent/Qualified Person verification before regulatory submission."
            ),
        }
        _reports[report_id] = report
        results[rt] = {
            "report_id": report_id,
            "standard": template["standard"],
            "completeness_pct": completeness_pct,
            "sections_populated": populated,
            "sections_total": total,
            "generated_at": now,
            "flagship": rt == "XELTIS_STANDARD",
        }

    return jsonify({
        "reports": results,
        "scan_data_used": bool(scan_data),
        "note": "All three reports generated from a single analysis. Retrieve each with GET /api/report/<report_id>.",
    }), 201


@report_app.route("/api/report/list", methods=["GET"])
def list_reports():
    return jsonify({
        "count": len(_reports),
        "reports": [
            {
                "report_id": r["report_id"],
                "report_type": r["report_type"],
                "project_name": r["project"].get("project_name"),
                "completeness_pct": r["completeness_pct"],
                "generated_at": r["generated_at"],
            }
            for r in _reports.values()
        ],
    })
