"""
xeltis_workflow.py — XELTIS STANDARD: 20-Stage Exploration Lifecycle State Machine
Flask Blueprint — register in app.py via merge_apps / register_blueprint
"""
import os
import logging
import uuid
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request
import requests as _http

logger = logging.getLogger("XELTIS_WORKFLOW")

app = Blueprint("xeltis_workflow", __name__)

_SB_URL = os.environ.get("SUPABASE_URL", "")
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


# In-memory project store (fallback when Supabase tables not provisioned)
_PROJECTS_MEM: dict = {}


# ── 20 Lifecycle Stages ───────────────────────────────────────────────────────

STAGES = [
    "PROSPECTING",
    "TARGET_GENERATION",
    "PRELIMINARY_ASSESSMENT",
    "DESKTOP_STUDY",
    "FIELD_RECONNAISSANCE",
    "GEOPHYSICAL_SURVEY",
    "GEOCHEMICAL_SURVEY",
    "GEOLOGICAL_MAPPING",
    "DRILLING_PROGRAM",
    "SAMPLE_ANALYSIS",
    "RESOURCE_ESTIMATION",
    "SCOPING_STUDY",
    "PEA",
    "PREFEASIBILITY",
    "FEASIBILITY",
    "PERMITTING",
    "CONSTRUCTION",
    "COMMISSIONING",
    "PRODUCTION",
    "CLOSURE",
]

STAGE_INDEX = {s: i for i, s in enumerate(STAGES)}

# ── 13 Workflow Statuses ──────────────────────────────────────────────────────

STATUSES = [
    "PENDING",
    "IN_PROGRESS",
    "BLOCKED",
    "AWAITING_EVIDENCE",
    "AWAITING_PROFESSIONAL_REVIEW",
    "PROFESSIONAL_REVIEW_PASSED",
    "PROFESSIONAL_REVIEW_FAILED",
    "AWAITING_REGULATORY_APPROVAL",
    "REGULATORY_APPROVED",
    "REGULATORY_REJECTED",
    "COMPLETED",
    "SUPERSEDED",
    "ARCHIVED",
]

STATUS_SET = set(STATUSES)

# ── Evidence requirements per stage transition ────────────────────────────────
# Key: (from_stage, to_stage), Value: list of required evidence_types

TRANSITION_EVIDENCE = {
    ("PROSPECTING", "TARGET_GENERATION"): ["SATELLITE_SCAN"],
    ("TARGET_GENERATION", "PRELIMINARY_ASSESSMENT"): ["SATELLITE_SCAN", "SURVEY_REPORT"],
    ("PRELIMINARY_ASSESSMENT", "DESKTOP_STUDY"): ["SURVEY_REPORT"],
    ("DESKTOP_STUDY", "FIELD_RECONNAISSANCE"): ["SURVEY_REPORT"],
    ("FIELD_RECONNAISSANCE", "GEOPHYSICAL_SURVEY"): ["FIELD_SAMPLE", "SURVEY_REPORT"],
    ("GEOPHYSICAL_SURVEY", "GEOCHEMICAL_SURVEY"): ["SURVEY_REPORT"],
    ("GEOCHEMICAL_SURVEY", "GEOLOGICAL_MAPPING"): ["FIELD_SAMPLE", "ASSAY_CERTIFICATE"],
    ("GEOLOGICAL_MAPPING", "DRILLING_PROGRAM"): ["SURVEY_REPORT", "QUALIFIED_PERSON_REPORT"],
    ("DRILLING_PROGRAM", "SAMPLE_ANALYSIS"): ["DRILL_CORE", "CHAIN_OF_CUSTODY"],
    ("SAMPLE_ANALYSIS", "RESOURCE_ESTIMATION"): ["ASSAY_CERTIFICATE", "CHAIN_OF_CUSTODY"],
    ("RESOURCE_ESTIMATION", "SCOPING_STUDY"): ["QUALIFIED_PERSON_REPORT"],
    ("SCOPING_STUDY", "PEA"): ["QUALIFIED_PERSON_REPORT", "SURVEY_REPORT"],
    ("PEA", "PREFEASIBILITY"): ["QUALIFIED_PERSON_REPORT"],
    ("PREFEASIBILITY", "FEASIBILITY"): ["QUALIFIED_PERSON_REPORT", "ESG_ASSESSMENT"],
    ("FEASIBILITY", "PERMITTING"): ["QUALIFIED_PERSON_REPORT", "ESG_ASSESSMENT", "COMMUNITY_CONSENT"],
    ("PERMITTING", "CONSTRUCTION"): ["REGULATORY_PERMIT", "COMMUNITY_CONSENT"],
    ("CONSTRUCTION", "COMMISSIONING"): ["REGULATORY_PERMIT", "THIRD_PARTY_AUDIT"],
    ("COMMISSIONING", "PRODUCTION"): ["REGULATORY_PERMIT"],
    ("PRODUCTION", "CLOSURE"): ["REGULATORY_PERMIT", "ESG_ASSESSMENT", "COMMUNITY_CONSENT"],
}

# ── Valid backward transitions (re-work loops) ────────────────────────────────

BACKWARD_TRANSITIONS = {
    "SAMPLE_ANALYSIS": "DRILLING_PROGRAM",
    "RESOURCE_ESTIMATION": "SAMPLE_ANALYSIS",
    "PEA": "SCOPING_STUDY",
    "PREFEASIBILITY": "PEA",
    "FEASIBILITY": "PREFEASIBILITY",
}


def _is_valid_transition(from_stage, to_stage):
    """Returns (valid: bool, required_evidence: list)."""
    # Forward by exactly one step
    fi = STAGE_INDEX.get(from_stage)
    ti = STAGE_INDEX.get(to_stage)
    if fi is None or ti is None:
        return False, []

    if ti == fi + 1:
        required = TRANSITION_EVIDENCE.get((from_stage, to_stage), [])
        return True, required

    # Allowed backward transitions
    if BACKWARD_TRANSITIONS.get(from_stage) == to_stage:
        return True, []

    return False, []


# ── REST Endpoints ────────────────────────────────────────────────────────────

@app.route("/api/workflow/project", methods=["POST"])
def create_project():
    try:
        body = request.get_json(silent=True) or {}
        name = body.get("name")
        if not name:
            return jsonify({"error": "name is required"}), 400

        project_id = str(uuid.uuid4())
        payload = {
            "id": project_id,
            "name": name,
            "coordinates": body.get("coordinates"),
            "mineral_target": body.get("mineral_target", ""),
            "deposit_type": body.get("deposit_type", ""),
            "current_stage": "PROSPECTING",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "created_by": body.get("created_by", "system"),
        }

        result = _sb_post("xeltis_projects", payload)
        project = result[0] if isinstance(result, list) else result
        # Keep in-memory copy as fallback
        _PROJECTS_MEM[project_id] = payload

        try:
            history_payload = {
                "id": str(uuid.uuid4()), "project_id": project_id,
                "from_stage": None, "to_stage": "PROSPECTING", "status": "IN_PROGRESS",
                "changed_at": datetime.now(timezone.utc).isoformat(),
                "changed_by": body.get("created_by", "system"), "notes": "Project created",
            }
            _sb_post("xeltis_workflow_history", history_payload)
        except Exception:
            pass  # history is non-critical

        return jsonify({"project": project}), 201
    except Exception as e:
        logger.error(f"create_project error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/workflow/project/<project_id>", methods=["GET"])
def get_project(project_id):
    try:
        result = _sb_get("xeltis_projects", {"id": f"eq.{project_id}"})
        if not result and project_id in _PROJECTS_MEM:
            result = [_PROJECTS_MEM[project_id]]
        if not result:
            return jsonify({"error": "Project not found"}), 404

        project = result[0]
        current_stage = project.get("current_stage", "PROSPECTING")
        stage_idx = STAGE_INDEX.get(current_stage, 0)
        next_stage = STAGES[stage_idx + 1] if stage_idx + 1 < len(STAGES) else None
        required_evidence = []
        if next_stage:
            _, required_evidence = _is_valid_transition(current_stage, next_stage)

        return jsonify({
            "project": project,
            "current_stage_index": stage_idx,
            "next_stage": next_stage,
            "required_evidence_for_next_stage": required_evidence,
            "all_stages": STAGES,
        }), 200
    except Exception as e:
        logger.error(f"get_project error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/workflow/project/<project_id>/transition", methods=["POST"])
def transition_stage(project_id):
    try:
        body = request.get_json(silent=True) or {}
        to_stage = body.get("to_stage")
        changed_by = body.get("changed_by", "system")
        notes = body.get("notes", "")
        status = body.get("status", "IN_PROGRESS")

        if not to_stage:
            return jsonify({"error": "to_stage is required"}), 400
        if to_stage not in STAGE_INDEX:
            return jsonify({"error": f"Invalid stage: {to_stage}. Valid stages: {STAGES}"}), 400
        if status not in STATUS_SET:
            return jsonify({"error": f"Invalid status: {status}"}), 400

        # Fetch current project
        project_result = _sb_get("xeltis_projects", {"id": f"eq.{project_id}"})
        if not project_result and project_id in _PROJECTS_MEM:
            project_result = [_PROJECTS_MEM[project_id]]
        if not project_result:
            return jsonify({"error": "Project not found"}), 404

        project = project_result[0]
        from_stage = project.get("current_stage")

        # Validate transition
        valid, required_evidence = _is_valid_transition(from_stage, to_stage)
        if not valid:
            return jsonify({
                "error": f"Transition from {from_stage} to {to_stage} is not permitted",
                "valid_next_stage": STAGES[STAGE_INDEX[from_stage] + 1] if STAGE_INDEX.get(from_stage, -1) + 1 < len(STAGES) else None,
            }), 400

        # Check evidence if required (advisory — not blocking, but warn)
        evidence_warnings = []
        if required_evidence:
            try:
                ev_result = _sb_get("xeltis_evidence", {
                    "project_id": f"eq.{project_id}",
                    "verification_status": "eq.VERIFIED",
                })
                submitted_types = {e.get("evidence_type") for e in (ev_result or [])}
                for et in required_evidence:
                    if et not in submitted_types:
                        evidence_warnings.append(f"Missing verified evidence: {et}")
            except Exception:
                evidence_warnings.append("Could not verify evidence — proceeding with caution")

        # Update project stage
        _sb_patch("xeltis_projects", f"id=eq.{project_id}", {"current_stage": to_stage})

        # Insert history record
        history_payload = {
            "id": str(uuid.uuid4()),
            "project_id": project_id,
            "from_stage": from_stage,
            "to_stage": to_stage,
            "status": status,
            "changed_at": datetime.now(timezone.utc).isoformat(),
            "changed_by": changed_by,
            "notes": notes,
        }
        _sb_post("xeltis_workflow_history", history_payload)

        return jsonify({
            "project_id": project_id,
            "from_stage": from_stage,
            "to_stage": to_stage,
            "status": status,
            "evidence_warnings": evidence_warnings,
        }), 200
    except Exception as e:
        logger.error(f"transition_stage error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/workflow/project/<project_id>/history", methods=["GET"])
def get_project_history(project_id):
    try:
        result = _sb_get("xeltis_workflow_history", {
            "project_id": f"eq.{project_id}",
            "order": "changed_at.asc",
        })
        return jsonify({
            "project_id": project_id,
            "history": result or [],
            "count": len(result) if result else 0,
        }), 200
    except Exception as e:
        logger.error(f"get_project_history error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/workflow/stages", methods=["GET"])
def list_stages():
    try:
        stage_details = []
        for i, stage in enumerate(STAGES):
            next_stage = STAGES[i + 1] if i + 1 < len(STAGES) else None
            required_evidence = TRANSITION_EVIDENCE.get((stage, next_stage), []) if next_stage else []
            stage_details.append({
                "index": i,
                "stage": stage,
                "next_stage": next_stage,
                "required_evidence_for_transition": required_evidence,
            })
        return jsonify({"stages": stage_details, "statuses": STATUSES}), 200
    except Exception as e:
        logger.error(f"list_stages error: {e}")
        return jsonify({"error": str(e)}), 500
