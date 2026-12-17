"""
NOVA7 GeoAI Project — project-grounded geological intelligence assistant.

Augments the existing GeoAI with structured project evidence before answering.
Evidence is retrieved from: geo context, scan results, commodity tiers,
historical MRDS records, and exploration targets.

The model must reference evidence when answering and must NOT:
  - Invent mineral grades, tonnages, or resources
  - Confirm mineral presence beyond E0 satellite evidence
  - Make JORC/NI43-101 resource statements
  - Claim economic viability

Endpoints:
  POST /api/geoai/project-chat  — project-aware chat
  GET  /api/geoai/project-summary/<project_id>  — structured evidence summary
"""

import os
import logging
from typing import Optional

from flask import Blueprint, request, jsonify

logger = logging.getLogger("GEOAI_PROJECT")

app = Blueprint("geoai_project", __name__)

# ── Anthropic client ──────────────────────────────────────────────────────────
try:
    import anthropic as _anthropic
    _client = _anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY", ""))
    _MODEL = "claude-haiku-4-5-20251001"
except Exception:
    _client = None
    _MODEL = None


def _build_project_evidence(project: dict) -> str:
    """Build a structured evidence summary string from project data."""
    p = project
    geo = p.get("geo_context") or {}
    tiers = p.get("commodity_tiers") or {}
    scan_results = p.get("scan_results") or []
    targets = p.get("targets") or []
    historical = p.get("historical_records") or []

    last_scan = scan_results[-1] if scan_results else None
    analysis = (last_scan or {}).get("result", {}).get("analysis", {}) if last_scan else {}
    indicators = analysis.get("Indicators", {})

    lines = [
        "=== PROJECT INTELLIGENCE SUMMARY ===",
        f"Project: {p.get('name', 'Unknown')}",
        f"Area: {p.get('area_km2', 'Unknown')} km²",
        f"Commodities: {', '.join(p.get('commodities', []))}",
        "",
        "--- GEOGRAPHICAL CONTEXT ---",
        f"Country: {geo.get('country_name', 'Unknown')} ({geo.get('country_iso2', '??')})",
        f"Geological environment: {geo.get('geological_environment', 'unknown')}",
        f"Geological province: {geo.get('geological_province', 'unknown')}",
        f"Coordinate reference system: {geo.get('coordinate_reference_system', 'WGS84')}",
    ]

    belts = geo.get("metallogenic_belt", [])
    if belts:
        lines.append("Metallogenic belts:")
        for b in belts[:3]:
            lines.append(f"  - {b.get('name')} ({b.get('geological_environment', '?')})")

    if tiers:
        lines.append("")
        lines.append("--- COMMODITY ANALYSIS ---")
        for commodity, info in tiers.items():
            ml = info.get("ml_model")
            ml_note = "ML-supported (ROC-AUC 0.826)" if ml and ml != "MCDA_only" and ml is not None else "MCDA only"
            lines.append(f"  {commodity}: {info.get('tier', '?')} | {ml_note}")
            if info.get("limitations"):
                lines.append(f"    Limitation: {info['limitations']}")

    if analysis:
        lines.append("")
        lines.append("--- SPECTRAL ANALYSIS (E0 SATELLITE) ---")
        lines.append(f"MCDA Confidence: {analysis.get('Confidence', 'N/A')}%")
        ml_score = analysis.get("ML_Rank_Score_Uncalibrated")
        if ml_score is not None:
            lines.append(f"ML Rank Score: {ml_score:.3f} (uncalibrated rank, not probability)")
        lines.append(f"Interpreted deposit type: {indicators.get('Deposit_Type', 'N/A')}")
        for idx in ["Iron", "Hydroxyl", "Silica", "Structure", "Thermal_Anomaly", "NDVI_Anomaly"]:
            v = indicators.get(idx)
            if v is not None:
                lines.append(f"  {idx}: {v:.4f}")

    if targets:
        lines.append("")
        lines.append(f"--- EXPLORATION TARGETS ({len(targets)}) ---")
        for t in targets[:5]:
            lines.append(f"  {t.get('id', '?')}: {t.get('commodity', '?')} "
                         f"| Priority {t.get('priority', '?')} "
                         f"| {t.get('geological_setting', '?')}")
            obs = t.get("supporting_observations", [])
            if obs:
                lines.append(f"    Evidence: {'; '.join(str(o) for o in obs[:3])}")

    if historical:
        lines.append("")
        lines.append(f"--- HISTORICAL RECORDS ({len(historical)}) ---")
        inside = [r for r in historical if r.get("relationship") == "inside_concession"]
        neighbouring = [r for r in historical if r.get("relationship") == "neighbouring"]
        lines.append(f"  Inside concession: {len(inside)}")
        lines.append(f"  Neighbouring: {len(neighbouring)}")
        for r in inside[:3]:
            lines.append(f"  - {r.get('name', '?')} | {r.get('commodity', '?')} | {r.get('deposit_type', '?')}")

    country_notes = geo.get("notes", "")
    if country_notes:
        lines.append("")
        lines.append("--- GEOLOGICAL BACKGROUND ---")
        lines.append(country_notes[:600])

    return "\n".join(lines)


_SYSTEM_PROMPT = """You are NOVA7 GeoAI, a geological intelligence assistant grounded in project evidence.

You answer questions about exploration projects using the structured evidence provided.

STRICT RULES:
1. Only make claims about mineralisation that are directly supported by the evidence provided.
2. Never state or imply confirmed mineral presence, grade, tonnage, or reserves.
3. Never make JORC 2012 or NI 43-101 resource or reserve statements.
4. Never claim economic viability — this requires drilling, metallurgy, and feasibility study.
5. ML rank scores are uncalibrated ranks (0-1). Never interpret them as probability of mineralisation.
6. MCDA confidence scores reflect spectral indicator strength. Not geological certainty.
7. Historical MRDS records describe occurrence and development status. Not confirmed resources.
8. E0 evidence class: satellite remote sensing only. No field data, geochemistry, or drilling.
9. When information is unavailable, say so explicitly. Never fabricate data.
10. Provide source references for specific claims.

You may recommend:
- Appropriate follow-up exploration techniques.
- Relevant geological analogues.
- Data gaps and ways to fill them.
- Appropriate evidence classification (E0-E5).

Format responses clearly with geological precision appropriate for professional exploration."""


def _build_evidence_context(project_id: Optional[str]) -> Optional[str]:
    if not project_id:
        return None
    try:
        from project_engine import _load
        project = _load(project_id)
        if not project:
            return None

        # Load historical records if not cached in project
        if not project.get("historical_records") and project.get("centroid"):
            try:
                from historical_data import get_historical_records
                centroid = project["centroid"]
                half_deg = 0.5
                bbox = {
                    "min_lat": centroid["lat"] - half_deg,
                    "max_lat": centroid["lat"] + half_deg,
                    "min_lng": centroid["lng"] - half_deg,
                    "max_lng": centroid["lng"] + half_deg,
                }
                records = get_historical_records(bbox, project.get("commodities"), max_records=50)
                project["historical_records"] = records
            except Exception as e:
                logger.warning(f"Historical data fetch failed: {e}")

        return _build_project_evidence(project)
    except Exception as e:
        logger.warning(f"Evidence context build failed: {e}")
        return None


@app.route("/api/geoai/project-chat", methods=["POST", "OPTIONS"])
def project_chat():
    """
    POST /api/geoai/project-chat
    Body: { project_id: str, message: str, conversation: [{role, content}] }
    Returns: { reply: str, evidence_used: bool }
    """
    if request.method == "OPTIONS":
        return jsonify({}), 200

    if not _client:
        return jsonify({"error": "AI client not configured — ANTHROPIC_API_KEY missing"}), 503

    body = request.get_json(silent=True) or {}
    message = (body.get("message") or "").strip()
    project_id = body.get("project_id")
    conversation = body.get("conversation") or []

    if not message:
        return jsonify({"error": "message is required"}), 400

    evidence_context = _build_evidence_context(project_id)
    evidence_used = bool(evidence_context)

    system_content = _SYSTEM_PROMPT
    if evidence_context:
        system_content += f"\n\n{evidence_context}"

    # Build messages
    messages = []
    for turn in conversation[-10:]:  # last 10 turns
        role = turn.get("role", "user")
        content = turn.get("content", "")
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content})
    messages.append({"role": "user", "content": message})

    try:
        resp = _client.messages.create(
            model=_MODEL,
            max_tokens=1024,
            system=system_content,
            messages=messages,
        )
        reply = resp.content[0].text if resp.content else "No response generated."
        return jsonify({
            "reply":          reply,
            "evidence_used":  evidence_used,
            "project_id":     project_id,
            "model":          _MODEL,
        })
    except Exception as e:
        logger.error(f"GeoAI API error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/geoai/project-summary/<project_id>", methods=["GET", "OPTIONS"])
def project_summary(project_id):
    if request.method == "OPTIONS":
        return jsonify({}), 200
    evidence = _build_evidence_context(project_id)
    if not evidence:
        return jsonify({"error": "Project not found or no evidence available"}), 404
    return jsonify({"project_id": project_id, "evidence_summary": evidence})
