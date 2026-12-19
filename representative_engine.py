"""
Xeltis Representatives Engine

Handles sales representative applications, approval, document generation,
and notification. Appointment letters are generated with python-docx and
Sapiens's signature image.

Endpoints:
  POST  /api/representative/apply              — submit application (public)
  GET   /api/representatives                   — list all (admin only)
  GET   /api/representative/<id>               — get one record
  POST  /api/representative/<id>/approve       — approve + generate letter
  POST  /api/representative/<id>/reject        — reject with reason
  GET   /api/representative/<id>/letter        — download appointment letter
  GET   /api/representative/status/<email>     — public status check by email
  POST  /api/representative/cv-upload-url      — get Supabase storage upload URL
"""

import os
import io
import logging
import datetime
import requests as _req
from flask import Flask, request, jsonify, send_file

logger = logging.getLogger(__name__)

representative_app = Flask(__name__)

# ─── Supabase client ──────────────────────────────────────────────────────────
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

# ─── Admin guard ─────────────────────────────────────────────────────────────
_ADMIN_PIN = os.getenv("REP_ADMIN_PIN", "2231")
_ADMIN_EMAILS = {
    "sapiens@xeltis.org",
    "sndatabaye@worlddisastercenter.org",
    "development@worlddisastercenter.org",
}

def _is_admin():
    # Accept PIN-based auth (sent as X-Admin-Pin header by the frontend after PIN unlock)
    if request.headers.get("X-Admin-Pin", "") == _ADMIN_PIN:
        return True
    # Also accept Supabase JWT with an admin email (fallback)
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return False
    try:
        import base64, json as _j
        seg = auth[7:].split(".")[1]
        pad = 4 - len(seg) % 4
        payload = _j.loads(base64.urlsafe_b64decode(seg + "=" * pad))
        email = (payload.get("email") or "").strip().lower()
        return email in _ADMIN_EMAILS
    except Exception:
        return False

# ─── Email helper (Resend) ────────────────────────────────────────────────────
def _send_email(to: str, subject: str, html: str, attachments: list = None):
    payload = {
        "from": "Xeltis Intelligence <noreply@xeltis.org>",
        "to": [to],
        "subject": subject,
        "html": html,
    }
    if attachments:
        payload["attachments"] = attachments
    try:
        r = _req.post(
            "https://api.resend.com/emails",
            headers={
                "Authorization": f"Bearer {os.getenv('RESEND_API_KEY', '')}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=15,
        )
        return r.status_code == 200
    except Exception as e:
        logger.warning(f"Email send failed: {e}")
        return False

# ─── Letter of Appointment generator ─────────────────────────────────────────
def _generate_letter(record: dict) -> bytes:
    """Return DOCX bytes for the appointment letter."""
    from docx import Document
    from docx.shared import Inches, Pt, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    import base64

    doc = Document()

    # Narrow margins
    for section in doc.sections:
        section.top_margin    = Inches(0.8)
        section.bottom_margin = Inches(0.8)
        section.left_margin   = Inches(1.0)
        section.right_margin  = Inches(1.0)

    # Header: Xeltis logo text + letterhead
    hdr = doc.add_paragraph()
    hdr.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = hdr.add_run("XELTIS")
    run.bold = True
    run.font.size = Pt(24)
    run.font.color.rgb = RGBColor(0x00, 0xB4, 0xD8)

    sub = doc.add_paragraph()
    sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub.add_run("AI-Powered Mineral Intelligence Platform").font.size = Pt(10)

    doc.add_paragraph()

    # Date + ref
    date_str = datetime.date.today().strftime("%d %B %Y")
    ref_num  = record.get("ref_number", "XEL-REP-PENDING")
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    p.add_run(f"Date: {date_str}\nRef: {ref_num}").font.size = Pt(10)

    doc.add_paragraph()

    # Title
    title_p = doc.add_paragraph()
    title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    t = title_p.add_run("LETTER OF APPOINTMENT")
    t.bold = True
    t.font.size = Pt(14)
    t.font.color.rgb = RGBColor(0x00, 0x48, 0x85)

    sub_p = doc.add_paragraph()
    sub_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub_p.add_run("Sales Representative — Xeltis Mineral Intelligence").font.size = Pt(11)

    doc.add_paragraph()

    # Body
    name  = record.get("full_legal_name", "")
    regs  = ", ".join(record.get("regions") or []) or "Global"
    langs = ", ".join(record.get("languages") or []) or "N/A"

    body_lines = [
        f"Dear {name},",
        "",
        "We are pleased to appoint you as an authorised Sales Representative of Xeltis, effective from "
        f"the date of this letter.",
        "",
        "ROLE AND SCOPE",
        f"Position:          Sales Representative",
        f"Geographic scope:  {regs}",
        f"Languages:         {langs}",
        f"Reference number:  {ref_num}",
        "",
        "RESPONSIBILITIES",
        "As an authorised Sales Representative, you are authorised to:",
        "  • Introduce Xeltis products and services to prospective clients",
        "  • Conduct product demonstrations and explain platform capabilities",
        "  • Facilitate the execution of commercial contracts between clients and Xeltis",
        "  • Represent Xeltis at meetings, conferences, and industry events",
        "",
        "IMPORTANT — SUPPORT POLICY",
        "Xeltis does not provide technical or operational support through sales representatives. "
        "All support obligations arise only upon execution of a signed service contract between "
        "Xeltis and the client. Representatives may not make any commitment regarding support, "
        "customisation, or service-level agreements on behalf of Xeltis.",
        "",
        "CONDUCT",
        "This appointment is conditional on compliance with Xeltis's Code of Conduct, including "
        "the declarations you signed regarding criminal background, fraud, and anti-corruption. "
        "Xeltis reserves the right to revoke this appointment at any time for breach of these "
        "conditions.",
        "",
        "This letter is for identification and introduction purposes only and does not constitute "
        "an employment contract, agency agreement, or financial commitment by Xeltis.",
        "",
        "We look forward to a productive and professional partnership.",
        "",
        "Sincerely,",
        "",
        "",
    ]

    for line in body_lines:
        p = doc.add_paragraph()
        if line.startswith("ROLE AND") or line.startswith("RESPONSIBILITIES") \
                or line.startswith("IMPORTANT") or line.startswith("CONDUCT"):
            run = p.add_run(line)
            run.bold = True
            run.font.size = Pt(11)
        else:
            run = p.add_run(line)
            run.font.size = Pt(11)
        p.paragraph_format.space_after = Pt(2)

    # Signature image
    sig_path = os.path.join(os.path.dirname(__file__), "xeltis-web", "public", "signature_sapiens.png")
    if os.path.exists(sig_path):
        try:
            doc.add_picture(sig_path, width=Inches(2.0))
        except Exception:
            pass

    # Signatory block
    sig_p = doc.add_paragraph()
    sig_p.add_run("Dr. Sapiens Ndatabaye Kanyunyi").bold = True
    doc.add_paragraph("Chief Executive Officer, Xeltis").runs[0].font.size = Pt(10)
    doc.add_paragraph("contact@xeltis.org  |  www.app.xeltis.org").runs[0].font.size = Pt(9)

    buf = io.BytesIO()
    doc.save(buf)
    buf.seek(0)
    return buf.read()

# ─── Endpoints ────────────────────────────────────────────────────────────────

REQUIRED_FIELDS = [
    "full_legal_name", "date_of_birth", "nationality",
    "passport_number", "passport_country",
    "email", "phone", "address_line1", "city", "country",
    "languages", "regions", "industries",
    "customer_types",
    "system_understanding",
    "ref1_name", "ref1_title", "ref1_company", "ref1_email", "ref1_phone", "ref1_relationship",
    "ref2_name", "ref2_title", "ref2_company", "ref2_email", "ref2_phone", "ref2_relationship",
    "emergency_name", "emergency_relationship", "emergency_phone",
    "decl_no_criminal", "decl_no_fraud", "decl_no_corruption",
    "decl_no_conflict", "decl_support_policy", "decl_data_consent",
]

@representative_app.route("/api/representative/apply", methods=["POST"])
def apply():
    body = request.get_json(silent=True) or {}

    # Validate required fields
    missing = [f for f in REQUIRED_FIELDS if f not in body or body[f] is None or body[f] == ""]
    if missing:
        return jsonify({"error": f"Missing required fields: {', '.join(missing)}"}), 400

    # All declarations must be true
    decls = ["decl_no_criminal", "decl_no_fraud", "decl_no_corruption",
             "decl_no_conflict", "decl_support_policy", "decl_data_consent"]
    if not all(body.get(d) for d in decls):
        return jsonify({"error": "All declarations must be accepted to submit"}), 400

    record = {k: body.get(k) for k in REQUIRED_FIELDS}
    record["ip_address"]  = request.remote_addr
    record["user_agent"]  = request.headers.get("User-Agent", "")[:255]
    record["monthly_estimate"] = body.get("monthly_estimate")
    record["value_proposition"] = body.get("value_proposition", "")
    record["whatsapp"]    = body.get("whatsapp", "")
    record["linkedin_url"] = body.get("linkedin_url", "")
    record["current_employer"] = body.get("current_employer", "")
    record["years_experience"] = body.get("years_experience")
    record["id_number"]   = body.get("id_number", "")
    record["address_line2"] = body.get("address_line2", "")
    record["postal_code"] = body.get("postal_code", "")
    record["emergency_email"] = body.get("emergency_email", "")
    record["cv_url"]      = body.get("cv_url", "")
    record["status"]      = "pending"

    sb = _supabase()
    if sb:
        try:
            res = sb.table("representatives").insert(record).execute()
            new_id = res.data[0]["id"] if res.data else None
        except Exception as e:
            logger.error(f"Representative insert failed: {e}")
            return jsonify({"error": "Database error. Please try again."}), 500
    else:
        new_id = "offline"

    # Notify admin
    _send_email(
        to="sndatabaye@worlddisastercenter.org",
        subject=f"New Representative Application — {body['full_legal_name']}",
        html=(
            f"<p>A new representative application has been submitted.</p>"
            f"<ul>"
            f"<li><b>Name:</b> {body['full_legal_name']}</li>"
            f"<li><b>Email:</b> {body['email']}</li>"
            f"<li><b>Country:</b> {body['country']}</li>"
            f"<li><b>Regions:</b> {', '.join(body.get('regions') or [])}</li>"
            f"</ul>"
            f"<p>Review at: https://app.xeltis.org/representatives/admin</p>"
        ),
    )

    # Confirm to applicant
    _send_email(
        to=body["email"],
        subject="Xeltis — Your Representative Application Has Been Received",
        html=(
            f"<p>Dear {body['full_legal_name']},</p>"
            f"<p>Thank you for applying to become a Xeltis Sales Representative. "
            f"Your application has been received and is under review. "
            f"You will be notified by email once a decision has been made.</p>"
            f"<p>You can check your application status at any time at: "
            f"<a href='https://app.xeltis.org/representative/status'>app.xeltis.org/representative/status</a></p>"
            f"<p>Best regards,<br>Xeltis Team</p>"
        ),
    )

    return jsonify({"ok": True, "id": new_id, "message": "Application submitted successfully."}), 201


@representative_app.route("/api/representatives", methods=["GET"])
def list_representatives():
    if not _is_admin():
        return jsonify({"error": "Admin access required"}), 403

    sb = _supabase()
    if not sb:
        return jsonify({"representatives": [], "note": "Database offline"}), 200

    status_filter = request.args.get("status")
    try:
        q = sb.table("representatives").select("*").order("created_at", desc=True)
        if status_filter:
            q = q.eq("status", status_filter)
        res = q.execute()
        return jsonify({"representatives": res.data or [], "total": len(res.data or [])})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@representative_app.route("/api/representative/<rep_id>", methods=["GET"])
def get_representative(rep_id):
    if not _is_admin():
        return jsonify({"error": "Admin access required"}), 403

    sb = _supabase()
    if not sb:
        return jsonify({"error": "Database offline"}), 503

    try:
        res = sb.table("representatives").select("*").eq("id", rep_id).single().execute()
        return jsonify(res.data)
    except Exception as e:
        return jsonify({"error": str(e)}), 404


@representative_app.route("/api/representative/<rep_id>/approve", methods=["POST"])
def approve_representative(rep_id):
    if not _is_admin():
        return jsonify({"error": "Admin access required"}), 403

    sb = _supabase()
    if not sb:
        return jsonify({"error": "Database offline"}), 503

    # Fetch record
    try:
        res = sb.table("representatives").select("*").eq("id", rep_id).single().execute()
        record = res.data
    except Exception as e:
        return jsonify({"error": f"Record not found: {e}"}), 404

    if record.get("status") == "approved":
        return jsonify({"error": "Already approved"}), 409

    # Generate ref number
    try:
        ref_res = sb.rpc("generate_rep_ref", {}).execute()
        ref_number = ref_res.data
    except Exception:
        year = datetime.date.today().year
        ref_number = f"XEL-REP-{year}-{rep_id[:6].upper()}"

    # Generate DOCX
    record["ref_number"] = ref_number
    try:
        docx_bytes = _generate_letter(record)
    except Exception as e:
        logger.error(f"Letter generation failed: {e}")
        return jsonify({"error": f"Letter generation failed: {e}"}), 500

    # Upload letter to Supabase storage
    letter_url = ""
    try:
        filename = f"letters/{ref_number}.docx"
        sb.storage.from_("representative-cvs").upload(
            filename,
            docx_bytes,
            {"content-type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
        )
        letter_url = f"{os.getenv('SUPABASE_URL', '')}/storage/v1/object/representative-cvs/{filename}"
    except Exception as e:
        logger.warning(f"Letter upload failed (non-fatal): {e}")

    # Update DB
    try:
        body = request.get_json(silent=True) or {}
        sb.table("representatives").update({
            "status": "approved",
            "ref_number": ref_number,
            "approved_by": body.get("approved_by", "Sapiens Ndatabaye"),
            "approved_at": datetime.datetime.utcnow().isoformat(),
            "letter_url": letter_url,
        }).eq("id", rep_id).execute()
    except Exception as e:
        return jsonify({"error": f"DB update failed: {e}"}), 500

    # Email applicant with letter attached
    import base64 as _b64
    _send_email(
        to=record["email"],
        subject="Xeltis — You Have Been Approved as a Sales Representative",
        html=(
            f"<p>Dear {record['full_legal_name']},</p>"
            f"<p>Congratulations! Your application to become a Xeltis Sales Representative has been "
            f"<b>approved</b>.</p>"
            f"<p>Your reference number is: <b>{ref_number}</b></p>"
            f"<p>Please find your Letter of Appointment attached to this email. This letter confirms "
            f"your authorisation to represent Xeltis in sales activities.</p>"
            f"<p><b>Important:</b> Please remember that Xeltis does not provide technical support "
            f"unless a signed service contract is in place with the client.</p>"
            f"<p>Welcome to the Xeltis team. We look forward to working with you.</p>"
            f"<p>Best regards,<br>Dr. Sapiens Ndatabaye Kanyunyi<br>CEO, Xeltis</p>"
        ),
        attachments=[{
            "filename": f"Xeltis_Letter_of_Appointment_{ref_number}.docx",
            "content": _b64.b64encode(docx_bytes).decode(),
        }],
    )

    return jsonify({
        "ok": True,
        "ref_number": ref_number,
        "letter_url": letter_url,
        "message": "Representative approved and notification sent.",
    })


@representative_app.route("/api/representative/<rep_id>/reject", methods=["POST"])
def reject_representative(rep_id):
    if not _is_admin():
        return jsonify({"error": "Admin access required"}), 403

    sb = _supabase()
    if not sb:
        return jsonify({"error": "Database offline"}), 503

    body = request.get_json(silent=True) or {}
    reason = body.get("reason", "").strip()
    if not reason:
        return jsonify({"error": "Rejection reason required"}), 400

    try:
        res = sb.table("representatives").select("full_legal_name,email").eq("id", rep_id).single().execute()
        record = res.data
    except Exception as e:
        return jsonify({"error": f"Record not found: {e}"}), 404

    try:
        sb.table("representatives").update({
            "status": "rejected",
            "rejection_reason": reason,
        }).eq("id", rep_id).execute()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    _send_email(
        to=record["email"],
        subject="Xeltis — Representative Application Update",
        html=(
            f"<p>Dear {record['full_legal_name']},</p>"
            f"<p>Thank you for your interest in representing Xeltis. After careful review, "
            f"we are unable to approve your application at this time.</p>"
            f"<p>Reason: {reason}</p>"
            f"<p>If you believe this decision should be reconsidered, please contact us at "
            f"contact@xeltis.org.</p>"
            f"<p>Best regards,<br>Xeltis Team</p>"
        ),
    )

    return jsonify({"ok": True, "message": "Application rejected and notification sent."})


@representative_app.route("/api/representative/<rep_id>/letter", methods=["GET"])
def download_letter(rep_id):
    if not _is_admin():
        return jsonify({"error": "Admin access required"}), 403

    sb = _supabase()
    if not sb:
        return jsonify({"error": "Database offline"}), 503

    try:
        res = sb.table("representatives").select("*").eq("id", rep_id).single().execute()
        record = res.data
    except Exception as e:
        return jsonify({"error": str(e)}), 404

    if record.get("status") != "approved":
        return jsonify({"error": "Letter only available for approved representatives"}), 400

    docx_bytes = _generate_letter(record)
    ref = record.get("ref_number", "letter")
    return send_file(
        io.BytesIO(docx_bytes),
        as_attachment=True,
        download_name=f"Xeltis_Letter_of_Appointment_{ref}.docx",
        mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )


@representative_app.route("/api/representative/status/<path:email_addr>", methods=["GET"])
def status_by_email(email_addr):
    sb = _supabase()
    if not sb:
        return jsonify({"error": "Database offline"}), 503

    email_addr = email_addr.strip().lower()
    try:
        res = (
            sb.table("representatives")
            .select("id,status,ref_number,full_legal_name,created_at,rejection_reason,approved_at")
            .ilike("email", email_addr)
            .order("created_at", desc=True)
            .limit(1)
            .execute()
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    if not res.data:
        return jsonify({"found": False, "message": "No application found for this email address."}), 404

    r = res.data[0]
    return jsonify({
        "found": True,
        "id": r["id"],
        "status": r["status"],
        "ref_number": r.get("ref_number"),
        "full_legal_name": r["full_legal_name"],
        "submitted_at": r["created_at"],
        "approved_at": r.get("approved_at"),
        "rejection_reason": r.get("rejection_reason") if r["status"] == "rejected" else None,
    })


@representative_app.route("/api/representative/<rep_id>/cv", methods=["GET"])
def download_cv(rep_id):
    if not _is_admin():
        return jsonify({"error": "Admin access required"}), 403
    sb = _supabase()
    if not sb:
        return jsonify({"error": "Storage offline"}), 503
    try:
        res = sb.table("representatives").select("cv_url,full_legal_name").eq("id", rep_id).single().execute()
        if not res.data or not res.data.get("cv_url"):
            return jsonify({"error": "No CV on file"}), 404
        cv_path = res.data["cv_url"]
        signed = sb.storage.from_("representative-cvs").create_signed_url(cv_path, 300)
        url = signed.get("signedURL") or signed.get("signedUrl") or ""
        return jsonify({"url": url, "filename": cv_path.split("/")[-1]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@representative_app.route("/api/representative/cv-upload-url", methods=["POST"])
def cv_upload_url():
    body = request.get_json(silent=True) or {}
    email = body.get("email", "unknown").replace("@", "_at_").replace(".", "_")
    filename = f"cvs/{email}_{datetime.datetime.utcnow().strftime('%Y%m%d%H%M%S')}.pdf"

    sb = _supabase()
    if not sb:
        return jsonify({"error": "Storage offline"}), 503

    try:
        # Create a signed upload URL valid for 10 minutes
        res = sb.storage.from_("representative-cvs").create_signed_upload_url(filename)
        return jsonify({"upload_url": res.get("signedURL") or res.get("signedUrl"), "path": filename})
    except Exception as e:
        return jsonify({"error": str(e)}), 500
