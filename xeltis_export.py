"""
xeltis_export.py — Server-side PDF and DOCX export for XELTIS reports.

Exports reports stored in the in-memory _reports dict (from xeltis_report.py).
PDF uses ReportLab with TOC, headers/footers, page numbers and selectable text.
DOCX uses python-docx with styled headings, TOC field, page numbers.
"""

import io
import logging
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify, send_file

logger = logging.getLogger("XELTIS_EXPORT")
export_app = Blueprint("export", __name__)

# Lazy import — the reference to _reports is resolved at request time
def _get_reports():
    from xeltis_report import _reports
    return _reports


# ─── PDF generation (ReportLab) ──────────────────────────────────────────────

def _build_pdf(report: dict) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, PageBreak,
        Table, TableStyle, HRFlowable,
    )
    from reportlab.platypus.tableofcontents import TableOfContents

    buf = io.BytesIO()
    W, H = A4
    margin = 2.5 * cm

    # Colour palette — Xeltis dark navy + gold
    NAVY  = colors.HexColor("#0A1628")
    GOLD  = colors.HexColor("#D4A843")
    LGREY = colors.HexColor("#F4F6FA")
    DGREY = colors.HexColor("#374151")

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle("XTitle",   parent=styles["Title"],  fontSize=22, textColor=NAVY,
                               spaceAfter=12, fontName="Helvetica-Bold"))
    styles.add(ParagraphStyle("XH1",      parent=styles["Heading1"],fontSize=14, textColor=NAVY,
                               spaceAfter=6,  fontName="Helvetica-Bold", spaceBefore=14))
    styles.add(ParagraphStyle("XH2",      parent=styles["Heading2"],fontSize=11, textColor=DGREY,
                               spaceAfter=4,  fontName="Helvetica-Bold", spaceBefore=8))
    styles.add(ParagraphStyle("XBody",    parent=styles["Normal"],  fontSize=9,  leading=14,
                               textColor=DGREY, fontName="Helvetica"))
    styles.add(ParagraphStyle("XCaption", parent=styles["Normal"],  fontSize=7,  textColor=colors.grey,
                               fontName="Helvetica-Oblique"))
    styles.add(ParagraphStyle("XTOCEntry",parent=styles["Normal"],  fontSize=9,  textColor=NAVY,
                               leftIndent=0, fontName="Helvetica"))

    report_type = report.get("report_type", "REPORT")
    project = report.get("project", {})
    pname = project.get("name") or project.get("project_name", "Unnamed Project")
    generated = report.get("generated_at", "")[:10]
    standard  = report.get("standard", "XELTIS-2026")
    total_ch  = report.get("sections_total", 0)
    pop_ch    = report.get("sections_populated", 0)

    def _header_footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(DGREY)
        # Header
        canvas.drawString(margin, H - 1.2*cm, f"XELTIS STANDARD — {pname}")
        canvas.drawRightString(W - margin, H - 1.2*cm, f"{standard} · {generated}")
        canvas.setStrokeColor(GOLD)
        canvas.setLineWidth(0.5)
        canvas.line(margin, H - 1.4*cm, W - margin, H - 1.4*cm)
        # Footer
        canvas.line(margin, 1.4*cm, W - margin, 1.4*cm)
        canvas.drawString(margin, 0.9*cm, "CONFIDENTIAL — XELTIS Mineral Intelligence")
        canvas.drawRightString(W - margin, 0.9*cm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=margin, rightMargin=margin,
        topMargin=2.2*cm, bottomMargin=2*cm,
        title=f"XELTIS STANDARD — {pname}",
        author="XELTIS Platform",
        subject=f"{standard} Mineral Intelligence Report",
    )

    story = []

    # Cover page
    story.append(Spacer(1, 3*cm))
    story.append(Paragraph(f"XELTIS STANDARD", styles["XTitle"]))
    story.append(Paragraph("Mineral Intelligence Report", styles["XH1"]))
    story.append(HRFlowable(width="100%", thickness=2, color=GOLD, spaceAfter=12))
    cover_data = [
        ["Project",    pname],
        ["Standard",   standard],
        ["Report ID",  report.get("report_id","")[:18] + "…"],
        ["Generated",  generated],
        ["Sections",   f"{pop_ch} / {total_ch} populated ({report.get('completeness_pct',0)}%)"],
        ["Coordinates", f"({project.get('lat','N/A')}, {project.get('lng','N/A')})"],
        ["Commodity",  project.get("commodity") or project.get("mineral","Unknown")],
    ]
    tbl = Table(cover_data, colWidths=[4*cm, 11*cm])
    tbl.setStyle(TableStyle([
        ("FONTNAME",   (0,0),(-1,-1), "Helvetica"),
        ("FONTSIZE",   (0,0),(-1,-1), 9),
        ("FONTNAME",   (0,0),(0,-1),  "Helvetica-Bold"),
        ("TEXTCOLOR",  (0,0),(0,-1),  NAVY),
        ("ROWBACKGROUNDS",(0,0),(-1,-1),[LGREY, colors.white]),
        ("GRID",       (0,0),(-1,-1), 0.3, colors.lightgrey),
        ("LEFTPADDING",(0,0),(-1,-1), 6),
        ("RIGHTPADDING",(0,0),(-1,-1),6),
        ("TOPPADDING", (0,0),(-1,-1), 4),
        ("BOTTOMPADDING",(0,0),(-1,-1),4),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 1*cm))
    story.append(Paragraph(
        "CONFIDENTIAL — This report was generated by the XELTIS platform from satellite remote sensing "
        "data and is subject to the limitations described in Chapter 9.",
        styles["XCaption"]))
    story.append(PageBreak())

    # Table of Contents (manual — ReportLab TOC requires two-pass; we use a simple list)
    story.append(Paragraph("Table of Contents", styles["XH1"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=GOLD, spaceAfter=6))
    sections_list = list(report.get("sections", {}).keys())
    for i, s in enumerate(sections_list[:60]):  # first 60 for readability
        story.append(Paragraph(f"{i+1}. {s}", styles["XTOCEntry"]))
    if len(sections_list) > 60:
        story.append(Paragraph(f"… and {len(sections_list)-60} more chapters", styles["XCaption"]))
    story.append(PageBreak())

    # Chapter content
    for section_name, content in report.get("sections", {}).items():
        story.append(Paragraph(section_name, styles["XH1"]))
        story.append(HRFlowable(width="100%", thickness=0.3, color=LGREY, spaceAfter=4))

        status = content.get("status") if isinstance(content, dict) else None
        if status == "STUB":
            note = content.get("note") or content.get("message", "Data not yet available.")
            story.append(Paragraph(f"[STUB] {note}", styles["XCaption"]))
        elif isinstance(content, dict):
            for k, v in content.items():
                if k in ("status", "stub"):
                    continue
                if isinstance(v, (dict, list)):
                    story.append(Paragraph(f"<b>{k.replace('_',' ').title()}:</b>", styles["XH2"]))
                    story.append(Paragraph(str(v)[:600], styles["XBody"]))
                else:
                    story.append(Paragraph(f"<b>{k.replace('_',' ').title()}:</b> {str(v)[:300]}", styles["XBody"]))
        else:
            story.append(Paragraph(str(content)[:800], styles["XBody"]))

        story.append(Spacer(1, 0.4*cm))

    # Disclaimer
    story.append(PageBreak())
    story.append(Paragraph("Disclaimer", styles["XH1"]))
    story.append(Paragraph(report.get("disclaimer", ""), styles["XBody"]))

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    return buf.getvalue()


# ─── DOCX generation (python-docx) ───────────────────────────────────────────

def _build_docx(report: dict) -> bytes:
    from docx import Document
    from docx.shared import Pt, Cm, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement
    import lxml.etree as etree

    document = Document()

    # Page margins
    for section in document.sections:
        section.top_margin    = Cm(2.5)
        section.bottom_margin = Cm(2.5)
        section.left_margin   = Cm(2.5)
        section.right_margin  = Cm(2.5)

    NAVY_RGB  = RGBColor(0x0A, 0x16, 0x28)
    GOLD_RGB  = RGBColor(0xD4, 0xA8, 0x43)
    GREY_RGB  = RGBColor(0x37, 0x41, 0x51)

    report_type = report.get("report_type", "REPORT")
    project     = report.get("project", {})
    pname       = project.get("name") or project.get("project_name", "Unnamed Project")
    generated   = report.get("generated_at", "")[:10]
    standard    = report.get("standard", "XELTIS-2026")
    total_ch    = report.get("sections_total", 0)
    pop_ch      = report.get("sections_populated", 0)

    # Title
    title_par = document.add_heading("XELTIS STANDARD", 0)
    title_par.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for run in title_par.runs:
        run.font.color.rgb = NAVY_RGB

    sub = document.add_paragraph("Mineral Intelligence Report")
    sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub.runs[0].font.size = Pt(16)
    sub.runs[0].font.color.rgb = GREY_RGB

    document.add_paragraph()

    # Metadata table
    meta_rows = [
        ("Project", pname),
        ("Standard", standard),
        ("Report ID", report.get("report_id", "")[:36]),
        ("Generated", generated),
        ("Coverage", f"{pop_ch}/{total_ch} sections ({report.get('completeness_pct',0)}%)"),
        ("Coordinates", f"({project.get('lat','N/A')}, {project.get('lng','N/A')})"),
        ("Commodity", project.get("commodity") or project.get("mineral","Unknown")),
    ]
    tbl = document.add_table(rows=len(meta_rows), cols=2)
    tbl.style = "Table Grid"
    for i, (k, v) in enumerate(meta_rows):
        tbl.cell(i, 0).text = k
        tbl.cell(i, 1).text = str(v)
        tbl.cell(i, 0).paragraphs[0].runs[0].font.bold = True
        tbl.cell(i, 0).paragraphs[0].runs[0].font.color.rgb = NAVY_RGB

    document.add_page_break()

    # TOC placeholder
    h = document.add_heading("Table of Contents", 1)
    for run in h.runs:
        run.font.color.rgb = NAVY_RGB
    toc_par = document.add_paragraph()
    fld_xml = (
        r'<w:fldChar xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" w:fldCharType="begin"/>'
    )
    run = toc_par.add_run()
    run._r.append(etree.fromstring(fld_xml))
    run2 = toc_par.add_run()
    instr = etree.fromstring(
        r'<w:instrText xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
        r' xml:space="preserve"> TOC \o "1-3" \h \z \u </w:instrText>'
    )
    run2._r.append(instr)
    run3 = toc_par.add_run()
    run3._r.append(etree.fromstring(
        r'<w:fldChar xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" w:fldCharType="separate"/>'
    ))
    run4 = toc_par.add_run("Right-click → Update Field to populate TOC.")
    run4._r.append(etree.fromstring(
        r'<w:fldChar xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" w:fldCharType="end"/>'
    ))
    document.add_page_break()

    # Chapters
    for section_name, content in report.get("sections", {}).items():
        h = document.add_heading(section_name, 1)
        for run in h.runs:
            run.font.color.rgb = NAVY_RGB

        status = content.get("status") if isinstance(content, dict) else None
        if status == "STUB":
            note = content.get("note") or content.get("message", "Data not yet available.")
            p = document.add_paragraph(f"[STUB] {note}")
            p.runs[0].font.italic = True
            p.runs[0].font.color.rgb = GREY_RGB
        elif isinstance(content, dict):
            for k, v in content.items():
                if k in ("status", "stub"):
                    continue
                sub_h = document.add_heading(k.replace("_", " ").title(), 2)
                for run in sub_h.runs:
                    run.font.color.rgb = GREY_RGB
                    run.font.size = Pt(10)
                document.add_paragraph(str(v)[:600])
        else:
            document.add_paragraph(str(content)[:800])

    # Disclaimer
    document.add_page_break()
    h = document.add_heading("Disclaimer", 1)
    for run in h.runs:
        run.font.color.rgb = NAVY_RGB
    document.add_paragraph(report.get("disclaimer", ""))

    buf = io.BytesIO()
    document.save(buf)
    return buf.getvalue()


# ─── Endpoints ───────────────────────────────────────────────────────────────

@export_app.route("/api/report/export-pdf/<report_id>", methods=["GET"])
def export_pdf(report_id):
    reports = _get_reports()
    report = reports.get(report_id)
    if not report:
        return jsonify({"error": "Report not found"}), 404
    try:
        pdf_bytes = _build_pdf(report)
        pname = (report["project"].get("name") or report["project"].get("project_name", "report")).replace(" ", "_")
        filename = f"XELTIS_{pname}_{report_id[:8]}.pdf"
        return send_file(
            io.BytesIO(pdf_bytes),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=filename,
        )
    except Exception as e:
        logger.error(f"PDF export error: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500


@export_app.route("/api/report/export-docx/<report_id>", methods=["GET"])
def export_docx(report_id):
    reports = _get_reports()
    report = reports.get(report_id)
    if not report:
        return jsonify({"error": "Report not found"}), 404
    try:
        docx_bytes = _build_docx(report)
        pname = (report["project"].get("name") or report["project"].get("project_name", "report")).replace(" ", "_")
        filename = f"XELTIS_{pname}_{report_id[:8]}.docx"
        return send_file(
            io.BytesIO(docx_bytes),
            mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            as_attachment=True,
            download_name=filename,
        )
    except Exception as e:
        logger.error(f"DOCX export error: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500
