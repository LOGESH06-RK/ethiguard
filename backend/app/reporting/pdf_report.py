from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.core.config import REPORTS_DIR

NAVY = colors.HexColor("#0B1628")
CYAN = colors.HexColor("#0891B2")
SLATE = colors.HexColor("#334155")
LIGHT_BG = colors.HexColor("#F1F5F9")
BORDER = colors.HexColor("#CBD5E1")

SEV_COLORS = {
    "Critical": colors.HexColor("#DC2626"),
    "High": colors.HexColor("#EA580C"),
    "Medium": colors.HexColor("#D97706"),
    "Low": colors.HexColor("#0284C7"),
    "Informational": colors.HexColor("#64748B"),
}


def generate_pdf_report(scan_bundle: Dict[str, Any]) -> tuple[Path, int]:
    scan = scan_bundle["scan"]
    findings: List[Dict[str, Any]] = scan_bundle.get("findings", [])
    recon = scan_bundle.get("reconnaissance") or {}
    limitations = scan.get("limitations") or []
    scan_id = scan["id"]

    out_path = REPORTS_DIR / f"ethiguard_{scan_id}.pdf"
    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=1.8 * cm,
        bottomMargin=1.8 * cm,
        title=f"ETHIGUARD Security Assessment - {scan.get('display_name', scan_id)}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("EGTitle", parent=styles["Title"], fontSize=24, textColor=NAVY, spaceAfter=8, alignment=0)
    subtitle_style = ParagraphStyle("EGSub", parent=styles["Normal"], fontSize=11, textColor=CYAN, spaceAfter=18)
    h1_style = ParagraphStyle("EGH1", parent=styles["Heading1"], fontSize=15, textColor=NAVY, spaceBefore=14, spaceAfter=8)
    h2_style = ParagraphStyle("EGH2", parent=styles["Heading2"], fontSize=11.5, textColor=NAVY, spaceBefore=10, spaceAfter=4)
    body_style = ParagraphStyle("EGBody", parent=styles["Normal"], fontSize=9.2, textColor=SLATE, leading=13, spaceAfter=4)
    code_style = ParagraphStyle(
        "EGCode",
        parent=styles["Code"],
        fontSize=7.8,
        textColor=NAVY,
        backColor=LIGHT_BG,
        borderPadding=5,
        leading=10.5,
        spaceAfter=6,
    )

    story: List[Any] = []

    # Cover Page
    story.append(Spacer(1, 2.2 * cm))
    story.append(Paragraph("ETHIGUARD", subtitle_style))
    story.append(Paragraph("Automated Web Security &amp;<br/>Vulnerability Assessment Report", title_style))
    story.append(Spacer(1, 0.8 * cm))

    meta_rows = [
        ["Target", escape(str(scan.get("display_name", "")))],
        ["Assessment Type", escape(str(scan.get("target_type", "")).upper())],
        ["Scan ID", escape(scan_id)],
        ["Status", escape(str(scan.get("status", "")).upper())],
        ["Overall Risk Score", f"{scan.get('overall_risk_score', 0)} / 100"],
        ["Started (UTC)", escape(str(scan.get("started_at") or "N/A"))],
        ["Completed (UTC)", escape(str(scan.get("completed_at") or "N/A"))],
    ]
    meta_tbl = Table(meta_rows, colWidths=[4.8 * cm, 12.2 * cm])
    meta_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT_BG),
        ("TEXTCOLOR", (0, 0), (0, -1), NAVY),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9.5),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.append(meta_tbl)
    story.append(Spacer(1, 1.5 * cm))
    story.append(Paragraph(
        "This report was generated automatically by ETHIGUARD from verified database records, "
        "combining conventional security checks, static analysis, dependency lookups, and machine learning classification. "
        "AI confidence scores represent model certainty and are reported separately from CVSS severity scores.",
        body_style,
    ))
    story.append(PageBreak())

    # Executive Summary
    story.append(Paragraph("1. Executive Summary", h1_style))
    summary_text = (
        f"ETHIGUARD completed an automated {escape(str(scan.get('target_type', '')).upper())} security assessment "
        f"of <b>{escape(str(scan.get('display_name', '')))}</b>. "
        f"A total of <b>{scan.get('total_findings', 0)}</b> finding(s) were recorded: "
        f"<b>{scan.get('critical_count', 0)}</b> Critical, <b>{scan.get('high_count', 0)}</b> High, "
        f"<b>{scan.get('medium_count', 0)}</b> Medium, <b>{scan.get('low_count', 0)}</b> Low, and "
        f"<b>{scan.get('info_count', 0)}</b> Informational. "
        f"Of these, <b>{scan.get('confirmed_count', 0)}</b> were directly confirmed and "
        f"<b>{scan.get('suspected_count', 0)}</b> require manual review."
    )
    story.append(Paragraph(summary_text, body_style))
    story.append(Spacer(1, 0.3 * cm))

    stat_rows = [
        ["Critical", "High", "Medium", "Low", "Informational", "Confirmed", "Suspected"],
        [
            str(scan.get("critical_count", 0)),
            str(scan.get("high_count", 0)),
            str(scan.get("medium_count", 0)),
            str(scan.get("low_count", 0)),
            str(scan.get("info_count", 0)),
            str(scan.get("confirmed_count", 0)),
            str(scan.get("suspected_count", 0)),
        ],
    ]
    stat_tbl = Table(stat_rows, colWidths=[2.4 * cm] * 7)
    stat_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8.2),
        ("FONTSIZE", (0, 1), (-1, 1), 13),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(stat_tbl)

    # Recon / Project overview
    if recon:
        story.append(Paragraph("2. Target &amp; Environment Overview", h1_style))
        if scan.get("target_type") == "url":
            techs = ", ".join(str(t.get("name", "")) for t in (recon.get("technologies") or [])[:12]) or "None fingerprinted"
            ips = ", ".join((recon.get("dns") or {}).get("resolved_ips") or []) or "N/A"
            subs = len(recon.get("subdomains") or [])
            story.append(Paragraph(f"<b>Domain:</b> {escape(str(recon.get('domain', 'N/A')))} | <b>IPs:</b> {escape(ips)} | <b>Subdomains (crt.sh):</b> {subs}", body_style))
            story.append(Paragraph(f"<b>Detected Technologies:</b> {escape(techs)}", body_style))
        else:
            ps = recon.get("project_structure") or {}
            langs = ", ".join(f"{k} ({v})" for k, v in list((ps.get("languages") or {}).items())[:8]) or "N/A"
            fws = ", ".join(ps.get("frameworks") or []) or "None identified"
            story.append(Paragraph(f"<b>Files Scanned:</b> {ps.get('total_files', 0)} | <b>Total Lines:</b> {ps.get('total_lines', 0)}", body_style))
            story.append(Paragraph(f"<b>Languages:</b> {escape(langs)}", body_style))
            story.append(Paragraph(f"<b>Frameworks:</b> {escape(fws)}", body_style))

    # Detailed Findings
    story.append(Paragraph("3. Detailed Security Findings", h1_style))
    if not findings:
        story.append(Paragraph("No security vulnerabilities were detected by the checks executed in this assessment.", body_style))
    else:
        for idx, f in enumerate(findings, start=1):
            sev = f.get("severity", "Informational")
            sev_color = SEV_COLORS.get(sev, colors.grey)
            story.append(Paragraph(
                f"<font color='{sev_color.hexval()}'>[{escape(sev.upper())}]</font> "
                f"{idx}. {escape(str(f.get('title', '')))}",
                h2_style,
            ))
            meta_line = (
                f"<b>ID:</b> {escape(str(f.get('id', '')))} | "
                f"<b>Category:</b> {escape(str(f.get('category', '')))} | "
                f"<b>CWE:</b> {escape(str(f.get('cwe_id') or 'N/A'))} | "
                f"<b>Validation:</b> {escape(str(f.get('validation_status', '')))}"
            )
            if f.get("cve_id"):
                meta_line += f" | <b>CVE:</b> {escape(str(f['cve_id']))}"
            if f.get("cvss_score") is not None:
                meta_line += f" | <b>CVSS:</b> {f['cvss_score']}"
            if f.get("ai_confidence") is not None:
                meta_line += f" | <b>AI Confidence:</b> {round(float(f['ai_confidence']) * 100)}%"
            story.append(Paragraph(meta_line, body_style))

            loc = str(f.get("affected_location", ""))
            if f.get("line_number"):
                loc += f":{f['line_number']}"
            story.append(Paragraph(f"<b>Location:</b> {escape(loc)} | <b>Method:</b> {escape(str(f.get('detection_method', '')))}", body_style))
            story.append(Paragraph(f"<b>Description:</b> {escape(str(f.get('description', '')))}", body_style))
            story.append(Paragraph(f"<b>Evidence:</b> {escape(str(f.get('evidence', ''))[:450])}", code_style))
            story.append(Paragraph(f"<b>Impact:</b> {escape(str(f.get('impact', '')))}", body_style))
            story.append(Paragraph(f"<b>Remediation:</b> {escape(str(f.get('remediation', '')))}", body_style))
            story.append(Spacer(1, 0.25 * cm))

    # Limitations
    story.append(Paragraph("4. Methodology &amp; Honest Limitations", h1_style))
    if limitations:
        for lim in limitations:
            story.append(Paragraph(f"&bull; {escape(str(lim))}", body_style))
    else:
        story.append(Paragraph("No additional limitations were recorded for this assessment.", body_style))

    doc.build(story)
    return out_path, out_path.stat().st_size
