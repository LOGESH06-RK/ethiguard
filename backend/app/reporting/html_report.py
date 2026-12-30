from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict

from app.core.config import REPORTS_DIR


def generate_html_report(scan_bundle: Dict[str, Any]) -> tuple[Path, int]:
    scan = scan_bundle["scan"]
    findings = scan_bundle.get("findings", [])
    recon = scan_bundle.get("reconnaissance") or {}
    limitations = scan.get("limitations") or []
    scan_id = scan["id"]

    sev_counts = {
        "Critical": scan.get("critical_count", 0),
        "High": scan.get("high_count", 0),
        "Medium": scan.get("medium_count", 0),
        "Low": scan.get("low_count", 0),
        "Informational": scan.get("info_count", 0),
    }

    findings_json_safe = json.dumps(findings, default=str).replace("</", "<\\/")
    limitations_html = "".join(f"<li>{html.escape(str(item))}</li>" for item in limitations) or "<li>No additional scan limitations recorded.</li>"

    tech_badges = ""
    for t in (recon.get("technologies") or [])[:16]:
        tech_badges += f'<span class="chip">{html.escape(str(t.get("name", "")))}</span>'

    page_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>ETHIGUARD Security Report – {html.escape(str(scan.get("display_name", scan_id)))}</title>
<style>
  :root {{
    --bg: #08111f; --panel: #0f1b2d; --panel-2: #13233a; --border: #1e3554;
    --text: #e6eef9; --muted: #93a7c2; --accent: #22d3ee; --blue: #3b82f6;
    --crit: #ef4444; --high: #f97316; --med: #f59e0b; --low: #38bdf8; --info: #64748b;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; }}
  .hero {{ background: linear-gradient(135deg, #0d1d33, #0a1426); border: 1px solid var(--border); border-radius: 16px; padding: 28px; margin-bottom: 22px; }}
  .brand {{ color: var(--accent); font-size: 13px; letter-spacing: 2px; font-weight: 700; text-transform: uppercase; }}
  h1 {{ margin: 8px 0 6px; font-size: 28px; }}
  .meta {{ color: var(--muted); font-size: 14px; display: flex; flex-wrap: wrap; gap: 16px; margin-top: 10px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 14px; margin: 20px 0; }}
  .stat {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }}
  .stat .label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.6px; }}
  .stat .val {{ font-size: 28px; font-weight: 700; margin-top: 4px; }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 20px; margin-bottom: 18px; }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 16px; }}
  .filters button, .filters input {{ background: var(--panel-2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 13px; }}
  .filters button {{ cursor: pointer; }}
  .filters button.active {{ border-color: var(--accent); color: var(--accent); }}
  details.finding {{ background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 12px; overflow: hidden; }}
  details.finding summary {{ padding: 14px 16px; cursor: pointer; display: flex; align-items: center; gap: 12px; flex-wrap: wrap; list-style: none; }}
  details.finding summary::-webkit-details-marker {{ display: none; }}
  .badge {{ font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 999px; text-transform: uppercase; }}
  .sev-Critical {{ background: rgba(239,68,68,.2); color: #fca5a5; border: 1px solid rgba(239,68,68,.4); }}
  .sev-High {{ background: rgba(249,115,22,.2); color: #fdba74; border: 1px solid rgba(249,115,22,.4); }}
  .sev-Medium {{ background: rgba(245,158,11,.2); color: #fde68a; border: 1px solid rgba(245,158,11,.4); }}
  .sev-Low {{ background: rgba(56,189,248,.2); color: #bae6fd; border: 1px solid rgba(56,189,248,.4); }}
  .sev-Informational {{ background: rgba(100,116,139,.25); color: #cbd5e1; border: 1px solid rgba(100,116,139,.4); }}
  .chip {{ display: inline-block; margin: 4px 6px 0 0; padding: 4px 10px; border-radius: 999px; font-size: 12px; background: rgba(34,211,238,.12); border: 1px solid rgba(34,211,238,.3); color: var(--accent); }}
  .body {{ padding: 0 16px 16px; border-top: 1px solid var(--border); font-size: 14px; }}
  .body h4 {{ margin: 12px 0 4px; color: var(--accent); font-size: 12px; text-transform: uppercase; letter-spacing: .5px; }}
  pre {{ background: #070e19; border: 1px solid var(--border); border-radius: 8px; padding: 10px; overflow-x: auto; font-size: 12px; color: #dbeafe; white-space: pre-wrap; word-break: break-word; }}
  .muted {{ color: var(--muted); }}
  footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 32px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div class="brand">ETHIGUARD • Automated Web Security Assessment Report</div>
    <h1>{html.escape(str(scan.get("display_name", "")))}</h1>
    <div class="meta">
      <span><strong>Scan ID:</strong> {html.escape(scan_id)}</span>
      <span><strong>Type:</strong> {html.escape(str(scan.get("target_type", "")).upper())}</span>
      <span><strong>Status:</strong> {html.escape(str(scan.get("status", "")).upper())}</span>
      <span><strong>Risk Score:</strong> {scan.get("overall_risk_score", 0)} / 100</span>
      <span><strong>Completed:</strong> {html.escape(str(scan.get("completed_at") or "N/A"))}</span>
    </div>
    {f'<div style="margin-top:12px">{tech_badges}</div>' if tech_badges else ''}
  </div>

  <div class="grid">
    <div class="stat"><div class="label">Total Findings</div><div class="val">{scan.get("total_findings", 0)}</div></div>
    <div class="stat"><div class="label">Critical</div><div class="val" style="color:var(--crit)">{sev_counts["Critical"]}</div></div>
    <div class="stat"><div class="label">High</div><div class="val" style="color:var(--high)">{sev_counts["High"]}</div></div>
    <div class="stat"><div class="label">Medium</div><div class="val" style="color:var(--med)">{sev_counts["Medium"]}</div></div>
    <div class="stat"><div class="label">Low</div><div class="val" style="color:var(--low)">{sev_counts["Low"]}</div></div>
    <div class="stat"><div class="label">Confirmed</div><div class="val" style="color:var(--accent)">{scan.get("confirmed_count", 0)}</div></div>
  </div>

  <div class="panel">
    <h2 style="margin-top:0">Findings &amp; Remediation</h2>
    <div class="filters">
      <button class="active" data-sev="ALL">All ({len(findings)})</button>
      <button data-sev="Critical">Critical ({sev_counts["Critical"]})</button>
      <button data-sev="High">High ({sev_counts["High"]})</button>
      <button data-sev="Medium">Medium ({sev_counts["Medium"]})</button>
      <button data-sev="Low">Low ({sev_counts["Low"]})</button>
      <button data-sev="Informational">Info ({sev_counts["Informational"]})</button>
      <input id="searchBox" type="search" placeholder="Search findings, CWE, file..." style="flex:1;min-width:200px" />
    </div>
    <div id="findingsList"></div>
  </div>

  <div class="panel">
    <h2 style="margin-top:0">Scan Scope &amp; Limitations</h2>
    <ul>{limitations_html}</ul>
  </div>

  <footer>Generated by ETHIGUARD – Automated Web Security Platform from live database records.</footer>
</div>
<script>
const FINDINGS = {findings_json_safe};
let activeSev = "ALL";
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[c]));
function render() {{
  const q = document.getElementById("searchBox").value.trim().toLowerCase();
  const root = document.getElementById("findingsList");
  const list = FINDINGS.filter(f => {{
    if (activeSev !== "ALL" && f.severity !== activeSev) return false;
    if (!q) return true;
    return [f.title, f.category, f.cwe_id, f.cve_id, f.affected_location, f.description].join(" ").toLowerCase().includes(q);
  }});
  if (!list.length) {{
    root.innerHTML = '<p class="muted">No findings match the current filter.</p>';
    return;
  }}
  root.innerHTML = list.map(f => `
    <details class="finding">
      <summary>
        <span class="badge sev-${{esc(f.severity)}}">${{esc(f.severity)}}</span>
        <strong style="flex:1">${{esc(f.title)}}</strong>
        <span class="muted">${{esc(f.validation_status)}}</span>
        <span class="muted">${{f.cvss_score != null ? 'CVSS ' + f.cvss_score : ''}}</span>
        <span class="muted">${{f.ai_confidence != null ? 'AI ' + Math.round(f.ai_confidence * 100) + '%' : ''}}</span>
      </summary>
      <div class="body">
        <p class="muted"><strong>ID:</strong> ${{esc(f.id)}} &bull; <strong>Category:</strong> ${{esc(f.category)}} &bull; <strong>CWE:</strong> ${{esc(f.cwe_id || 'N/A')}} ${{f.cve_id ? '&bull; <strong>CVE:</strong> ' + esc(f.cve_id) : ''}} &bull; <strong>OWASP:</strong> ${{esc(f.owasp_category || 'N/A')}}</p>
        <p class="muted"><strong>Location:</strong> ${{esc(f.affected_location)}}${{f.line_number ? ':' + f.line_number : ''}} &bull; <strong>Method:</strong> ${{esc(f.detection_method)}}${{f.model_version ? ' (' + esc(f.model_version) + ')' : ''}}</p>
        <h4>Description</h4><p>${{esc(f.description)}}</p>
        <h4>Evidence</h4><pre>${{esc(f.evidence)}}</pre>
        <h4>Potential Impact</h4><p>${{esc(f.impact)}}</p>
        <h4>Recommended Remediation</h4><p>${{esc(f.remediation)}}</p>
      </div>
    </details>
  `).join("");
}}
document.querySelectorAll(".filters button").forEach(btn => {{
  btn.addEventListener("click", () => {{
    document.querySelectorAll(".filters button").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    activeSev = btn.dataset.sev;
    render();
  }});
}});
document.getElementById("searchBox").addEventListener("input", render);
render();
</script>
</body>
</html>"""

    out_path = REPORTS_DIR / f"ethiguard_{scan_id}.html"
    out_path.write_text(page_html, encoding="utf-8")
    return out_path, out_path.stat().st_size
