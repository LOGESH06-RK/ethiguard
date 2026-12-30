from __future__ import annotations

from typing import Dict, List, Tuple

from app.scanners.static_analysis.code_analyzer import RawFinding


def classify_validation_status(finding: RawFinding) -> Tuple[str, str]:
    """
    Assigns an honest validation status based strictly on concrete evidence.
    Allowed statuses:
      - 'Confirmed'
      - 'Suspected'
      - 'Unverified'
      - 'False Positive'
      - 'No vulnerability detected'
    """
    method = finding.detection_method
    conf = finding.ai_confidence

    if method in ("HTTP Header Analysis", "Cookie Flag Inspection", "TLS Handshake Inspection", "Safe HTTP Inspection"):
        return "Confirmed", f"Directly observed via {method}."

    if method == "OSV Dependency Database":
        return "Confirmed", "Matched exact package version against OSV vulnerability advisory database."

    if method == "Static Config Check":
        return "Confirmed", "Sensitive configuration file directly observed inside uploaded archive."

    if method == "Python AST":
        return "Confirmed" if finding.category in ("Hardcoded Credentials", "Weak Cryptography") else "Suspected", (
            "Structurally verified by Python AST parser; runtime exploitability depends on execution path and input sanitization."
        )

    if method == "Passive Form Analysis":
        return "Suspected", "No visible anti-CSRF token field in HTML; header/SameSite mitigations could still apply."

    if method.startswith("AI Hybrid"):
        if conf is not None and conf >= 0.72:
            return "Suspected", f"Flagged by AI model ({conf:.0%} confidence); requires manual code review to confirm exploitability."
        return "Unverified", f"Low-to-moderate AI prediction ({(conf or 0):.0%} confidence); treat as triage hint only."

    if method == "Static Pattern Rule":
        if finding.category == "Hardcoded Credentials":
            return "Confirmed", "Matched high-confidence credential/key format."
        return "Suspected", "Matched static code pattern rule; manual verification recommended to rule out safe sanitization."

    return "Unverified", "Insufficient automated evidence to confirm exploitability."


def validate_findings(findings: List[RawFinding]) -> Tuple[List[Tuple[RawFinding, str]], List[Dict[str, str]]]:
    validated: List[Tuple[RawFinding, str]] = []
    records: List[Dict[str, str]] = []
    for f in findings:
        status, rationale = classify_validation_status(f)
        validated.append((f, status))
        records.append({
            "check_name": f"Evidence Validation: {f.title[:70]}",
            "category": f.category,
            "method": f.detection_method,
            "target": f"{f.affected_location}:{f.line_number}" if f.line_number else f.affected_location,
            "outcome": status,
            "evidence": rationale,
        })
    return validated, records
