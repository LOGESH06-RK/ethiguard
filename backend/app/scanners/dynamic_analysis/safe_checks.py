from __future__ import annotations

from typing import Any, Callable, Dict, List

from app.scanners.static_analysis.code_analyzer import RawFinding

LogCallback = Callable[[int, str, str], None]

HEADER_GUIDANCE: Dict[str, Dict[str, str]] = {
    "Strict-Transport-Security": {
        "cwe": "CWE-319",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "Medium",
        "desc": "HTTP Strict-Transport-Security (HSTS) header is missing, leaving users susceptible to SSL-stripping or protocol downgrade attacks on first visit.",
    },
    "Content-Security-Policy": {
        "cwe": "CWE-693",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "Medium",
        "desc": "Content-Security-Policy (CSP) header is absent. CSP provides defense-in-depth against Cross-Site Scripting (XSS) and unauthorized resource loading.",
    },
    "X-Frame-Options": {
        "cwe": "CWE-1021",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "Low",
        "desc": "X-Frame-Options header is absent, increasing clickjacking risk if not mitigated by CSP `frame-ancestors`.",
    },
    "X-Content-Type-Options": {
        "cwe": "CWE-693",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "Low",
        "desc": "X-Content-Type-Options (`nosniff`) is absent, allowing browsers to MIME-sniff responses.",
    },
    "Referrer-Policy": {
        "cwe": "CWE-200",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "Informational",
        "desc": "Referrer-Policy header is absent, which may leak full URLs in cross-origin Referer headers.",
    },
    "Permissions-Policy": {
        "cwe": "CWE-693",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "Informational",
        "desc": "Permissions-Policy header is not set to restrict browser APIs (camera, microphone, geolocation).",
    },
}


def run_safe_dynamic_checks(
    recon: Dict[str, Any],
    config: Dict[str, Any],
    log: LogCallback,
) -> tuple[List[RawFinding], List[Dict[str, str]]]:
    """
    Performs strictly passive and non-destructive security checks on reconnaissance data.
    Never sends destructive or exploitation payloads.
    """
    findings: List[RawFinding] = []
    validation_records: List[Dict[str, str]] = []
    http_sec = recon.get("http_security") or {}
    target_url = recon.get("target_url", "target")

    if not http_sec.get("reachable"):
        validation_records.append({
            "check_name": "HTTP Reachability Check",
            "category": "Availability",
            "method": "Safe HTTP GET",
            "target": target_url,
            "outcome": "Unverified",
            "evidence": str(http_sec.get("error") or "Target was not reachable over HTTP/HTTPS."),
        })
        return findings, validation_records

    # 1. HTTPS & TLS checks
    tls = http_sec.get("tls") or {}
    if not http_sec.get("https_used"):
        findings.append(RawFinding(
            title="Website Does Not Enforce HTTPS",
            category="Insecure Configuration",
            cwe_id="CWE-319",
            owasp_category="A02:2021 – Cryptographic Failures",
            affected_location=http_sec.get("final_url", target_url),
            line_number=None,
            description="The target final response was served over unencrypted HTTP instead of HTTPS.",
            evidence=f"Final URL scheme: {http_sec.get('final_url', target_url)}",
            detection_method="Safe HTTP Inspection",
            severity_hint="High",
        ))
        validation_records.append({
            "check_name": "HTTPS Enforcement",
            "category": "Transport Security",
            "method": "Passive HTTP Inspection",
            "target": target_url,
            "outcome": "Confirmed",
            "evidence": f"Served over plaintext HTTP ({http_sec.get('final_url')}).",
        })
    elif tls.get("verified") is False:
        findings.append(RawFinding(
            title="TLS Certificate Validation Issue",
            category="Weak Cryptography",
            cwe_id="CWE-295",
            owasp_category="A02:2021 – Cryptographic Failures",
            affected_location=recon.get("domain", target_url),
            line_number=None,
            description="The server TLS certificate failed standard verification checks.",
            evidence=str(tls.get("error", "Certificate verification failed.")),
            detection_method="TLS Handshake Inspection",
            severity_hint="High",
        ))
        validation_records.append({
            "check_name": "TLS Certificate Validation",
            "category": "Transport Security",
            "method": "Passive TLS Handshake",
            "target": recon.get("domain", target_url),
            "outcome": "Confirmed",
            "evidence": str(tls.get("error", "Invalid certificate")),
        })
    else:
        days_left = tls.get("days_remaining")
        if isinstance(days_left, int) and days_left < 30:
            findings.append(RawFinding(
                title=f"TLS Certificate Expiring Soon ({days_left} days remaining)",
                category="Insecure Configuration",
                cwe_id="CWE-298",
                owasp_category="A02:2021 – Cryptographic Failures",
                affected_location=recon.get("domain", target_url),
                line_number=None,
                description="The active TLS certificate will expire soon and should be renewed.",
                evidence=f"notAfter: {tls.get('not_after')} ({days_left} days remaining).",
                detection_method="TLS Handshake Inspection",
                severity_hint="Medium" if days_left < 14 else "Low",
            ))
        validation_records.append({
            "check_name": "HTTPS & TLS Certificate",
            "category": "Transport Security",
            "method": "Passive TLS Handshake",
            "target": recon.get("domain", target_url),
            "outcome": "No vulnerability detected",
            "evidence": f"Valid TLS ({tls.get('protocol')}, expires in {days_left} days).",
        })

    # 2. Missing security headers
    if config.get("header_analysis", True):
        missing = http_sec.get("missing_security_headers") or []
        present = http_sec.get("present_security_headers") or {}
        csp_val = present.get("Content-Security-Policy", "")
        for h in missing:
            if h == "X-Frame-Options" and "frame-ancestors" in csp_val.lower():
                continue
            meta = HEADER_GUIDANCE.get(h)
            if not meta:
                continue
            findings.append(RawFinding(
                title=f"Missing HTTP Security Header: {h}",
                category="Insecure Configuration",
                cwe_id=meta["cwe"],
                owasp_category=meta["owasp"],
                affected_location=http_sec.get("final_url", target_url),
                line_number=None,
                description=meta["desc"],
                evidence=f"Header '{h}' was not present in the HTTP {http_sec.get('status_code')} response.",
                detection_method="HTTP Header Analysis",
                severity_hint=meta["severity"],
            ))
        validation_records.append({
            "check_name": "HTTP Security Headers",
            "category": "Security Headers",
            "method": "Passive HTTP Inspection",
            "target": http_sec.get("final_url", target_url),
            "outcome": "Confirmed" if missing else "No vulnerability detected",
            "evidence": f"{len(present)} present, {len(missing)} missing ({', '.join(missing[:5])})." if missing else "All key security headers observed.",
        })

        # Technology disclosure headers
        for hdr in ("server", "x_powered_by"):
            val = http_sec.get(hdr)
            if val and any(ch.isdigit() for ch in str(val)):
                label = "Server" if hdr == "server" else "X-Powered-By"
                findings.append(RawFinding(
                    title=f"Software Version Disclosure via {label} Header",
                    category="Insecure Configuration",
                    cwe_id="CWE-200",
                    owasp_category="A05:2021 – Security Misconfiguration",
                    affected_location=http_sec.get("final_url", target_url),
                    line_number=None,
                    description=f"The `{label}` HTTP header exposes server/framework version information that aids fingerprinting.",
                    evidence=f"{label}: {val}",
                    detection_method="HTTP Header Analysis",
                    severity_hint="Informational",
                ))

        # 3. Cookie security flags
        cookies = http_sec.get("cookies") or []
        insecure_cookies = [c for c in cookies if not c.get("secure") or not c.get("httponly") or not c.get("samesite")]
        for ck in insecure_cookies:
            missing_flags = [
                f for f, ok in (
                    ("Secure", ck.get("secure")),
                    ("HttpOnly", ck.get("httponly")),
                    ("SameSite", bool(ck.get("samesite"))),
                )
                if not ok
            ]
            findings.append(RawFinding(
                title=f"Cookie '{ck['name']}' Missing Security Flags ({', '.join(missing_flags)})",
                category="Insecure Authentication",
                cwe_id="CWE-614",
                owasp_category="A05:2021 – Security Misconfiguration",
                affected_location=http_sec.get("final_url", target_url),
                line_number=None,
                description="Cookies lacking Secure, HttpOnly, or SameSite attributes increase exposure to session interception, XSS theft, or CSRF.",
                evidence=f"Set-Cookie '{ck['name']}': secure={ck.get('secure')}, httponly={ck.get('httponly')}, samesite={ck.get('samesite')}",
                detection_method="Cookie Flag Inspection",
                severity_hint="Medium" if "HttpOnly" in missing_flags or "Secure" in missing_flags else "Low",
            ))

    # 4. Passive CSRF check on discovered HTML POST forms
    crawl = recon.get("crawl") or {}
    forms = crawl.get("forms") or []
    post_forms_no_csrf = [f for f in forms if f.get("method") == "POST" and not f.get("has_csrf_field")]
    for fm in post_forms_no_csrf[:5]:
        findings.append(RawFinding(
            title="POST Form Without Visible Anti-CSRF Token Field",
            category="Cross-Site Request Forgery",
            cwe_id="CWE-352",
            owasp_category="A01:2021 – Broken Access Control",
            affected_location=fm.get("page_url", target_url),
            line_number=None,
            description="A discovered HTML POST form did not contain a recognizable hidden CSRF token input. Note: APIs or frameworks may enforce CSRF via SameSite cookies or custom headers.",
            evidence=f"POST form action='{fm.get('action')}' with {len(fm.get('inputs', []))} input field(s); no csrf/xsrf/_token input detected.",
            detection_method="Passive Form Analysis",
            severity_hint="Medium",
        ))
    if forms:
        validation_records.append({
            "check_name": "Passive CSRF Token Inspection",
            "category": "Cross-Site Request Forgery",
            "method": "Passive HTML Form Analysis",
            "target": target_url,
            "outcome": "Suspected" if post_forms_no_csrf else "No vulnerability detected",
            "evidence": f"Inspected {len(forms)} form(s); {len(post_forms_no_csrf)} POST form(s) lacked visible anti-CSRF fields.",
        })

    # 5. Passive input surface awareness (SQLi/XSS/Path/CMDi not actively exploited)
    params = crawl.get("parameters") or []
    validation_records.append({
        "check_name": "Safe Non-Destructive Injection Policy",
        "category": "SQL Injection / XSS / Command Injection / Path Traversal",
        "method": "Policy & Surface Audit",
        "target": target_url,
        "outcome": "No active exploitation performed",
        "evidence": f"Discovered {len(params)} input parameter(s). Active attack simulation against public hosts is restricted by ETHIGUARD safety policy; use static ZIP analysis for deep code-level inspection.",
    })

    log(5, "INFO", f"Safe dynamic inspection produced {len(findings)} finding(s) and {len(validation_records)} validation record(s).")
    return findings, validation_records
