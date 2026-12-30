from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional, Tuple

from app.scanners.static_analysis.code_analyzer import RawFinding

# Representative CVSS v3.1 base scores & vectors per vulnerability category.
# Note: AI prediction confidence is ALWAYS stored separately and never conflated with CVSS score.
CVSS_PROFILES: Dict[str, Dict[str, Any]] = {
    "SQL Injection": {
        "score": 8.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "impact": "Attackers could read, modify, or delete database records, potentially bypassing authentication or compromising application data.",
        "remediation": "Use parameterized queries (prepared statements) or ORM bindings exclusively. Never concatenate or interpolate user input into SQL strings. Apply least-privilege database permissions.",
        "cwe": "CWE-89",
        "owasp": "A03:2021 – Injection",
        "refs": ["https://owasp.org/www-community/attacks/SQL_Injection", "https://cwe.mitre.org/data/definitions/89.html"],
    },
    "Command Injection": {
        "score": 8.6,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "impact": "Untrusted input reaching shell execution APIs can lead to arbitrary command execution, data loss, or host compromise.",
        "remediation": "Avoid shell execution (`shell=True`, `eval`, `exec`, `os.system`). Use parameterized argument arrays (`subprocess.run([...], shell=False)`) and strict input allow-listing.",
        "cwe": "CWE-78",
        "owasp": "A03:2021 – Injection",
        "refs": ["https://owasp.org/www-community/attacks/Command_Injection", "https://cwe.mitre.org/data/definitions/78.html"],
    },
    "Cross-Site Scripting": {
        "score": 6.1,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "impact": "Injected scripts executed in victim browsers may hijack sessions, alter page contents, or steal sensitive data visible in the DOM.",
        "remediation": "Apply context-aware output encoding (`textContent`, template auto-escaping, HTML sanitizers such as DOMPurify for rich HTML) and enforce a strict Content-Security-Policy (CSP).",
        "cwe": "CWE-79",
        "owasp": "A03:2021 – Injection",
        "refs": ["https://owasp.org/www-community/attacks/xss/", "https://cwe.mitre.org/data/definitions/79.html"],
    },
    "Path Traversal": {
        "score": 7.5,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "impact": "Unvalidated file paths may allow unauthorized reading or overwriting of sensitive server files outside the intended root directory.",
        "remediation": "Canonicalize paths (`Path.resolve()`), verify containment with `is_relative_to(BASE_DIR)`, strip directory components (`basename`), and prefer indirect file IDs over raw filenames.",
        "cwe": "CWE-22",
        "owasp": "A01:2021 – Broken Access Control",
        "refs": ["https://owasp.org/www-community/attacks/Path_Traversal", "https://cwe.mitre.org/data/definitions/22.html"],
    },
    "Cross-Site Request Forgery": {
        "score": 5.4,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "impact": "Authenticated users may be tricked into submitting unintended state-changing requests via third-party sites.",
        "remediation": "Implement synchronizer/anti-CSRF tokens on state-changing requests, enforce `SameSite=Lax` or `Strict` cookies, and validate `Origin`/`Referer` headers server-side.",
        "cwe": "CWE-352",
        "owasp": "A01:2021 – Broken Access Control",
        "refs": ["https://owasp.org/www-community/attacks/csrf", "https://cwe.mitre.org/data/definitions/352.html"],
    },
    "Hardcoded Credentials": {
        "score": 8.2,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "impact": "Exposed credentials or private keys in source code can be abused to access cloud APIs, databases, or internal services.",
        "remediation": "Rotate any exposed keys immediately. Move all secrets to environment variables or a dedicated secret manager (Vault, AWS Secrets Manager, Azure Key Vault) and add secret scanning to CI.",
        "cwe": "CWE-798",
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "refs": ["https://cwe.mitre.org/data/definitions/798.html"],
    },
    "Weak Cryptography": {
        "score": 5.9,
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "impact": "Broken hashes (MD5/SHA-1), weak ciphers (DES/RC4/ECB), or predictable randomness weaken confidentiality and authentication guarantees.",
        "remediation": "Use Argon2id, bcrypt, or scrypt for password hashing; SHA-256/SHA-3 for digests; AES-256-GCM or ChaCha20-Poly1305 for encryption; and CSPRNG (`secrets`/`crypto.randomBytes`) for tokens.",
        "cwe": "CWE-327",
        "owasp": "A02:2021 – Cryptographic Failures",
        "refs": ["https://cwe.mitre.org/data/definitions/327.html"],
    },
    "Insecure Authentication": {
        "score": 7.3,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
        "impact": "Weak JWT verification, plain-text password comparisons, or insecure cookie flags expose user sessions to hijacking or spoofing.",
        "remediation": "Verify JWT signatures with strict algorithm allow-lists, compare hashes in constant time, enforce `Secure`, `HttpOnly`, and `SameSite` flags on session cookies, and validate authorization server-side.",
        "cwe": "CWE-287",
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "refs": ["https://cwe.mitre.org/data/definitions/287.html"],
    },
    "Unsafe File Upload": {
        "score": 6.5,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
        "impact": "Unrestricted uploads may lead to stored XSS, overwriting server files, denial of service, or server-side execution in misconfigured directories.",
        "remediation": "Enforce strict extension and MIME allow-lists, cap file size, store files outside the web root with generated UUID filenames, and serve with `Content-Disposition: attachment`.",
        "cwe": "CWE-434",
        "owasp": "A04:2021 – Insecure Design",
        "refs": ["https://cwe.mitre.org/data/definitions/434.html"],
    },
    "Vulnerable Dependency": {
        "score": 7.5,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "impact": "Third-party libraries with known advisories may introduce exploitable flaws into the application supply chain.",
        "remediation": "Upgrade the affected dependency to the patched version listed in the advisory and lock dependency versions with automated vulnerability checks in CI.",
        "cwe": "CWE-1104",
        "owasp": "A06:2021 – Vulnerable and Outdated Components",
        "refs": ["https://osv.dev/"],
    },
    "Insecure Configuration": {
        "score": 5.3,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "impact": "Permissive configurations, debug endpoints, missing HTTP security headers, or disabled TLS validation weaken defense-in-depth.",
        "remediation": "Disable debug mode in production, enforce HTTPS/HSTS and strict CSP headers, restrict CORS origins, enable TLS verification, and avoid unsafe deserialization (`pickle`, `yaml.load`).",
        "cwe": "CWE-16",
        "owasp": "A05:2021 – Security Misconfiguration",
        "refs": ["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
    },
}

HINT_TO_CVSS: Dict[str, Tuple[str, float]] = {
    "Critical": ("Critical", 9.1),
    "High": ("High", 7.5),
    "Medium": ("Medium", 5.3),
    "Low": ("Low", 3.1),
    "Informational": ("Informational", 0.0),
}


def cvss_to_severity(score: Optional[float]) -> str:
    if score is None or score == 0.0:
        return "Informational"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "Informational"


def enrich_and_score_findings(
    scan_id: str,
    validated_pairs: List[Tuple[RawFinding, str]],
) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    enriched: List[Dict[str, Any]] = []
    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }
    confirmed = 0
    suspected = 0

    for finding, val_status in validated_pairs:
        profile = CVSS_PROFILES.get(finding.category, CVSS_PROFILES["Insecure Configuration"])

        # Honor explicit hint for headers/info/critical secrets while using CVSS baseline for core classes
        if finding.severity_hint == "Informational":
            cvss_score = 0.0
            cvss_vector = None
            severity = "Informational"
        elif finding.severity_hint == "Low":
            cvss_score = 3.1
            cvss_vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
            severity = "Low"
        elif finding.severity_hint == "Critical" and finding.category in ("SQL Injection", "Hardcoded Credentials"):
            cvss_score = 9.1 if finding.category == "SQL Injection" else 9.0
            cvss_vector = profile["vector"]
            severity = "Critical"
        else:
            cvss_score = profile["score"]
            cvss_vector = profile["vector"]
            severity = cvss_to_severity(cvss_score)

        # For AI-only suspected/unverified hints without static AST confirmation, avoid inflating to Critical
        if finding.detection_method.startswith("AI Hybrid") and severity == "Critical":
            cvss_score = 8.2
            severity = "High"

        remediation = profile["remediation"]
        if finding.recommended_version:
            remediation = f"Upgrade the affected package to version {finding.recommended_version} or newer. {remediation}"

        counts[severity] = counts.get(severity, 0) + 1
        if val_status == "Confirmed":
            confirmed += 1
        elif val_status == "Suspected":
            suspected += 1

        enriched.append({
            "id": f"EG-{uuid.uuid4().hex[:8].upper()}",
            "scan_id": scan_id,
            "title": finding.title,
            "category": finding.category,
            "cwe_id": finding.cwe_id or profile["cwe"],
            "cve_id": finding.cve_id,  # Never fabricate CVE IDs
            "owasp_category": finding.owasp_category or profile["owasp"],
            "severity": severity,
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "ai_confidence": round(finding.ai_confidence, 4) if finding.ai_confidence is not None else None,
            "detection_method": finding.detection_method,
            "model_version": finding.model_version,
            "affected_location": finding.affected_location,
            "line_number": finding.line_number,
            "description": finding.description,
            "evidence": finding.evidence,
            "impact": profile["impact"],
            "validation_status": val_status,
            "remediation": remediation,
            "references": profile["refs"],
        })

    # Sort findings by severity then CVSS descending
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    enriched.sort(key=lambda x: (order.get(x["severity"], 5), -(x["cvss_score"] or 0.0)))

    # Overall weighted risk score (0–100) derived from actual finding counts
    raw_risk = (
        counts["Critical"] * 22
        + counts["High"] * 12
        + counts["Medium"] * 5
        + counts["Low"] * 2
        + counts["Informational"] * 0.5
    )
    overall_risk = round(min(100.0, raw_risk), 1)

    metrics = {
        "total_findings": len(enriched),
        "critical_count": counts["Critical"],
        "high_count": counts["High"],
        "medium_count": counts["Medium"],
        "low_count": counts["Low"],
        "info_count": counts["Informational"],
        "confirmed_count": confirmed,
        "suspected_count": suspected,
        "overall_risk_score": overall_risk,
    }
    return enriched, metrics
