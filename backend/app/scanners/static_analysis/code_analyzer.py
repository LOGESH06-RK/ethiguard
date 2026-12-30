from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

LogCallback = Callable[[int, str, str], None]

SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv", "dist", "build", ".dart_tool"}
TEXT_EXTENSIONS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx",
    ".php", ".java", ".rb", ".go", ".cs", ".dart",
    ".html", ".htm", ".sql", ".yaml", ".yml", ".json", ".xml", ".cfg", ".ini", ".conf",
}

SENSITIVE_VAR_RE = re.compile(
    r"(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|db[_-]?pass)",
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = {
    "", "none", "null", "changeme", "change_me", "your_api_key", "your-api-key",
    "example", "placeholder", "todo", "xxx", "test", "password", "secret", "<secret>",
    "your_password", "your_secret_key",
}


@dataclass
class RawFinding:
    title: str
    category: str
    cwe_id: Optional[str]
    owasp_category: Optional[str]
    affected_location: str
    line_number: Optional[int]
    description: str
    evidence: str
    detection_method: str
    snippet: str = ""
    cve_id: Optional[str] = None
    recommended_version: Optional[str] = None
    severity_hint: Optional[str] = None
    ai_confidence: Optional[float] = None
    model_version: Optional[str] = None


REGEX_RULES: List[Dict[str, Any]] = [
    {
        "id": "sqli_concat",
        "title": "Potential SQL Injection via Dynamic Query Construction",
        "category": "SQL Injection",
        "cwe_id": "CWE-89",
        "owasp_category": "A03:2021 – Injection",
        "exts": {".py", ".js", ".ts", ".php", ".java", ".rb", ".go", ".cs"},
        "pattern": re.compile(
            r"""(?:SELECT|INSERT|UPDATE|DELETE)\s+.{0,120}(?:\+\s*[a-zA-Z_$\[]|\$\{|%s|"\s*\.\s*\$|f["'].*\{)""",
            re.IGNORECASE,
        ),
        "description": "An SQL statement appears to be constructed using string concatenation, interpolation, or direct variable embedding instead of parameterized queries.",
        "severity_hint": "High",
    },
    {
        "id": "xss_dom_sink",
        "title": "Potential Cross-Site Scripting (XSS) Unsafe HTML Sink",
        "category": "Cross-Site Scripting",
        "cwe_id": "CWE-79",
        "owasp_category": "A03:2021 – Injection",
        "exts": {".js", ".ts", ".jsx", ".tsx", ".html", ".htm", ".php"},
        "pattern": re.compile(
            r"""(?:\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML|v-html\s*=|echo\s+\$_(?:GET|POST|REQUEST))""",
            re.IGNORECASE,
        ),
        "description": "Potentially untrusted data may be written directly to the DOM or HTML response without contextual output encoding or sanitization.",
        "severity_hint": "High",
    },
    {
        "id": "cmdi_shell",
        "title": "Potential OS Command Injection Sink",
        "category": "Command Injection",
        "cwe_id": "CWE-78",
        "owasp_category": "A03:2021 – Injection",
        "exts": {".js", ".ts", ".php", ".java", ".rb", ".py"},
        "pattern": re.compile(
            r"""(?:child_process\.exec\s*\(|shell_exec\s*\(|passthru\s*\(|proc_open\s*\(|Runtime\.getRuntime\(\)\.exec\s*\(|os\.system\s*\()""",
            re.IGNORECASE,
        ),
        "description": "A shell execution API was detected. If any argument includes user-controlled input without strict allow-listing and safe argument separation, arbitrary command execution may occur.",
        "severity_hint": "High",
    },
    {
        "id": "path_traversal",
        "title": "Potential Path Traversal / Arbitrary File Read",
        "category": "Path Traversal",
        "cwe_id": "CWE-22",
        "owasp_category": "A01:2021 – Broken Access Control",
        "exts": {".py", ".js", ".ts", ".php", ".java"},
        "pattern": re.compile(
            r"""(?:sendFile\s*\([^)]*(?:req\.|params|query)|fs\.readFile(?:Sync)?\s*\([^)]*(?:req\.|params|query)|(?:include|require)(?:_once)?\s*\(\s*\$_(?:GET|POST|REQUEST)|send_from_directory\s*\([^)]*request\.)""",
            re.IGNORECASE,
        ),
        "description": "File system access appears to reference request-derived parameters. Without canonical path verification against an allowed base directory, directory traversal may occur.",
        "severity_hint": "High",
    },
    {
        "id": "hardcoded_key",
        "title": "Hardcoded Cloud / API Credential Pattern",
        "category": "Hardcoded Credentials",
        "cwe_id": "CWE-798",
        "owasp_category": "A07:2021 – Identification and Authentication Failures",
        "exts": TEXT_EXTENSIONS,
        "pattern": re.compile(
            r"""(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|ghp_[0-9A-Za-z]{36}|-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----|\bsk-[a-zA-Z0-9]{20,}\b)""",
        ),
        "description": "A high-confidence credential or private key format was discovered embedded directly in source files.",
        "severity_hint": "Critical",
    },
    {
        "id": "weak_crypto",
        "title": "Weak Cryptographic Algorithm Usage",
        "category": "Weak Cryptography",
        "cwe_id": "CWE-327",
        "owasp_category": "A02:2021 – Cryptographic Failures",
        "exts": {".py", ".js", ".ts", ".php", ".java", ".cs", ".go"},
        "pattern": re.compile(
            r"""(?:createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)|\bmd5\s*\(|\bsha1\s*\(|Cipher\.getInstance\s*\(\s*["'](?:DES|RC4|AES/ECB))""",
            re.IGNORECASE,
        ),
        "description": "Legacy cryptographic hash or cipher algorithms (MD5, SHA-1, DES, RC4, ECB) are cryptographically weak and unsuitable for passwords, integrity tokens, or sensitive encryption.",
        "severity_hint": "Medium",
    },
    {
        "id": "insecure_auth_jwt",
        "title": "Insecure Authentication / JWT Configuration",
        "category": "Insecure Authentication",
        "cwe_id": "CWE-287",
        "owasp_category": "A07:2021 – Identification and Authentication Failures",
        "exts": {".py", ".js", ".ts", ".php", ".java"},
        "pattern": re.compile(
            r"""(?:algorithms?\s*[:=]\s*\[?\s*["']none["']|verify_signature["']?\s*[:=]\s*False|password\s*==\s*(?:stored|db|user)|SESSION_COOKIE_SECURE\s*=\s*False)""",
            re.IGNORECASE,
        ),
        "description": "An insecure authentication, password comparison, JWT verification, or session cookie setting was detected.",
        "severity_hint": "High",
    },
    {
        "id": "insecure_config",
        "title": "Insecure Application or TLS Configuration",
        "category": "Insecure Configuration",
        "cwe_id": "CWE-16",
        "owasp_category": "A05:2021 – Security Misconfiguration",
        "exts": {".py", ".js", ".ts", ".yaml", ".yml", ".json", ".ini", ".cfg", ".conf"},
        "pattern": re.compile(
            r"""(?:DEBUG\s*=\s*True|rejectUnauthorized\s*:\s*false|verify\s*=\s*False|allow_origins\s*=\s*\[\s*["']\*["']\s*\]|Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["'])""",
        ),
        "description": "A permissive debug mode, disabled TLS certificate validation, or wildcard CORS configuration was detected.",
        "severity_hint": "Medium",
    },
    {
        "id": "unsafe_upload",
        "title": "Potential Unsafe File Upload Handling",
        "category": "Unsafe File Upload",
        "cwe_id": "CWE-434",
        "owasp_category": "A04:2021 – Insecure Design",
        "exts": {".py", ".js", ".ts", ".php", ".java"},
        "pattern": re.compile(
            r"""(?:move_uploaded_file\s*\([^)]*\$_FILES|\.save\s*\([^)]*(?:file\.filename|originalname|upload\.filename)|multer\s*\(\s*\{[^}]{0,80}destination)""",
            re.IGNORECASE,
        ),
        "description": "File upload persistence using a client-supplied filename or broad destination was detected. Without strict extension/MIME allow-listing, size limits, and randomized filenames, unsafe file upload flaws may occur.",
        "severity_hint": "Medium",
    },
]


def _analyze_python_ast(rel_path: str, source: str) -> List[RawFinding]:
    findings: List[RawFinding] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return findings

    lines = source.splitlines()

    def line_excerpt(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:220]
        return ""

    def window_snippet(lineno: int) -> str:
        start = max(0, lineno - 3)
        end = min(len(lines), lineno + 3)
        return "\n".join(lines[start:end])[:1200]

    for node in ast.walk(tree):
        # 1. Dangerous calls
        if isinstance(node, ast.Call):
            call_name = ""
            if isinstance(node.func, ast.Name):
                call_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                parent = ast.unparse(node.func.value) if hasattr(ast, "unparse") else ""
                call_name = f"{parent}.{node.func.attr}" if parent else node.func.attr

            lineno = getattr(node, "lineno", 1)

            if call_name in ("eval", "exec"):
                if node.args and not isinstance(node.args[0], ast.Constant):
                    findings.append(RawFinding(
                        title=f"Dynamic Code Execution via {call_name}()",
                        category="Command Injection",
                        cwe_id="CWE-95",
                        owasp_category="A03:2021 – Injection",
                        affected_location=rel_path,
                        line_number=lineno,
                        description=f"AST analysis found `{call_name}()` invoked with a non-constant expression, which may allow arbitrary code execution if input is untrusted.",
                        evidence=line_excerpt(lineno),
                        detection_method="Python AST",
                        snippet=window_snippet(lineno),
                        severity_hint="High",
                    ))

            elif call_name.endswith(("subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_output")):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(RawFinding(
                            title="Subprocess Execution with shell=True",
                            category="Command Injection",
                            cwe_id="CWE-78",
                            owasp_category="A03:2021 – Injection",
                            affected_location=rel_path,
                            line_number=lineno,
                            description="Invoking subprocess with `shell=True` passes commands through a system shell and exposes the application to command injection if any argument is dynamic.",
                            evidence=line_excerpt(lineno),
                            detection_method="Python AST",
                            snippet=window_snippet(lineno),
                            severity_hint="High",
                        ))

            elif call_name.endswith(("pickle.loads", "pickle.load")):
                findings.append(RawFinding(
                    title="Unsafe Deserialization via pickle",
                    category="Insecure Configuration",
                    cwe_id="CWE-502",
                    owasp_category="A08:2021 – Software and Data Integrity Failures",
                    affected_location=rel_path,
                    line_number=lineno,
                    description="`pickle.load/loads` can execute arbitrary code when deserializing untrusted data.",
                    evidence=line_excerpt(lineno),
                    detection_method="Python AST",
                    snippet=window_snippet(lineno),
                    severity_hint="High",
                ))

            elif call_name.endswith("yaml.load"):
                has_safe = any(kw.arg == "Loader" and "Safe" in (ast.unparse(kw.value) if hasattr(ast, "unparse") else "") for kw in node.keywords)
                if not has_safe:
                    findings.append(RawFinding(
                        title="Unsafe YAML Deserialization (Missing SafeLoader)",
                        category="Insecure Configuration",
                        cwe_id="CWE-502",
                        owasp_category="A08:2021 – Software and Data Integrity Failures",
                        affected_location=rel_path,
                        line_number=lineno,
                        description="`yaml.load()` without `SafeLoader` can instantiate arbitrary Python objects.",
                        evidence=line_excerpt(lineno),
                        detection_method="Python AST",
                        snippet=window_snippet(lineno),
                        severity_hint="Medium",
                    ))

            elif call_name.endswith((".execute", ".executemany")) and node.args:
                arg0 = node.args[0]
                is_dynamic_sql = isinstance(arg0, (ast.JoinedStr, ast.BinOp)) or (
                    isinstance(arg0, ast.Call)
                    and isinstance(arg0.func, ast.Attribute)
                    and arg0.func.attr == "format"
                )
                if is_dynamic_sql:
                    findings.append(RawFinding(
                        title="SQL Injection Risk in Parameterized Query Call",
                        category="SQL Injection",
                        cwe_id="CWE-89",
                        owasp_category="A03:2021 – Injection",
                        affected_location=rel_path,
                        line_number=lineno,
                        description="AST analysis detected dynamic string construction (f-string, concatenation, or `.format()`) directly inside a database `execute()` call.",
                        evidence=line_excerpt(lineno),
                        detection_method="Python AST",
                        snippet=window_snippet(lineno),
                        severity_hint="Critical",
                    ))

            elif call_name.endswith(("hashlib.md5", "hashlib.sha1")):
                findings.append(RawFinding(
                    title=f"Weak Hash Function ({call_name})",
                    category="Weak Cryptography",
                    cwe_id="CWE-327",
                    owasp_category="A02:2021 – Cryptographic Failures",
                    affected_location=rel_path,
                    line_number=lineno,
                    description=f"`{call_name}` is vulnerable to collision attacks and should not be used for passwords, tokens, or integrity verification.",
                    evidence=line_excerpt(lineno),
                    detection_method="Python AST",
                    snippet=window_snippet(lineno),
                    severity_hint="Medium",
                ))

            elif call_name.endswith("render_template_string") and node.args and not isinstance(node.args[0], ast.Constant):
                findings.append(RawFinding(
                    title="Potential Server-Side Template Injection / XSS",
                    category="Cross-Site Scripting",
                    cwe_id="CWE-79",
                    owasp_category="A03:2021 – Injection",
                    affected_location=rel_path,
                    line_number=lineno,
                    description="`render_template_string()` was passed a dynamic template string, risking SSTI and XSS if user data is interpolated.",
                    evidence=line_excerpt(lineno),
                    detection_method="Python AST",
                    snippet=window_snippet(lineno),
                    severity_hint="High",
                ))

        # 2. Hardcoded secret assignments
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value.strip()
            if len(val) >= 6 and val.lower() not in PLACEHOLDER_VALUES:
                for target in node.targets:
                    tname = target.id if isinstance(target, ast.Name) else (
                        target.attr if isinstance(target, ast.Attribute) else ""
                    )
                    if tname and SENSITIVE_VAR_RE.search(tname):
                        lineno = getattr(node, "lineno", 1)
                        masked = val[:2] + "*" * max(3, min(10, len(val) - 3)) + val[-1:] if len(val) >= 5 else "****"
                        findings.append(RawFinding(
                            title=f"Hardcoded Secret in Variable '{tname}'",
                            category="Hardcoded Credentials",
                            cwe_id="CWE-798",
                            owasp_category="A07:2021 – Identification and Authentication Failures",
                            affected_location=rel_path,
                            line_number=lineno,
                            description=f"Variable `{tname}` is assigned a literal string value in source code instead of being loaded from environment variables or a secret manager.",
                            evidence=f"{tname} = \"{masked}\" (redacted)",
                            detection_method="Python AST",
                            snippet=window_snippet(lineno),
                            severity_hint="High",
                        ))

    return findings


def analyze_source_tree(root_dir: Path, log: LogCallback) -> Tuple[List[RawFinding], List[Tuple[str, int, str]]]:
    """
    Runs AST analysis (Python) and multi-language static security rules across an extracted project.
    Also extracts code snippets (file_path, start_line, code_text) for AI classification.
    NEVER executes any uploaded code.
    """
    findings: List[RawFinding] = []
    ai_snippets: List[Tuple[str, int, str]] = []
    seen_dedup: set[tuple[str, Optional[int], str]] = set()
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            full = Path(dirpath) / fname
            rel = str(full.relative_to(root_dir)).replace("\\", "/")
            ext = full.suffix.lower()
            lower = fname.lower()

            if ext not in TEXT_EXTENSIONS and not lower.startswith(".env"):
                continue
            try:
                if full.stat().st_size > 512 * 1024:
                    continue
                content = full.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            files_scanned += 1

            # Python AST pass
            if ext == ".py":
                for f in _analyze_python_ast(rel, content):
                    key = (f.affected_location, f.line_number, f.category)
                    if key not in seen_dedup:
                        seen_dedup.add(key)
                        findings.append(f)

            # Regex rules pass
            lines = content.splitlines()
            for lineno, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                    continue
                for rule in REGEX_RULES:
                    if ext not in rule["exts"] and not lower.startswith(".env"):
                        continue
                    if rule["pattern"].search(line):
                        key = (rel, lineno, rule["category"])
                        if key in seen_dedup:
                            continue
                        seen_dedup.add(key)
                        evidence = stripped[:220]
                        if rule["id"] == "hardcoded_key":
                            evidence = stripped[:20] + "... [REDACTED]"
                        start = max(0, lineno - 3)
                        end = min(len(lines), lineno + 3)
                        findings.append(RawFinding(
                            title=rule["title"],
                            category=rule["category"],
                            cwe_id=rule["cwe_id"],
                            owasp_category=rule["owasp_category"],
                            affected_location=rel,
                            line_number=lineno,
                            description=rule["description"],
                            evidence=evidence,
                            detection_method="Static Pattern Rule",
                            snippet="\n".join(lines[start:end])[:1200],
                            severity_hint=rule["severity_hint"],
                        ))

            # Collect .env exposure warning (if real values present)
            if lower == ".env" and any("=" in ln and not ln.strip().startswith("#") for ln in lines):
                non_comment = [ln for ln in lines if "=" in ln and not ln.strip().startswith("#")]
                has_secret_key = any(SENSITIVE_VAR_RE.search(ln.split("=", 1)[0]) and len(ln.split("=", 1)[1].strip()) > 3 for ln in non_comment)
                if has_secret_key:
                    key = (rel, 1, "Hardcoded Credentials")
                    if key not in seen_dedup:
                        seen_dedup.add(key)
                        findings.append(RawFinding(
                            title="Sensitive .env Configuration File Bundled in Archive",
                            category="Hardcoded Credentials",
                            cwe_id="CWE-798",
                            owasp_category="A05:2021 – Security Misconfiguration",
                            affected_location=rel,
                            line_number=1,
                            description="A `.env` file containing secret-like keys was packaged inside the project archive. Secrets should not be committed or distributed in source ZIPs.",
                            evidence=f"{len(non_comment)} environment assignment(s) detected (values redacted).",
                            detection_method="Static Config Check",
                            severity_hint="High",
                        ))

            # Collect compact code chunks for AI classifier (capped for speed)
            if ext in {".py", ".js", ".ts", ".php", ".java", ".jsx", ".tsx"} and len(ai_snippets) < 40:
                chunk_size = 20
                for start in range(0, min(len(lines), 120), chunk_size):
                    chunk = "\n".join(lines[start : start + chunk_size]).strip()
                    if len(chunk) >= 40:
                        ai_snippets.append((rel, start + 1, chunk[:1200]))
                    if len(ai_snippets) >= 40:
                        break

    log(4, "INFO", f"Static analysis scanned {files_scanned} source file(s) and produced {len(findings)} rule/AST finding(s).")
    return findings, ai_snippets
