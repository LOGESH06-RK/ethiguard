from __future__ import annotations

import math
import re
from typing import Dict, List, Tuple

import numpy as np

SQL_KW_RE = re.compile(r"\b(select|insert|update|delete|from|where|union|execute|query|raw)\b", re.I)
XSS_KW_RE = re.compile(r"(innerhtml|outerhtml|document\.write|dangerouslysetinnerhtml|v-html|render_template_string|markup|echo\s+\$_|res\.send)", re.I)
CMDI_KW_RE = re.compile(r"(subprocess|shell\s*=\s*true|os\.system|os\.popen|shell_exec|passthru|child_process|execsync|runtime\.getruntime|\beval\(|\bexec\()", re.I)
PATH_KW_RE = re.compile(r"(sendfile|send_file|readfile|readfilesync|include\(|require_once|extractall|paths\.get|open\(|fileresponse|file_get_contents)", re.I)
SECRET_KW_RE = re.compile(r"(password|secret|api_key|apikey|token|private key|akia|aiza|ghp_|sk-)", re.I)
CRYPTO_KW_RE = re.compile(r"(md5|sha1|sha-1|des|rc4|ecb|math\.random|random\.randint)", re.I)
AUTH_KW_RE = re.compile(r"(verify_signature|none|cookie|httponly|secure|jwt|session|is_admin|ignoreexpiration|password\s*==)", re.I)
CONFIG_KW_RE = re.compile(r"(debug\s*=\s*true|verify\s*=\s*false|rejectunauthorized|allow_origins|pickle\.load|yaml\.load|display_errors|wtf_csrf|resolve_entities|allowall)", re.I)
UPLOAD_KW_RE = re.compile(r"(upload|move_uploaded_file|originalname|filename|multer|transferto|\.save\()", re.I)
SAFE_KW_RE = re.compile(r"(preparestatement|prepared|environ\.get|getenv|process\.env|safe_load|scrypt|bcrypt|sha256|compare_digest|escape|textcontent|is_relative_to|basename|shell\s*=\s*false|verify\s*=\s*true|allowed_exts|autoescape\s*=\s*true)", re.I)
CONCAT_RE = re.compile(r"(\+|\$\{|f['\"]|%s|\.format\(|\.\s*\$)", re.I)

FEATURE_NAMES: List[str] = [
    "char_len",
    "line_count",
    "entropy",
    "sql_kw",
    "xss_kw",
    "cmdi_kw",
    "path_kw",
    "secret_kw",
    "crypto_kw",
    "auth_kw",
    "config_kw",
    "upload_kw",
    "safe_kw",
    "concat_pattern",
    "has_literal_secret_quote",
    "has_placeholder_param",
]


def clean_code_text(text: str) -> str:
    if not text:
        return ""
    lines = [ln.rstrip() for ln in text.replace("\r\n", "\n").split("\n")]
    compact = "\n".join(ln for ln in lines if ln.strip())
    return compact.strip()


def deduplicate_dataset(samples: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
    seen: set[str] = set()
    unique: List[Tuple[str, str]] = []
    for code, label in samples:
        cleaned = clean_code_text(code)
        key = re.sub(r"\s+", " ", cleaned.lower())
        if not cleaned or key in seen:
            continue
        seen.add(key)
        unique.append((cleaned, label))
    return unique


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def extract_structural_features(text: str) -> np.ndarray:
    cleaned = clean_code_text(text)
    has_secret_quote = 1.0 if (
        SECRET_KW_RE.search(cleaned)
        and re.search(r"""=\s*["'][^"']{6,}["']""", cleaned)
        and not re.search(r"(os\.environ|os\.getenv|process\.env)", cleaned, re.I)
    ) else 0.0
    has_placeholder = 1.0 if re.search(r"""(\?\s*,|\$1\b|setInt\(|setString\(|\(\s*[a-zA-Z_]+,\s*\))""", cleaned) else 0.0

    vec = [
        min(len(cleaned), 2000) / 500.0,
        min(cleaned.count("\n") + 1, 50) / 10.0,
        _shannon_entropy(cleaned) / 6.0,
        float(len(SQL_KW_RE.findall(cleaned))),
        float(len(XSS_KW_RE.findall(cleaned))),
        float(len(CMDI_KW_RE.findall(cleaned))),
        float(len(PATH_KW_RE.findall(cleaned))),
        float(len(SECRET_KW_RE.findall(cleaned))),
        float(len(CRYPTO_KW_RE.findall(cleaned))),
        float(len(AUTH_KW_RE.findall(cleaned))),
        float(len(CONFIG_KW_RE.findall(cleaned))),
        float(len(UPLOAD_KW_RE.findall(cleaned))),
        float(len(SAFE_KW_RE.findall(cleaned))),
        float(len(CONCAT_RE.findall(cleaned))),
        has_secret_quote,
        has_placeholder,
    ]
    return np.array(vec, dtype=np.float32)


def extract_feature_matrix(texts: List[str]) -> np.ndarray:
    return np.vstack([extract_structural_features(t) for t in texts])


def explain_supporting_features(text: str) -> List[str]:
    feats = extract_structural_features(text)
    notes: List[str] = []
    label_map = {
        "sql_kw": "SQL query keywords detected",
        "xss_kw": "DOM / HTML rendering sink detected",
        "cmdi_kw": "Shell / dynamic execution API detected",
        "path_kw": "File-system access API detected",
        "secret_kw": "Credential / token identifier detected",
        "crypto_kw": "Weak/legacy cryptographic indicator detected",
        "auth_kw": "Authentication / session / JWT indicator detected",
        "config_kw": "Security configuration / deserialization indicator detected",
        "upload_kw": "File upload handling pattern detected",
        "safe_kw": "Defensive/sanitization control indicator detected",
        "concat_pattern": "Dynamic string interpolation/concatenation pattern",
        "has_literal_secret_quote": "Literal string assigned to sensitive variable name",
        "has_placeholder_param": "Parameterized placeholder pattern detected",
    }
    for name, val in zip(FEATURE_NAMES, feats):
        if name in label_map and val > 0:
            notes.append(label_map[name])
    return notes[:5]
