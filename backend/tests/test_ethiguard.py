from __future__ import annotations

import io
import json
import os
import tempfile
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Use isolated temporary SQLite database for tests so real user data stays clean
_TEST_TMP = Path(tempfile.mkdtemp(prefix="ethiguard_test_"))
os.environ["ETHIGUARD_DB_PATH"] = str(_TEST_TMP / "test_ethiguard.db")

from app.ai_engine.prediction.predictor import predict_code_snippet  # noqa: E402
from app.database.init_db import init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.risk_engine.scorer import cvss_to_severity, enrich_and_score_findings  # noqa: E402
from app.scanners.static_analysis.code_analyzer import RawFinding  # noqa: E402
from app.security.ssrf import SSRFBlockedError, is_ip_allowed, validate_url_syntax_only  # noqa: E402
from app.security.zip_guard import UnsafeArchiveError, validate_and_extract_zip  # noqa: E402


def _make_zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _wait_for_scan(client: TestClient, headers: dict[str, str], scan_id: str, timeout: float = 20.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = client.get(f"/api/scans/{scan_id}/logs", headers=headers)
        assert r.status_code == 200
        status = r.json()["status"]
        if status in ("completed", "failed"):
            return r.json()
        time.sleep(0.25)
    raise AssertionError(f"Scan {scan_id} did not complete within {timeout}s")


@pytest.fixture(scope="module")
def client() -> TestClient:
    init_db()
    with TestClient(app) as c:
        yield c


def _register_and_headers(client: TestClient, username: str, email: str, password: str = "StrongPass!123") -> dict[str, str]:
    r = client.post("/api/auth/register", json={"username": username, "email": email, "password": password})
    assert r.status_code == 201, r.text
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_web_ui_served(client: TestClient) -> None:
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["ai_model_ready"] is True
    assert "nmap_installed" in body["integrations"]

    page = client.get("/")
    assert page.status_code == 200
    assert "ETHIGUARD" in page.text


def test_ssrf_blocks_unsafe_targets() -> None:
    assert is_ip_allowed("127.0.0.1") is False
    assert is_ip_allowed("::1") is False
    assert is_ip_allowed("10.0.0.1") is False
    assert is_ip_allowed("172.16.5.4") is False
    assert is_ip_allowed("192.168.1.10") is False
    assert is_ip_allowed("169.254.169.254") is False
    assert is_ip_allowed("100.64.0.1") is False
    assert is_ip_allowed("93.184.216.34") is True

    bad_urls = [
        "file:///etc/passwd",
        "ftp://example.com/file",
        "http://127.0.0.1:8000",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.2/",
        "http://user:pass@example.com/",
        "http://internalservice/",
    ]
    for url in bad_urls:
        with pytest.raises(SSRFBlockedError):
            validate_url_syntax_only(url)

    norm, scheme, host, port = validate_url_syntax_only("https://example.com/login?a=1")
    assert scheme == "https"
    assert host == "example.com"
    assert port == 443
    assert norm == "https://example.com/login?a=1"


def test_zip_guard_rejects_malicious_archives(tmp_path: Path) -> None:
    # Disguised non-ZIP
    fake = tmp_path / "fake.zip"
    fake.write_bytes(b"not a zip file at all")
    with pytest.raises(UnsafeArchiveError):
        validate_and_extract_zip(fake, tmp_path / "out1")

    # Zip-slip traversal
    slip = tmp_path / "slip.zip"
    slip.write_bytes(_make_zip_bytes({"../evil.txt": "bad"}))
    with pytest.raises(UnsafeArchiveError):
        validate_and_extract_zip(slip, tmp_path / "out2")

    # Absolute path
    abs_zip = tmp_path / "abs.zip"
    abs_zip.write_bytes(_make_zip_bytes({"/etc/shadow": "bad"}))
    with pytest.raises(UnsafeArchiveError):
        validate_and_extract_zip(abs_zip, tmp_path / "out3")

    # Valid ZIP succeeds
    good = tmp_path / "good.zip"
    good.write_bytes(_make_zip_bytes({"app/hello.py": "print('hello')\n"}))
    summary = validate_and_extract_zip(good, tmp_path / "out4")
    assert summary.extracted_files == ["app/hello.py"]


def test_ai_prediction_and_cvss_separation() -> None:
    safe_res = predict_code_snippet('cursor.execute("SELECT id FROM users WHERE email = ?", (email,))')
    assert safe_res["available"] is True
    assert safe_res["predicted_category"] == "Safe"
    assert safe_res["is_vulnerable"] is False

    vuln_res = predict_code_snippet('cursor.execute(f"SELECT * FROM users WHERE name = \'{username}\'")')
    assert vuln_res["available"] is True
    assert vuln_res["is_vulnerable"] is True
    assert vuln_res["predicted_category"] == "SQL Injection"
    assert vuln_res["model_version"]

    # Ensure AI confidence never replaces CVSS severity and CVE is never fabricated
    assert cvss_to_severity(9.4) == "Critical"
    assert cvss_to_severity(7.5) == "High"
    assert cvss_to_severity(5.0) == "Medium"
    assert cvss_to_severity(3.1) == "Low"
    assert cvss_to_severity(0.0) == "Informational"

    rf = RawFinding(
        title="Test SQLi",
        category="SQL Injection",
        cwe_id="CWE-89",
        owasp_category="A03:2021 – Injection",
        affected_location="app.py",
        line_number=10,
        description="Dynamic SQL test",
        evidence="cursor.execute(f'SELECT...')",
        detection_method="Python AST",
        ai_confidence=0.61,
        model_version="ethiguard-sklearn-v1.0",
    )
    enriched, _ = enrich_and_score_findings("scan1", [(rf, "Suspected")])
    assert enriched[0]["severity"] == "High"
    assert enriched[0]["cvss_score"] == 8.8
    assert enriched[0]["ai_confidence"] == 0.61
    assert enriched[0]["cve_id"] is None


def test_auth_and_end_to_end_zip_workflow(client: TestClient) -> None:
    # Unauthenticated access blocked
    assert client.get("/api/dashboard/summary").status_code == 401
    assert client.get("/api/scans").status_code == 401

    headers_a = _register_and_headers(client, "alice_sec", "alice@example.com")
    headers_b = _register_and_headers(client, "bob_sec", "bob@example.com")

    # Duplicate rejected
    dup = client.post("/api/auth/register", json={"username": "alice_sec", "email": "alice2@example.com", "password": "Password123!"})
    assert dup.status_code == 409

    # Login check
    bad_login = client.post("/api/auth/login", json={"identifier": "alice_sec", "password": "wrong"})
    assert bad_login.status_code == 401
    ok_login = client.post("/api/auth/login", json={"identifier": "alice_sec", "password": "StrongPass!123"})
    assert ok_login.status_code == 200

    # URL scan requires authorization confirmation and rejects localhost SSRF
    r_noauth = client.post("/api/scans/url", headers=headers_a, json={"url": "https://example.com", "authorization_confirmed": False})
    assert r_noauth.status_code == 400
    r_ssrf = client.post("/api/scans/url", headers=headers_a, json={"url": "http://127.0.0.1:8000", "authorization_confirmed": True})
    assert r_ssrf.status_code == 400

    # 1. Intentionally flawed static test fixture ZIP
    flawed_zip = _make_zip_bytes({
        "app.py": (
            "import hashlib, subprocess\n"
            "API_KEY = 'demo-hardcoded-value-123456'\n"
            "def find_user(cursor, name):\n"
            "    cursor.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n"
            "def hash_pw(pw):\n"
            "    return hashlib.md5(pw.encode()).hexdigest()\n"
            "def run_cmd(arg):\n"
            "    return subprocess.run('echo ' + arg, shell=True)\n"
        ),
        "view.js": "function show(msg) { document.getElementById('out').innerHTML = msg; }\n",
        "requirements.txt": "requests==2.32.3\n",
    })
    up_flawed = client.post(
        "/api/scans/zip",
        headers=headers_a,
        files={"file": ("flawed_sample.zip", flawed_zip, "application/zip")},
        data={"config_json": json.dumps({"source_code_analysis": True, "dependency_analysis": False, "ai_detection": True, "safe_validation": True})},
    )
    assert up_flawed.status_code == 202, up_flawed.text
    flawed_id = up_flawed.json()["scan_id"]
    flawed_status = _wait_for_scan(client, headers_a, flawed_id)
    assert flawed_status["status"] == "completed", flawed_status
    assert flawed_status["progress_pct"] == 100

    bundle_flawed = client.get(f"/api/scans/{flawed_id}", headers=headers_a).json()
    cats = {f["category"] for f in bundle_flawed["findings"]}
    assert "SQL Injection" in cats
    assert "Command Injection" in cats
    assert "Weak Cryptography" in cats
    assert "Hardcoded Credentials" in cats
    assert "Cross-Site Scripting" in cats

    # 2. Clean safe fixture ZIP should NOT report Critical/High vulnerabilities
    clean_zip = _make_zip_bytes({
        "math_utils.py": (
            "def add(a: int, b: int) -> int:\n"
            "    return a + b\n\n"
            "def multiply(a: int, b: int) -> int:\n"
            "    return a * b\n"
        ),
        "safe_repo.py": (
            "import os, hashlib\n"
            "def get_token():\n"
            "    return os.environ.get('SERVICE_TOKEN')\n"
            "def digest_text(text: str) -> str:\n"
            "    return hashlib.sha256(text.encode('utf-8')).hexdigest()\n"
            "def fetch_user(cursor, email: str):\n"
            "    cursor.execute('SELECT id, email FROM users WHERE email = ?', (email,))\n"
        ),
    })
    up_clean = client.post(
        "/api/scans/zip",
        headers=headers_a,
        files={"file": ("clean_sample.zip", clean_zip, "application/zip")},
        data={"config_json": json.dumps({"source_code_analysis": True, "dependency_analysis": False, "ai_detection": True, "safe_validation": True})},
    )
    assert up_clean.status_code == 202
    clean_id = up_clean.json()["scan_id"]
    clean_status = _wait_for_scan(client, headers_a, clean_id)
    assert clean_status["status"] == "completed", clean_status

    bundle_clean = client.get(f"/api/scans/{clean_id}", headers=headers_a).json()
    assert bundle_clean["scan"]["critical_count"] == 0
    assert bundle_clean["scan"]["high_count"] == 0

    # 3. Dashboard DB-backed stats match actual records
    dash = client.get("/api/dashboard/summary", headers=headers_a).json()
    assert dash["stats"]["total_scans"] == 2
    assert dash["stats"]["completed_scans"] == 2
    assert dash["stats"]["total_vulnerabilities"] == (
        bundle_flawed["scan"]["total_findings"] + bundle_clean["scan"]["total_findings"]
    )

    # 4. Scan comparison endpoint
    cmp = client.post("/api/scans/compare", headers=headers_a, json={"scan_ids": [clean_id, flawed_id]})
    assert cmp.status_code == 200
    assert cmp.json()["delta"]["total_findings"] > 0

    # 5. Report downloads (PDF, HTML, JSON)
    r_pdf = client.get(f"/api/reports/{flawed_id}/pdf", headers=headers_a)
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF-")

    r_html = client.get(f"/api/reports/{flawed_id}/html", headers=headers_a)
    assert r_html.status_code == 200
    assert "ETHIGUARD Security Report" in r_html.text

    r_json = client.get(f"/api/reports/{flawed_id}/json", headers=headers_a)
    assert r_json.status_code == 200
    assert r_json.json()["scan"]["id"] == flawed_id

    # 6. Authorization isolation (Bob cannot view or delete Alice's scan/report)
    assert client.get(f"/api/scans/{flawed_id}", headers=headers_b).status_code == 403
    assert client.get(f"/api/reports/{flawed_id}/pdf", headers=headers_b).status_code == 403
    assert client.delete(f"/api/scans/{flawed_id}", headers=headers_b).status_code == 403

    # 7. Delete scan works cleanly
    assert client.delete(f"/api/scans/{clean_id}", headers=headers_a).status_code == 200
    assert client.get(f"/api/scans/{clean_id}", headers=headers_a).status_code == 404
