from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from app.core.config import settings
from app.scanners.static_analysis.code_analyzer import RawFinding

LogCallback = Callable[[int, str, str], None]

SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv", "dist", "build", ".dart_tool"}
REQ_LINE_RE = re.compile(r"^([a-zA-Z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|~=|>=|<=)\s*([a-zA-Z0-9_.\-]+)")
PUBSPEC_DEP_RE = re.compile(r"^\s{2}([a-zA-Z0-9_]+)\s*:\s*['\"]?\^?([0-9]+\.[0-9]+\.[0-9a-zA-Z.\-]+)['\"]?\s*$")


def _extract_dependencies(root_dir: Path) -> List[Dict[str, str]]:
    deps: List[Dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            full = Path(dirpath) / fname
            rel = str(full.relative_to(root_dir)).replace("\\", "/")
            lower = fname.lower()

            if lower == "requirements.txt":
                try:
                    for line in full.read_text(encoding="utf-8", errors="ignore").splitlines():
                        clean = line.split("#", 1)[0].strip()
                        m = REQ_LINE_RE.match(clean)
                        if m:
                            key = ("PyPI", m.group(1), m.group(2))
                            if key not in seen:
                                seen.add(key)
                                deps.append({
                                    "ecosystem": "PyPI",
                                    "name": m.group(1),
                                    "version": m.group(2),
                                    "manifest": rel,
                                })
                except OSError:
                    pass

            elif lower == "package.json":
                try:
                    data = json.loads(full.read_text(encoding="utf-8", errors="ignore"))
                    for section in ("dependencies", "devDependencies"):
                        for pkg, ver in (data.get(section) or {}).items():
                            clean_ver = str(ver).lstrip("^~>=< ")
                            if re.match(r"^\d+\.\d+", clean_ver):
                                key = ("npm", pkg, clean_ver)
                                if key not in seen:
                                    seen.add(key)
                                    deps.append({
                                        "ecosystem": "npm",
                                        "name": pkg,
                                        "version": clean_ver,
                                        "manifest": rel,
                                    })
                except Exception:
                    pass

            elif lower == "pubspec.yaml":
                try:
                    in_deps = False
                    for line in full.read_text(encoding="utf-8", errors="ignore").splitlines():
                        if re.match(r"^(dependencies|dev_dependencies)\s*:\s*$", line):
                            in_deps = True
                            continue
                        if in_deps and line and not line.startswith(" "):
                            in_deps = False
                        if in_deps:
                            m = PUBSPEC_DEP_RE.match(line)
                            if m:
                                key = ("Pub", m.group(1), m.group(2))
                                if key not in seen:
                                    seen.add(key)
                                    deps.append({
                                        "ecosystem": "Pub",
                                        "name": m.group(1),
                                        "version": m.group(2),
                                        "manifest": rel,
                                    })
                except OSError:
                    pass

    return deps[:120]


def _extract_fixed_version(vuln: Dict[str, Any]) -> Optional[str]:
    for affected in vuln.get("affected", []):
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    return str(event["fixed"])
    return None


def _extract_cve_id(vuln: Dict[str, Any]) -> Optional[str]:
    vid = str(vuln.get("id", ""))
    if vid.startswith("CVE-"):
        return vid
    for alias in vuln.get("aliases", []):
        if str(alias).startswith("CVE-"):
            return str(alias)
    return vid if vid else None


def scan_dependencies(root_dir: Path, log: LogCallback) -> Tuple[List[Dict[str, Any]], List[RawFinding], Optional[str]]:
    deps = _extract_dependencies(root_dir)
    if not deps:
        log(4, "INFO", "No supported dependency manifests with pinned versions found.")
        return [], [], None

    log(4, "INFO", f"Parsed {len(deps)} dependency entry(ies); querying OSV vulnerability database...")
    findings: List[RawFinding] = []
    limitation: Optional[str] = None

    try:
        batch_payload = {
            "queries": [
                {"package": {"name": d["name"], "ecosystem": d["ecosystem"]}, "version": d["version"]}
                for d in deps
            ]
        }
        resp = requests.post(
            "https://api.osv.dev/v1/querybatch",
            json=batch_payload,
            headers={"User-Agent": settings.USER_AGENT},
            timeout=10,
        )
        if resp.status_code != 200:
            limitation = f"OSV API returned HTTP {resp.status_code}; dependency CVE lookup could not complete."
            log(4, "WARN", limitation)
            return deps, findings, limitation

        results = resp.json().get("results", [])
        for dep, res in zip(deps, results):
            vulns = res.get("vulns") or []
            dep["vulnerability_count"] = len(vulns)
            for v in vulns[:3]:
                vid = v.get("id")
                detail = v
                # Fetch full record for summary/aliases/fixed version when possible
                if vid and "summary" not in v:
                    try:
                        vr = requests.get(f"https://api.osv.dev/v1/vulns/{vid}", timeout=5)
                        if vr.status_code == 200:
                            detail = vr.json()
                    except Exception:
                        pass
                cve_id = _extract_cve_id(detail)
                fixed = _extract_fixed_version(detail)
                summary = detail.get("summary") or f"Known vulnerability advisory ({vid}) affecting {dep['name']} {dep['version']}."
                fix_note = f" Upgrade {dep['name']} to >= {fixed}." if fixed else " Upgrade to the latest patched release."
                findings.append(RawFinding(
                    title=f"Vulnerable Dependency: {dep['name']}=={dep['version']}",
                    category="Vulnerable Dependency",
                    cwe_id="CWE-1104",
                    owasp_category="A06:2021 – Vulnerable and Outdated Components",
                    affected_location=dep["manifest"],
                    line_number=None,
                    description=f"{summary}{fix_note}",
                    evidence=f"OSV match: {dep['ecosystem']} package {dep['name']} version {dep['version']} (Advisory: {vid}).",
                    detection_method="OSV Dependency Database",
                    cve_id=cve_id if (cve_id and cve_id.startswith("CVE-")) else None,
                    recommended_version=fixed,
                    severity_hint="High",
                ))
        log(4, "INFO", f"OSV lookup finished: {len(findings)} vulnerable dependency advisory(ies) matched.")
    except Exception as exc:
        limitation = f"OSV vulnerability database unreachable (offline or blocked): {exc}. Dependencies were inventoried without live CVE verification."
        log(4, "WARN", limitation)

    return deps, findings, limitation
