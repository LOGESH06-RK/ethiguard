from __future__ import annotations

import json
import shutil
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.ai_engine.prediction.predictor import is_model_ready, predict_code_snippet
from app.core.config import TEMP_SCANS_DIR, settings
from app.core.logging_config import logger
from app.database.session import db_session, utc_now_iso
from app.reporting.html_report import generate_html_report
from app.reporting.json_report import generate_json_report
from app.reporting.pdf_report import generate_pdf_report
from app.risk_engine.scorer import enrich_and_score_findings
from app.scanners.dynamic_analysis.safe_checks import run_safe_dynamic_checks
from app.scanners.reconnaissance.recon_engine import run_live_recon
from app.scanners.static_analysis.code_analyzer import RawFinding, analyze_source_tree
from app.scanners.static_analysis.dependency_scanner import scan_dependencies
from app.scanners.static_analysis.project_detector import inspect_project_structure
from app.security.zip_guard import UnsafeArchiveError, validate_and_extract_zip
from app.validation.validator import validate_findings

_executor = ThreadPoolExecutor(max_workers=settings.MAX_CONCURRENT_SCANS, thread_name_prefix="ethiguard-scan")

STAGE_LABELS = {
    1: "Initializing scan",
    2: "Collecting information",
    3: "Extracting and preprocessing data",
    4: "Detecting vulnerabilities",
    5: "Validating findings",
    6: "Calculating severity",
    7: "Generating report",
}

STAGE_PROGRESS = {
    1: 10,
    2: 28,
    3: 45,
    4: 65,
    5: 78,
    6: 90,
    7: 96,
}


def append_scan_log(scan_id: str, stage: int, level: str, message: str) -> None:
    with db_session() as conn:
        conn.execute(
            "INSERT INTO scan_logs (scan_id, stage, level, message, created_at) VALUES (?, ?, ?, ?, ?)",
            (scan_id, stage, level, message[:2000], utc_now_iso()),
        )


def _set_stage(scan_id: str, stage: int, status: str = "running") -> None:
    label = STAGE_LABELS.get(stage, "Processing")
    pct = STAGE_PROGRESS.get(stage, 0)
    with db_session() as conn:
        conn.execute(
            "UPDATE scan_sessions SET status = ?, current_stage = ?, stage_label = ?, progress_pct = ? WHERE id = ?",
            (status, stage, label, pct, scan_id),
        )
    append_scan_log(scan_id, stage, "INFO", f"Stage {stage}/7: {label}")


def load_scan_bundle(scan_id: str) -> Optional[Dict[str, Any]]:
    with db_session() as conn:
        scan_row = conn.execute("SELECT * FROM scan_sessions WHERE id = ?", (scan_id,)).fetchone()
        if scan_row is None:
            return None
        cfg_row = conn.execute("SELECT * FROM scan_configs WHERE scan_id = ?", (scan_id,)).fetchone()
        recon_row = conn.execute("SELECT * FROM reconnaissance_results WHERE scan_id = ?", (scan_id,)).fetchone()
        finding_rows = conn.execute(
            "SELECT * FROM vulnerability_findings WHERE scan_id = ? ORDER BY COALESCE(cvss_score, 0) DESC, created_at ASC",
            (scan_id,),
        ).fetchall()
        val_rows = conn.execute(
            "SELECT * FROM validation_results WHERE scan_id = ? ORDER BY id ASC",
            (scan_id,),
        ).fetchall()
        rep_rows = conn.execute(
            "SELECT id, scan_id, format, file_size, created_at FROM reports WHERE scan_id = ? ORDER BY created_at DESC",
            (scan_id,),
        ).fetchall()

    scan = dict(scan_row)
    scan["summary"] = json.loads(scan.pop("summary_json", "{}") or "{}")
    scan["limitations"] = json.loads(scan.pop("limitations_json", "[]") or "[]")
    scan["authorization_confirmed"] = bool(scan.get("authorization_confirmed"))

    recon: Dict[str, Any] = {}
    if recon_row is not None:
        r = dict(recon_row)
        recon = {
            "domain": r.get("domain"),
            "whois": json.loads(r.get("whois_json") or "{}"),
            "dns": json.loads(r.get("dns_json") or "{}"),
            "technologies": json.loads(r.get("technologies_json") or "[]"),
            "subdomains": json.loads(r.get("subdomains_json") or "[]"),
            "network": json.loads(r.get("network_json") or "{}"),
            "http_security": json.loads(r.get("http_security_json") or "{}"),
            "crawl": json.loads(r.get("crawl_json") or "{}"),
            "project_structure": json.loads(r.get("project_structure_json") or "{}"),
            "raw": json.loads(r.get("raw_json") or "{}"),
            "collected_at": r.get("collected_at"),
        }

    findings = []
    for row in finding_rows:
        fd = dict(row)
        fd["references"] = json.loads(fd.pop("references_json", "[]") or "[]")
        findings.append(fd)

    return {
        "scan": scan,
        "config": dict(cfg_row) if cfg_row else {},
        "reconnaissance": recon,
        "findings": findings,
        "validation_results": [dict(v) for v in val_rows],
        "reports": [dict(rep) for rep in rep_rows],
    }


def _persist_reports(scan_id: str) -> List[Dict[str, Any]]:
    bundle = load_scan_bundle(scan_id)
    if bundle is None:
        return []
    saved = []
    generators = [
        ("json", generate_json_report),
        ("html", generate_html_report),
        ("pdf", generate_pdf_report),
    ]
    for fmt, gen_fn in generators:
        try:
            path, size = gen_fn(bundle)
            rid = uuid.uuid4().hex
            with db_session() as conn:
                conn.execute("DELETE FROM reports WHERE scan_id = ? AND format = ?", (scan_id, fmt))
                conn.execute(
                    "INSERT INTO reports (id, scan_id, format, file_path, file_size, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (rid, scan_id, fmt, str(path), size, utc_now_iso()),
                )
            saved.append({"id": rid, "format": fmt, "file_size": size})
        except Exception as exc:
            append_scan_log(scan_id, 7, "ERROR", f"Failed generating {fmt.upper()} report: {exc}")
    return saved


def execute_scan_pipeline(scan_id: str, zip_upload_path: Optional[Path] = None) -> None:
    extract_dir: Optional[Path] = None
    try:
        with db_session() as conn:
            scan_row = conn.execute("SELECT * FROM scan_sessions WHERE id = ?", (scan_id,)).fetchone()
            cfg_row = conn.execute("SELECT * FROM scan_configs WHERE scan_id = ?", (scan_id,)).fetchone()
            if scan_row is None:
                return
            conn.execute("UPDATE scan_sessions SET started_at = ? WHERE id = ?", (utc_now_iso(), scan_id))

        scan = dict(scan_row)
        config = dict(cfg_row) if cfg_row else {}
        target_type = scan["target_type"]
        target_value = scan["target_value"]
        limitations: List[str] = []
        raw_findings: List[RawFinding] = []
        val_records: List[Dict[str, str]] = []
        ai_snippets: List[tuple[str, int, str]] = []
        recon_payload: Dict[str, Any] = {}
        project_structure: Dict[str, Any] = {}

        def log_cb(stage: int, level: str, msg: str) -> None:
            append_scan_log(scan_id, stage, level, msg)

        # Stage 1: Initializing
        _set_stage(scan_id, 1)
        log_cb(1, "INFO", f"Assessment type: {target_type.upper()} | Target: {scan['display_name']}")

        if target_type == "url":
            # Stage 2: Live reconnaissance
            _set_stage(scan_id, 2)
            recon_payload, recon_lims, inline_scripts = run_live_recon(target_value, config, log_cb)
            limitations.extend(recon_lims)

            # Stage 3: Preprocessing collected data
            _set_stage(scan_id, 3)
            for idx, snippet in enumerate(inline_scripts, start=1):
                ai_snippets.append((f"{recon_payload.get('domain', 'page')}:inline_script_{idx}", 1, snippet))
            log_cb(3, "INFO", f"Preprocessed reconnaissance snapshot and {len(ai_snippets)} inline script snippet(s).")

            with db_session() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO reconnaissance_results (
                        scan_id, domain, whois_json, dns_json, technologies_json, subdomains_json,
                        network_json, http_security_json, crawl_json, project_structure_json, raw_json, collected_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        recon_payload.get("domain"),
                        json.dumps(recon_payload.get("whois") or {}),
                        json.dumps(recon_payload.get("dns") or {}),
                        json.dumps(recon_payload.get("technologies") or []),
                        json.dumps(recon_payload.get("subdomains") or []),
                        json.dumps(recon_payload.get("network") or {}),
                        json.dumps(recon_payload.get("http_security") or {}),
                        json.dumps(recon_payload.get("crawl") or {}),
                        json.dumps({}),
                        json.dumps(recon_payload),
                        utc_now_iso(),
                    ),
                )

            # Stage 4: Detect vulnerabilities (safe passive checks + AI inline script screening)
            _set_stage(scan_id, 4)
            if config.get("safe_validation", True) or config.get("header_analysis", True):
                dyn_findings, dyn_vals = run_safe_dynamic_checks(recon_payload, config, log_cb)
                raw_findings.extend(dyn_findings)
                val_records.extend(dyn_vals)

        else:
            # Stage 2: ZIP validation & safe extraction
            _set_stage(scan_id, 2)
            if zip_upload_path is None or not zip_upload_path.exists():
                raise UnsafeArchiveError("Uploaded ZIP file is missing.")
            extract_dir = TEMP_SCANS_DIR / f"extract_{scan_id}"
            ext_summary = validate_and_extract_zip(zip_upload_path, extract_dir)
            log_cb(
                2,
                "INFO",
                f"Safely extracted {len(ext_summary.extracted_files)} file(s) "
                f"({ext_summary.total_uncompressed_bytes / 1024:.1f} KB uncompressed). Uploaded code is never executed.",
            )

            # Stage 3: Project structure & preprocessing
            _set_stage(scan_id, 3)
            project_structure = inspect_project_structure(extract_dir)
            project_structure["extraction"] = {
                "archive_size_bytes": ext_summary.archive_size_bytes,
                "extracted_file_count": len(ext_summary.extracted_files),
                "skipped_entries_count": len(ext_summary.skipped_entries),
            }
            log_cb(
                3,
                "INFO",
                f"Identified {project_structure['total_files']} file(s), "
                f"{project_structure['total_lines']} lines, languages={list(project_structure['languages'].keys())[:6]}.",
            )

            # Stage 4: Static source code + dependency + AI detection
            _set_stage(scan_id, 4)
            if config.get("source_code_analysis", True):
                sa_findings, sa_snippets = analyze_source_tree(extract_dir, log_cb)
                raw_findings.extend(sa_findings)
                ai_snippets.extend(sa_snippets)
            else:
                limitations.append("Source code static analysis was disabled in scan configuration.")

            deps: List[Dict[str, Any]] = []
            if config.get("dependency_analysis", True):
                deps, dep_findings, dep_lim = scan_dependencies(extract_dir, log_cb)
                raw_findings.extend(dep_findings)
                project_structure["dependencies"] = deps
                if dep_lim:
                    limitations.append(dep_lim)
            else:
                limitations.append("Dependency CVE analysis was disabled in scan configuration.")

            with db_session() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO reconnaissance_results (
                        scan_id, domain, whois_json, dns_json, technologies_json, subdomains_json,
                        network_json, http_security_json, crawl_json, project_structure_json, raw_json, collected_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        None,
                        json.dumps({}),
                        json.dumps({}),
                        json.dumps([{"name": fw, "category": "Framework", "evidence": "Source inspection"} for fw in project_structure.get("frameworks", [])]),
                        json.dumps([]),
                        json.dumps({}),
                        json.dumps({}),
                        json.dumps({}),
                        json.dumps(project_structure),
                        json.dumps({"project_structure": project_structure}),
                        utc_now_iso(),
                    ),
                )

        # AI Enrichment & Additional ML Predictions (Stage 4 continuation)
        if config.get("ai_detection", True):
            if is_model_ready():
                # 1. Score existing static findings that carry code snippets
                for rf in raw_findings:
                    if rf.snippet:
                        pred = predict_code_snippet(rf.snippet)
                        if pred.get("available"):
                            rf.ai_confidence = pred.get("binary_vulnerable_probability")
                            rf.model_version = pred.get("model_version")

                # 2. Screen extracted snippets not already reported at same location
                covered_locations = {(rf.affected_location, rf.category) for rf in raw_findings}
                ai_added = 0
                for loc, lineno, snippet in ai_snippets:
                    pred = predict_code_snippet(snippet)
                    if (
                        pred.get("available")
                        and pred.get("is_vulnerable")
                        and pred.get("predicted_category") != "Safe"
                        and float(pred.get("confidence", 0.0)) >= 0.72
                    ):
                        cat = str(pred["predicted_category"])
                        if (loc, cat) not in covered_locations and ai_added < 10:
                            covered_locations.add((loc, cat))
                            ai_added += 1
                            feats = "; ".join(pred.get("supporting_features") or [])
                            raw_findings.append(RawFinding(
                                title=f"AI-Detected Potential {cat} Pattern",
                                category=cat,
                                cwe_id=None,
                                owasp_category=None,
                                affected_location=loc,
                                line_number=lineno,
                                description=(
                                    f"ETHIGUARD AI classifier flagged this code block as resembling `{cat}` "
                                    f"patterns ({feats or 'lexical + structural features'}). Manual code review is recommended."
                                ),
                                evidence=snippet.strip()[:300],
                                detection_method=str(pred.get("detection_method", "AI Hybrid")),
                                ai_confidence=float(pred["confidence"]),
                                model_version=pred.get("model_version"),
                            ))
                log_cb(4, "INFO", f"AI engine evaluated snippets and added {ai_added} supplemental ML finding(s).")
            else:
                msg = "AI models are not trained yet; ML vulnerability classification was skipped."
                limitations.append(msg)
                log_cb(4, "WARN", msg)

        # Stage 5: Validating findings
        _set_stage(scan_id, 5)
        validated_pairs, finding_val_records = validate_findings(raw_findings)
        val_records.extend(finding_val_records)
        if not raw_findings:
            val_records.append({
                "check_name": "Overall Assessment Check",
                "category": "Summary",
                "method": "Automated Pipeline",
                "target": scan["display_name"],
                "outcome": "No vulnerability detected",
                "evidence": "No vulnerabilities matched by the enabled checks during this assessment.",
            })
        log_cb(5, "INFO", f"Validated {len(validated_pairs)} finding(s) with evidence-backed statuses.")

        # Stage 6: Calculating severity (CVSS / risk scoring)
        _set_stage(scan_id, 6)
        enriched_findings, metrics = enrich_and_score_findings(scan_id, validated_pairs)

        now = utc_now_iso()
        with db_session() as conn:
            for fd in enriched_findings:
                conn.execute(
                    """
                    INSERT INTO vulnerability_findings (
                        id, scan_id, title, category, cwe_id, cve_id, owasp_category,
                        severity, cvss_score, cvss_vector, ai_confidence, detection_method,
                        model_version, affected_location, line_number, description, evidence,
                        impact, validation_status, remediation, references_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fd["id"], fd["scan_id"], fd["title"], fd["category"], fd["cwe_id"], fd["cve_id"],
                        fd["owasp_category"], fd["severity"], fd["cvss_score"], fd["cvss_vector"],
                        fd["ai_confidence"], fd["detection_method"], fd["model_version"],
                        fd["affected_location"], fd["line_number"], fd["description"], fd["evidence"],
                        fd["impact"], fd["validation_status"], fd["remediation"],
                        json.dumps(fd["references"]), now,
                    ),
                )
            for vr in val_records:
                conn.execute(
                    """
                    INSERT INTO validation_results (scan_id, finding_id, check_name, category, method, target, outcome, evidence, executed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (scan_id, None, vr["check_name"], vr["category"], vr["method"], vr["target"], vr["outcome"], vr["evidence"], now),
                )
            conn.execute(
                """
                UPDATE scan_sessions SET
                    total_findings = ?, critical_count = ?, high_count = ?, medium_count = ?,
                    low_count = ?, info_count = ?, confirmed_count = ?, suspected_count = ?,
                    overall_risk_score = ?, limitations_json = ?,
                    summary_json = ?
                WHERE id = ?
                """,
                (
                    metrics["total_findings"], metrics["critical_count"], metrics["high_count"],
                    metrics["medium_count"], metrics["low_count"], metrics["info_count"],
                    metrics["confirmed_count"], metrics["suspected_count"], metrics["overall_risk_score"],
                    json.dumps(limitations),
                    json.dumps({**metrics, "target_type": target_type}),
                    scan_id,
                ),
            )
        log_cb(6, "INFO", f"Risk scoring complete: overall risk score {metrics['overall_risk_score']}/100 ({metrics['total_findings']} findings).")

        # Stage 7: Generating reports
        _set_stage(scan_id, 7)
        generated = _persist_reports(scan_id)
        log_cb(7, "INFO", f"Generated {len(generated)} report artifact(s): {', '.join(g['format'].upper() for g in generated)}.")

        with db_session() as conn:
            conn.execute(
                """
                UPDATE scan_sessions
                SET status = 'completed', current_stage = 7, stage_label = 'Completed',
                    progress_pct = 100, completed_at = ?
                WHERE id = ?
                """,
                (utc_now_iso(), scan_id),
            )
        append_scan_log(scan_id, 7, "INFO", "Assessment completed successfully.")

    except Exception as exc:
        logger.exception("Scan %s failed: %s", scan_id, exc)
        append_scan_log(scan_id, 0, "ERROR", f"Scan failed: {exc}")
        with db_session() as conn:
            conn.execute(
                """
                UPDATE scan_sessions
                SET status = 'failed', stage_label = 'Failed', error_message = ?, completed_at = ?
                WHERE id = ?
                """,
                (str(exc)[:1000], utc_now_iso(), scan_id),
            )
    finally:
        # Clean up temporary extracted source files and uploaded archive immediately
        if extract_dir and extract_dir.exists():
            shutil.rmtree(extract_dir, ignore_errors=True)
        if zip_upload_path and zip_upload_path.exists():
            try:
                zip_upload_path.unlink()
            except OSError:
                pass


def submit_background_scan(scan_id: str, zip_upload_path: Optional[Path] = None) -> None:
    _executor.submit(execute_scan_pipeline, scan_id, zip_upload_path)
