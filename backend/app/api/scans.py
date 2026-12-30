from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status

from app.core.config import TEMP_SCANS_DIR, settings
from app.database.session import db_session, log_audit_event, utc_now_iso
from app.schemas.api_schemas import CompareScansRequest, ScanConfigSchema, UrlScanCreateRequest
from app.security.auth import get_client_ip, get_current_user
from app.security.rate_limit import SlidingWindowRateLimiter
from app.security.ssrf import SSRFBlockedError, resolve_and_validate_url
from app.services.scan_orchestrator import append_scan_log, load_scan_bundle, submit_background_scan

router = APIRouter(prefix="/scans", tags=["Scans"])
_scan_limiter = SlidingWindowRateLimiter(max_requests=settings.SCAN_RATE_LIMIT_PER_MIN, window_seconds=60)


def _assert_scan_access(scan_id: str, user: dict) -> dict:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM scan_sessions WHERE id = ?", (scan_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    if row["user_id"] != user["id"] and user.get("role") != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="You do not have access to this scan.")
    return dict(row)


def _insert_scan_record(
    scan_id: str,
    user_id: str,
    target_type: str,
    target_value: str,
    display_name: str,
    auth_confirmed: bool,
    config: ScanConfigSchema,
) -> None:
    now = utc_now_iso()
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO scan_sessions (
                id, user_id, target_type, target_value, display_name, status,
                current_stage, stage_label, progress_pct, authorization_confirmed, created_at
            ) VALUES (?, ?, ?, ?, ?, 'queued', 0, 'Queued', 0, ?, ?)
            """,
            (scan_id, user_id, target_type, target_value, display_name, 1 if auth_confirmed else 0, now),
        )
        conn.execute(
            """
            INSERT INTO scan_configs (
                scan_id, reconnaissance, technology_detection, header_analysis,
                source_code_analysis, dependency_analysis, ai_detection,
                safe_validation, nmap_enabled, max_crawl_pages
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                int(config.reconnaissance),
                int(config.technology_detection),
                int(config.header_analysis),
                int(config.source_code_analysis),
                int(config.dependency_analysis),
                int(config.ai_detection),
                int(config.safe_validation),
                int(config.nmap_enabled),
                int(config.max_crawl_pages),
            ),
        )
    append_scan_log(scan_id, 0, "INFO", "Scan queued for execution.")


@router.post("/url", status_code=status.HTTP_202_ACCEPTED)
def create_url_scan(
    payload: UrlScanCreateRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
) -> Dict[str, Any]:
    _scan_limiter.check(f"scan:{current_user['id']}")
    if not payload.authorization_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You must confirm explicit authorization to assess this target before starting a live scan.",
        )

    try:
        validated = resolve_and_validate_url(payload.url)
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    scan_id = uuid.uuid4().hex[:16]
    _insert_scan_record(
        scan_id=scan_id,
        user_id=current_user["id"],
        target_type="url",
        target_value=validated.normalized_url,
        display_name=validated.hostname,
        auth_confirmed=True,
        config=payload.config,
    )
    log_audit_event(
        "scan.create_url",
        user_id=current_user["id"],
        resource_type="scan",
        resource_id=scan_id,
        ip_address=get_client_ip(request),
        details={"target": validated.normalized_url},
    )
    submit_background_scan(scan_id)
    return {
        "scan_id": scan_id,
        "status": "queued",
        "target_url": validated.normalized_url,
        "resolved_ips": validated.resolved_ips,
    }


@router.post("/zip", status_code=status.HTTP_202_ACCEPTED)
async def create_zip_scan(
    request: Request,
    file: UploadFile = File(...),
    config_json: str = Form("{}"),
    current_user: dict = Depends(get_current_user),
) -> Dict[str, Any]:
    _scan_limiter.check(f"scan:{current_user['id']}")
    filename = Path(file.filename or "upload.zip").name
    if not filename.lower().endswith(".zip"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .zip source code archives are accepted.",
        )

    try:
        raw_cfg = json.loads(config_json) if config_json else {}
        config = ScanConfigSchema(**raw_cfg)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan configuration JSON: {exc}",
        ) from exc

    scan_id = uuid.uuid4().hex[:16]
    upload_path = TEMP_SCANS_DIR / f"upload_{scan_id}.zip"
    TEMP_SCANS_DIR.mkdir(parents=True, exist_ok=True)

    total_written = 0
    try:
        with upload_path.open("wb") as out:
            while True:
                chunk = await file.read(65536)
                if not chunk:
                    break
                total_written += len(chunk)
                if total_written > settings.MAX_ZIP_BYTES:
                    out.close()
                    upload_path.unlink(missing_ok=True)
                    max_mb = settings.MAX_ZIP_BYTES // (1024 * 1024)
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=f"Uploaded ZIP exceeds maximum allowed size ({max_mb} MB).",
                    )
                out.write(chunk)
    finally:
        await file.close()

    if total_written == 0:
        upload_path.unlink(missing_ok=True)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded ZIP file is empty.")

    # Quick signature check before queueing
    with upload_path.open("rb") as fh:
        magic = fh.read(4)
    if not any(magic.startswith(p) for p in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        upload_path.unlink(missing_ok=True)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is not a valid ZIP archive.")

    _insert_scan_record(
        scan_id=scan_id,
        user_id=current_user["id"],
        target_type="zip",
        target_value=filename,
        display_name=filename,
        auth_confirmed=True,
        config=config,
    )
    log_audit_event(
        "scan.create_zip",
        user_id=current_user["id"],
        resource_type="scan",
        resource_id=scan_id,
        ip_address=get_client_ip(request),
        details={"filename": filename, "size_bytes": total_written},
    )
    submit_background_scan(scan_id, zip_upload_path=upload_path)
    return {
        "scan_id": scan_id,
        "status": "queued",
        "filename": filename,
        "size_bytes": total_written,
    }


@router.get("")
def list_scans(
    search: Optional[str] = Query(default=None, max_length=120),
    target_type: Optional[str] = Query(default=None, pattern="^(url|zip)$"),
    status_filter: Optional[str] = Query(default=None, alias="status", pattern="^(queued|running|completed|failed)$"),
    limit: int = Query(default=50, ge=1, le=200),
    current_user: dict = Depends(get_current_user),
) -> Dict[str, Any]:
    clauses = ["user_id = ?"]
    params: List[Any] = [current_user["id"]]
    if search:
        clauses.append("(display_name LIKE ? OR target_value LIKE ? OR id LIKE ?)")
        like = f"%{search.strip()}%"
        params.extend([like, like, like])
    if target_type:
        clauses.append("target_type = ?")
        params.append(target_type)
    if status_filter:
        clauses.append("status = ?")
        params.append(status_filter)

    sql = f"""
        SELECT id, target_type, target_value, display_name, status, current_stage,
               stage_label, progress_pct, total_findings, critical_count, high_count,
               medium_count, low_count, info_count, confirmed_count, suspected_count,
               overall_risk_score, error_message, created_at, started_at, completed_at
        FROM scan_sessions
        WHERE {' AND '.join(clauses)}
        ORDER BY created_at DESC
        LIMIT ?
    """
    params.append(limit)
    with db_session() as conn:
        rows = conn.execute(sql, params).fetchall()
    return {"scans": [dict(r) for r in rows], "count": len(rows)}


@router.post("/compare")
def compare_scans(
    payload: CompareScansRequest,
    current_user: dict = Depends(get_current_user),
) -> Dict[str, Any]:
    id_a, id_b = payload.scan_ids
    _assert_scan_access(id_a, current_user)
    _assert_scan_access(id_b, current_user)
    bundle_a = load_scan_bundle(id_a)
    bundle_b = load_scan_bundle(id_b)
    if not bundle_a or not bundle_b:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="One or both scans not found.")

    sa, sb = bundle_a["scan"], bundle_b["scan"]
    cats_a = {f["category"] for f in bundle_a["findings"]}
    cats_b = {f["category"] for f in bundle_b["findings"]}

    return {
        "scan_a": {
            "id": sa["id"],
            "display_name": sa["display_name"],
            "target_type": sa["target_type"],
            "total_findings": sa["total_findings"],
            "critical_count": sa["critical_count"],
            "high_count": sa["high_count"],
            "medium_count": sa["medium_count"],
            "low_count": sa["low_count"],
            "overall_risk_score": sa["overall_risk_score"],
            "created_at": sa["created_at"],
        },
        "scan_b": {
            "id": sb["id"],
            "display_name": sb["display_name"],
            "target_type": sb["target_type"],
            "total_findings": sb["total_findings"],
            "critical_count": sb["critical_count"],
            "high_count": sb["high_count"],
            "medium_count": sb["medium_count"],
            "low_count": sb["low_count"],
            "overall_risk_score": sb["overall_risk_score"],
            "created_at": sb["created_at"],
        },
        "delta": {
            "total_findings": sb["total_findings"] - sa["total_findings"],
            "risk_score": round(sb["overall_risk_score"] - sa["overall_risk_score"], 1),
            "critical": sb["critical_count"] - sa["critical_count"],
            "high": sb["high_count"] - sa["high_count"],
            "medium": sb["medium_count"] - sa["medium_count"],
            "low": sb["low_count"] - sa["low_count"],
            "new_categories": sorted(cats_b - cats_a),
            "resolved_categories": sorted(cats_a - cats_b),
            "shared_categories": sorted(cats_a & cats_b),
        },
    }


@router.get("/{scan_id}")
def get_scan(scan_id: str, current_user: dict = Depends(get_current_user)) -> Dict[str, Any]:
    _assert_scan_access(scan_id, current_user)
    bundle = load_scan_bundle(scan_id)
    if bundle is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return bundle


@router.get("/{scan_id}/logs")
def get_scan_logs(scan_id: str, current_user: dict = Depends(get_current_user)) -> Dict[str, Any]:
    scan = _assert_scan_access(scan_id, current_user)
    with db_session() as conn:
        rows = conn.execute(
            "SELECT id, stage, level, message, created_at FROM scan_logs WHERE scan_id = ? ORDER BY id ASC",
            (scan_id,),
        ).fetchall()
    return {
        "scan_id": scan_id,
        "status": scan["status"],
        "current_stage": scan["current_stage"],
        "stage_label": scan["stage_label"],
        "progress_pct": scan["progress_pct"],
        "error_message": scan["error_message"],
        "logs": [dict(r) for r in rows],
    }


@router.delete("/{scan_id}", status_code=status.HTTP_200_OK)
def delete_scan(
    scan_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
) -> Dict[str, Any]:
    _assert_scan_access(scan_id, current_user)
    with db_session() as conn:
        rep_paths = [
            Path(r["file_path"])
            for r in conn.execute("SELECT file_path FROM reports WHERE scan_id = ?", (scan_id,)).fetchall()
        ]
        conn.execute("DELETE FROM scan_sessions WHERE id = ?", (scan_id,))

    for path in rep_paths:
        try:
            if path.exists():
                path.unlink()
        except OSError:
            pass

    log_audit_event("scan.delete", user_id=current_user["id"], resource_type="scan", resource_id=scan_id, ip_address=get_client_ip(request))
    return {"deleted": True, "scan_id": scan_id}
