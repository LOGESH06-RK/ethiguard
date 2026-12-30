from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse

from app.core.config import REPORTS_DIR
from app.database.session import db_session, log_audit_event, utc_now_iso
from app.reporting.html_report import generate_html_report
from app.reporting.json_report import generate_json_report
from app.reporting.pdf_report import generate_pdf_report
from app.security.auth import get_client_ip, get_current_user
from app.services.scan_orchestrator import load_scan_bundle

router = APIRouter(prefix="/reports", tags=["Reports"])

MEDIA_TYPES = {
    "pdf": "application/pdf",
    "html": "text/html; charset=utf-8",
    "json": "application/json",
}

GENERATORS = {
    "pdf": generate_pdf_report,
    "html": generate_html_report,
    "json": generate_json_report,
}


@router.get("/{scan_id}/{fmt}")
def download_report(
    scan_id: str,
    fmt: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
) -> FileResponse:
    fmt = fmt.lower()
    if fmt not in MEDIA_TYPES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported report format. Use pdf, html, or json.")

    with db_session() as conn:
        scan_row = conn.execute("SELECT id, user_id, display_name, status FROM scan_sessions WHERE id = ?", (scan_id,)).fetchone()
        if scan_row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
        if scan_row["user_id"] != current_user["id"] and current_user.get("role") != "admin":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to this report.")
        rep_row = conn.execute(
            "SELECT file_path FROM reports WHERE scan_id = ? AND format = ? ORDER BY created_at DESC LIMIT 1",
            (scan_id, fmt),
        ).fetchone()

    report_path: Path | None = Path(rep_row["file_path"]).resolve() if rep_row else None
    reports_root = REPORTS_DIR.resolve()
    if report_path is None or not report_path.exists() or not report_path.is_relative_to(reports_root):
        bundle = load_scan_bundle(scan_id)
        if bundle is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan data not found.")
        report_path, file_size = GENERATORS[fmt](bundle)
        with db_session() as conn:
            conn.execute("DELETE FROM reports WHERE scan_id = ? AND format = ?", (scan_id, fmt))
            conn.execute(
                "INSERT INTO reports (id, scan_id, format, file_path, file_size, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (uuid.uuid4().hex, scan_id, fmt, str(report_path), file_size, utc_now_iso()),
            )

    safe_name = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in str(scan_row["display_name"]))[:60]
    download_filename = f"ethiguard_{safe_name}_{scan_id[:8]}.{fmt}"
    log_audit_event(
        "report.download",
        user_id=current_user["id"],
        resource_type="report",
        resource_id=scan_id,
        ip_address=get_client_ip(request),
        details={"format": fmt},
    )
    return FileResponse(
        path=str(report_path),
        media_type=MEDIA_TYPES[fmt],
        filename=download_filename,
    )
