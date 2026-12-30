from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends

from app.database.session import db_session
from app.security.auth import get_current_user

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary")
def dashboard_summary(current_user: dict = Depends(get_current_user)) -> Dict[str, Any]:
    uid = current_user["id"]
    with db_session() as conn:
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_scans,
                SUM(CASE WHEN status IN ('running', 'queued') THEN 1 ELSE 0 END) AS running_scans,
                SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed_scans,
                COALESCE(SUM(total_findings), 0) AS total_vulnerabilities,
                COALESCE(SUM(critical_count), 0) AS critical_findings,
                COALESCE(SUM(high_count), 0) AS high_findings,
                COALESCE(SUM(medium_count), 0) AS medium_findings,
                COALESCE(SUM(low_count), 0) AS low_findings,
                COALESCE(SUM(info_count), 0) AS info_findings,
                COALESCE(SUM(confirmed_count), 0) AS confirmed_findings,
                COALESCE(SUM(suspected_count), 0) AS suspected_findings
            FROM scan_sessions
            WHERE user_id = ?
            """,
            (uid,),
        ).fetchone()

        cat_rows = conn.execute(
            """
            SELECT vf.category, COUNT(*) AS cnt
            FROM vulnerability_findings vf
            JOIN scan_sessions s ON s.id = vf.scan_id
            WHERE s.user_id = ?
            GROUP BY vf.category
            ORDER BY cnt DESC
            LIMIT 10
            """,
            (uid,),
        ).fetchall()

        val_rows = conn.execute(
            """
            SELECT vf.validation_status, COUNT(*) AS cnt
            FROM vulnerability_findings vf
            JOIN scan_sessions s ON s.id = vf.scan_id
            WHERE s.user_id = ?
            GROUP BY vf.validation_status
            ORDER BY cnt DESC
            """,
            (uid,),
        ).fetchall()

        recent_rows = conn.execute(
            """
            SELECT id, target_type, display_name, status, current_stage, stage_label, progress_pct,
                   total_findings, critical_count, high_count, medium_count, low_count, info_count,
                   overall_risk_score, created_at, completed_at
            FROM scan_sessions
            WHERE user_id = ?
            ORDER BY created_at DESC
            LIMIT 8
            """,
            (uid,),
        ).fetchall()

    t = dict(totals) if totals else {}
    return {
        "stats": {
            "total_scans": int(t.get("total_scans") or 0),
            "completed_scans": int(t.get("completed_scans") or 0),
            "running_scans": int(t.get("running_scans") or 0),
            "failed_scans": int(t.get("failed_scans") or 0),
            "total_vulnerabilities": int(t.get("total_vulnerabilities") or 0),
            "critical_findings": int(t.get("critical_findings") or 0),
            "high_findings": int(t.get("high_findings") or 0),
            "medium_findings": int(t.get("medium_findings") or 0),
            "low_findings": int(t.get("low_findings") or 0),
            "info_findings": int(t.get("info_findings") or 0),
            "confirmed_findings": int(t.get("confirmed_findings") or 0),
            "suspected_findings": int(t.get("suspected_findings") or 0),
        },
        "severity_distribution": {
            "Critical": int(t.get("critical_findings") or 0),
            "High": int(t.get("high_findings") or 0),
            "Medium": int(t.get("medium_findings") or 0),
            "Low": int(t.get("low_findings") or 0),
            "Informational": int(t.get("info_findings") or 0),
        },
        "category_distribution": [{"category": r["category"], "count": int(r["cnt"])} for r in cat_rows],
        "validation_distribution": [{"status": r["validation_status"], "count": int(r["cnt"])} for r in val_rows],
        "recent_scans": [dict(r) for r in recent_rows],
    }
