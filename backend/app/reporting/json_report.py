from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from app.core.config import REPORTS_DIR


def generate_json_report(scan_bundle: Dict[str, Any]) -> tuple[Path, int]:
    scan_id = scan_bundle["scan"]["id"]
    out_path = REPORTS_DIR / f"ethiguard_{scan_id}.json"
    payload = json.dumps(scan_bundle, indent=2, default=str)
    out_path.write_text(payload, encoding="utf-8")
    return out_path, out_path.stat().st_size
