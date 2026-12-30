from __future__ import annotations

from app.database.session import db_session

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK(target_type IN ('url', 'zip')),
    target_value TEXT NOT NULL,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued', 'running', 'completed', 'failed')),
    current_stage INTEGER NOT NULL DEFAULT 0,
    stage_label TEXT NOT NULL DEFAULT 'Queued',
    progress_pct INTEGER NOT NULL DEFAULT 0,
    authorization_confirmed INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}',
    total_findings INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    info_count INTEGER NOT NULL DEFAULT 0,
    confirmed_count INTEGER NOT NULL DEFAULT 0,
    suspected_count INTEGER NOT NULL DEFAULT 0,
    overall_risk_score REAL NOT NULL DEFAULT 0.0,
    error_message TEXT,
    limitations_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_configs (
    scan_id TEXT PRIMARY KEY,
    reconnaissance INTEGER NOT NULL DEFAULT 1,
    technology_detection INTEGER NOT NULL DEFAULT 1,
    header_analysis INTEGER NOT NULL DEFAULT 1,
    source_code_analysis INTEGER NOT NULL DEFAULT 1,
    dependency_analysis INTEGER NOT NULL DEFAULT 1,
    ai_detection INTEGER NOT NULL DEFAULT 1,
    safe_validation INTEGER NOT NULL DEFAULT 1,
    nmap_enabled INTEGER NOT NULL DEFAULT 0,
    max_crawl_pages INTEGER NOT NULL DEFAULT 15,
    FOREIGN KEY (scan_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reconnaissance_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL UNIQUE,
    domain TEXT,
    whois_json TEXT NOT NULL DEFAULT '{}',
    dns_json TEXT NOT NULL DEFAULT '{}',
    technologies_json TEXT NOT NULL DEFAULT '[]',
    subdomains_json TEXT NOT NULL DEFAULT '[]',
    network_json TEXT NOT NULL DEFAULT '{}',
    http_security_json TEXT NOT NULL DEFAULT '{}',
    crawl_json TEXT NOT NULL DEFAULT '{}',
    project_structure_json TEXT NOT NULL DEFAULT '{}',
    raw_json TEXT NOT NULL DEFAULT '{}',
    collected_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS vulnerability_findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    cwe_id TEXT,
    cve_id TEXT,
    owasp_category TEXT,
    severity TEXT NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')),
    cvss_score REAL,
    cvss_vector TEXT,
    ai_confidence REAL,
    detection_method TEXT NOT NULL,
    model_version TEXT,
    affected_location TEXT NOT NULL,
    line_number INTEGER,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    impact TEXT NOT NULL,
    validation_status TEXT NOT NULL CHECK(
        validation_status IN (
            'Confirmed',
            'Suspected',
            'Unverified',
            'False Positive',
            'No vulnerability detected'
        )
    ),
    remediation TEXT NOT NULL,
    references_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS validation_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    finding_id TEXT,
    check_name TEXT NOT NULL,
    category TEXT NOT NULL,
    method TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    evidence TEXT NOT NULL,
    executed_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    format TEXT NOT NULL CHECK(format IN ('pdf', 'html', 'json')),
    file_path TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    stage INTEGER NOT NULL,
    level TEXT NOT NULL CHECK(level IN ('INFO', 'WARN', 'ERROR')),
    message TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ai_model_metadata (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    framework TEXT NOT NULL,
    task TEXT NOT NULL,
    dataset_name TEXT NOT NULL,
    dataset_notes TEXT NOT NULL,
    train_samples INTEGER NOT NULL,
    test_samples INTEGER NOT NULL,
    accuracy REAL NOT NULL,
    precision_score REAL NOT NULL,
    recall_score REAL NOT NULL,
    f1_score REAL NOT NULL,
    confusion_matrix_json TEXT NOT NULL,
    classes_json TEXT NOT NULL,
    artifact_path TEXT,
    status TEXT NOT NULL,
    trained_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT,
    action TEXT NOT NULL,
    resource_type TEXT,
    resource_id TEXT,
    ip_address TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scan_sessions(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON vulnerability_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON vulnerability_findings(severity);
CREATE INDEX IF NOT EXISTS idx_logs_scan ON scan_logs(scan_id, id);
CREATE INDEX IF NOT EXISTS idx_reports_scan ON reports(scan_id);
"""


def init_db() -> None:
    with db_session() as conn:
        conn.executescript(SCHEMA_SQL)
