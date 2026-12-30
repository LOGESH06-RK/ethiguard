from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import List


BACKEND_DIR = Path(__file__).resolve().parents[2]
APP_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BACKEND_DIR / "data"
REPORTS_DIR = DATA_DIR / "reports"
TEMP_SCANS_DIR = DATA_DIR / "tmp_scans"
AI_ARTIFACTS_DIR = APP_DIR / "ai_engine" / "artifacts"
STATIC_DIR = APP_DIR / "static"
RUNTIME_SECRET_FILE = BACKEND_DIR / ".runtime_secret"


def _load_dotenv() -> None:
    env_path = BACKEND_DIR / ".env"
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv()


def _get_or_create_secret_key() -> str:
    env_key = os.environ.get("ETHIGUARD_SECRET_KEY", "").strip()
    if len(env_key) >= 16:
        return env_key
    if RUNTIME_SECRET_FILE.exists():
        stored = RUNTIME_SECRET_FILE.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_urlsafe(48)
    try:
        RUNTIME_SECRET_FILE.write_text(generated, encoding="utf-8")
        try:
            os.chmod(RUNTIME_SECRET_FILE, 0o600)
        except OSError:
            pass
    except OSError:
        pass
    return generated


class Settings:
    APP_NAME: str = "ETHIGUARD – Automated Web Security"
    APP_VERSION: str = "1.0.0"
    API_PREFIX: str = "/api"

    SECRET_KEY: str = _get_or_create_secret_key()
    TOKEN_EXPIRE_MINUTES: int = int(os.environ.get("ETHIGUARD_TOKEN_EXPIRE_MINUTES", "720"))

    CORS_ORIGINS: List[str] = [
        origin.strip()
        for origin in os.environ.get(
            "ETHIGUARD_CORS_ORIGINS",
            "http://127.0.0.1:8000,http://localhost:8000",
        ).split(",")
        if origin.strip()
    ]

    _raw_db = os.environ.get("ETHIGUARD_DB_PATH", "data/ethiguard.db")
    DB_PATH: Path = Path(_raw_db) if Path(_raw_db).is_absolute() else (BACKEND_DIR / _raw_db)

    MAX_ZIP_BYTES: int = int(os.environ.get("ETHIGUARD_MAX_ZIP_MB", "25")) * 1024 * 1024
    MAX_ZIP_FILES: int = int(os.environ.get("ETHIGUARD_MAX_ZIP_FILES", "1000"))
    MAX_UNCOMPRESSED_BYTES: int = int(os.environ.get("ETHIGUARD_MAX_UNCOMPRESSED_MB", "100")) * 1024 * 1024
    MAX_ZIP_RATIO: int = int(os.environ.get("ETHIGUARD_MAX_ZIP_RATIO", "100"))

    HTTP_TIMEOUT_SECONDS: int = int(os.environ.get("ETHIGUARD_HTTP_TIMEOUT_SECONDS", "12"))
    MAX_CRAWL_PAGES: int = int(os.environ.get("ETHIGUARD_MAX_CRAWL_PAGES", "20"))
    MAX_CONCURRENT_SCANS: int = int(os.environ.get("ETHIGUARD_MAX_CONCURRENT_SCANS", "4"))
    SCAN_RATE_LIMIT_PER_MIN: int = int(os.environ.get("ETHIGUARD_SCAN_RATE_LIMIT_PER_MIN", "15"))

    USER_AGENT: str = "ETHIGUARD-Security-Scanner/1.0 (+authorized-assessment)"

    def ensure_dirs(self) -> None:
        self.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        TEMP_SCANS_DIR.mkdir(parents=True, exist_ok=True)
        AI_ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
        STATIC_DIR.mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_dirs()
