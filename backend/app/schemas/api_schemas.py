from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class UserRegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=40, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(min_length=5, max_length=120)
    password: str = Field(min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        v = v.strip().lower()
        if "@" not in v or "." not in v.split("@", 1)[-1]:
            raise ValueError("Please provide a valid email address.")
        return v


class UserLoginRequest(BaseModel):
    identifier: str = Field(min_length=3, max_length=120, description="Username or email")
    password: str = Field(min_length=1, max_length=128)


class UserProfile(BaseModel):
    id: str
    username: str
    email: str
    role: str
    created_at: str


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserProfile


class ScanConfigSchema(BaseModel):
    reconnaissance: bool = True
    technology_detection: bool = True
    header_analysis: bool = True
    source_code_analysis: bool = True
    dependency_analysis: bool = True
    ai_detection: bool = True
    safe_validation: bool = True
    nmap_enabled: bool = False
    max_crawl_pages: int = Field(default=15, ge=1, le=50)


class UrlScanCreateRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    authorization_confirmed: bool
    config: ScanConfigSchema = Field(default_factory=ScanConfigSchema)


class CompareScansRequest(BaseModel):
    scan_ids: List[str] = Field(min_length=2, max_length=2)


class AIPredictRequest(BaseModel):
    code_snippet: str = Field(min_length=1, max_length=20000)


class FindingResponse(BaseModel):
    id: str
    scan_id: str
    title: str
    category: str
    cwe_id: Optional[str] = None
    cve_id: Optional[str] = None
    owasp_category: Optional[str] = None
    severity: str
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    ai_confidence: Optional[float] = None
    detection_method: str
    model_version: Optional[str] = None
    affected_location: str
    line_number: Optional[int] = None
    description: str
    evidence: str
    impact: str
    validation_status: str
    remediation: str
    references: List[str] = Field(default_factory=list)
    created_at: str


class ScanSummaryResponse(BaseModel):
    id: str
    target_type: str
    target_value: str
    display_name: str
    status: str
    current_stage: int
    stage_label: str
    progress_pct: int
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    confirmed_count: int
    suspected_count: int
    overall_risk_score: float
    error_message: Optional[str] = None
    limitations: List[str] = Field(default_factory=list)
    created_at: str
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    config: Optional[Dict[str, Any]] = None
