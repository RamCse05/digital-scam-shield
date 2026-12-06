from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator

ScanChannel = Literal["url", "message", "email", "screenshot", "ip"]
RiskLevel = Literal["Safe", "Suspicious", "High Risk", "Critical"]


class ScanAnalyzeRequest(BaseModel):
    channel: ScanChannel = Field(
        ...,
        description="Submission channel type: url, message, email, or screenshot.",
    )
    content: str = Field(
        ...,
        min_length=3,
        max_length=10000,
        description="Text or URL payload submitted for passive security analysis.",
    )

    @field_validator("content")
    @classmethod
    def strip_and_validate_content(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Content must contain at least 3 non-whitespace characters.")
        return cleaned


class VirusTotalReport(BaseModel):
    ioc_type: Literal["url", "domain"]
    indicator: str
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int = 0
    cache_hit: bool = False
    checked_at_utc: str


class ScanResult(BaseModel):
    scan_id: str
    channel: ScanChannel
    target_preview: str
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: RiskLevel
    scam_category: str
    indicators: List[str]
    explanation: str
    recommendations: List[str]
    engine_stage: str
    created_at_utc: datetime
    extracted_text_preview: Optional[str] = None
    s3_bucket: Optional[str] = None
    s3_key: Optional[str] = None
    threat_intel: Optional[Dict[str, Any]] = None


class ScanHistoryResponse(BaseModel):
    total_scans: int
    high_or_critical_count: int
    average_risk_score: int
    items: List[ScanResult]
