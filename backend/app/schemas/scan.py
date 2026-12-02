from datetime import datetime
from typing import List, Literal, Optional
from pydantic import BaseModel, Field, field_validator

ScanChannel = Literal["url", "message", "email", "screenshot"]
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


class ScanHistoryResponse(BaseModel):
    total_scans: int
    high_or_critical_count: int
    average_risk_score: int
    items: List[ScanResult]
