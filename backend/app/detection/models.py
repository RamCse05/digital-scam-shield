from dataclasses import dataclass, field
from typing import List
from app.schemas.scan import RiskLevel


@dataclass
class DetectionSignal:
    code: str
    weight: int
    category: str
    indicator: str
    detail: str


@dataclass
class DetectionReport:
    risk_score: int
    risk_level: RiskLevel
    scam_category: str
    indicators: List[str] = field(default_factory=list)
    explanation: str = ""
    recommendations: List[str] = field(default_factory=list)
    signals: List[DetectionSignal] = field(default_factory=list)
