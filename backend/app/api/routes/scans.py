from fastapi import APIRouter, Depends, Query, status
from app.core.config import Settings, get_settings
from app.db.database import ScanRepository
from app.schemas.scan import (
    ScanAnalyzeRequest,
    ScanHistoryResponse,
    ScanResult,
)
from app.services.baseline_analyzer import run_baseline_analysis

router = APIRouter(prefix="/scans", tags=["Scans"])


def get_repository(settings: Settings = Depends(get_settings)) -> ScanRepository:
    return ScanRepository(settings.database_path)


@router.post(
    "/analyze",
    response_model=ScanResult,
    status_code=status.HTTP_201_CREATED,
    summary="Submit Content for Passive Scam Analysis",
)
def analyze_submission(
    payload: ScanAnalyzeRequest,
    repo: ScanRepository = Depends(get_repository),
) -> ScanResult:
    result = run_baseline_analysis(payload)
    return repo.save_scan(result)


@router.get(
    "",
    response_model=ScanHistoryResponse,
    summary="Retrieve Recent Scan History and KPI Summary",
)
def list_scan_history(
    limit: int = Query(default=25, ge=1, le=100),
    repo: ScanRepository = Depends(get_repository),
) -> ScanHistoryResponse:
    items = repo.list_scans(limit=limit)
    total = len(items)
    elevated = sum(1 for item in items if item.risk_level in ("High Risk", "Critical"))
    avg_score = round(sum(item.risk_score for item in items) / total) if total else 0

    return ScanHistoryResponse(
        total_scans=total,
        high_or_critical_count=elevated,
        average_risk_score=avg_score,
        items=items,
    )
