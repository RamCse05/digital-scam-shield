from datetime import datetime, timezone
from typing import Union
from uuid import uuid4
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from app.core.config import Settings, get_settings
from app.db.database import ScanRepository
from app.db.dynamo_repository import DynamoDBScanRepository
from app.detection.engine import analyze_scan_request, evaluate_content
from app.schemas.scan import (
    ScanAnalyzeRequest,
    ScanHistoryResponse,
    ScanResult,
)
from app.services.ocr_service import (
    MAX_SCREENSHOT_BYTES,
    OcrExtractionError,
    ScreenshotValidationError,
    extract_text_from_screenshot,
)

router = APIRouter(prefix="/scans", tags=["Scans"])

RepositoryType = Union[ScanRepository, DynamoDBScanRepository]


def get_repository(settings: Settings = Depends(get_settings)) -> RepositoryType:
    if settings.storage_backend == "dynamodb":
        return DynamoDBScanRepository(
            table_name=settings.dynamodb_table_name,
            region_name=settings.aws_region,
        )
    return ScanRepository(settings.database_path)


@router.post(
    "/analyze",
    response_model=ScanResult,
    status_code=status.HTTP_201_CREATED,
    summary="Submit Content for Explainable Scam Detection",
)
def analyze_submission(
    payload: ScanAnalyzeRequest,
    repo: RepositoryType = Depends(get_repository),
) -> ScanResult:
    result = analyze_scan_request(payload)
    return repo.save_scan(result)


@router.post(
    "/analyze-screenshot",
    response_model=ScanResult,
    status_code=status.HTTP_201_CREATED,
    summary="Upload Screenshot for OCR Extraction and Scam Detection",
)
async def analyze_screenshot(
    file: UploadFile = File(...),
    repo: RepositoryType = Depends(get_repository),
) -> ScanResult:
    chunks = []
    total_read = 0
    while True:
        chunk = await file.read(65536)
        if not chunk:
            break
        total_read += len(chunk)
        if total_read > MAX_SCREENSHOT_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Screenshot exceeds maximum allowed size of {MAX_SCREENSHOT_BYTES // (1024 * 1024)} MB.",
            )
        chunks.append(chunk)

    raw_bytes = b"".join(chunks)

    try:
        extracted_text, ocr_preview = extract_text_from_screenshot(raw_bytes, file.filename)
    except ScreenshotValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except OcrExtractionError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    report = evaluate_content("screenshot", extracted_text)
    safe_name = (file.filename or "screenshot.png").strip()
    target_label = f"{safe_name} — {ocr_preview[:65]}"

    result = ScanResult(
        scan_id=f"SCN-{uuid4().hex[:8].upper()}",
        channel="screenshot",
        target_preview=target_label,
        risk_score=report.risk_score,
        risk_level=report.risk_level,
        scam_category=report.scam_category,
        indicators=["Extracted text via Tesseract OCR"] + report.indicators,
        explanation=report.explanation,
        recommendations=report.recommendations,
        engine_stage="module-7-ocr-detection-v1",
        created_at_utc=datetime.now(timezone.utc),
        extracted_text_preview=ocr_preview,
    )
    return repo.save_scan(result)


@router.get(
    "",
    response_model=ScanHistoryResponse,
    summary="Retrieve Recent Scan History and KPI Summary",
)
def list_scan_history(
    limit: int = Query(default=25, ge=1, le=100),
    repo: RepositoryType = Depends(get_repository),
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
