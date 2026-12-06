import os
import boto3
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Union
from pydantic import BaseModel
from uuid import uuid4
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from app.core.config import Settings, get_settings
from app.core.auth import require_admin_role
from app.db.database import ScanRepository
from app.db.dynamo_repository import DynamoDBScanRepository
from app.detection.engine import analyze_scan_request, evaluate_content
from app.schemas.scan import ScanAnalyzeRequest, ScanHistoryResponse, ScanResult
from app.services.ocr_service import MAX_SCREENSHOT_BYTES, OcrExtractionError, ScreenshotValidationError, extract_text_from_screenshot
from app.services.sandbox_service import SandboxError, detonate_url_in_sandbox
from app.services.sentinel_service import sentinel_service
from app.services.virustotal_service import VirusTotalError, enrich_indicator_with_vt
from app.services.ip_lookup import perform_ip_lookup

router = APIRouter(prefix="/scans", tags=["Scans"])

RepositoryType = Union[ScanRepository, DynamoDBScanRepository]
_LOCAL_VT_CACHE: Dict[str, Dict[str, Any]] = {}
_LOCAL_SANDBOX_CACHE: Dict[str, Dict[str, Any]] = {}

def get_repository(settings: Settings = Depends(get_settings)) -> RepositoryType:
    if settings.storage_backend == "dynamodb":
        return DynamoDBScanRepository(table_name=settings.dynamodb_table_name, region_name=settings.aws_region)
    return ScanRepository(settings.database_path)

@router.post("/analyze", response_model=ScanResult, status_code=status.HTTP_201_CREATED, summary="Submit Content for Explainable Scam Detection")
def analyze_submission(payload: ScanAnalyzeRequest, repo: RepositoryType = Depends(get_repository)) -> ScanResult:
    result = analyze_scan_request(payload)
    saved = repo.save_scan(result)
    if getattr(saved, "risk_score", 0) >= sentinel_service.auto_ingest_min_risk:
        _forward_scan_to_sentinel(saved, source_action="auto_high_risk", triggered_by="detection_engine")
    return saved

@router.post("/analyze-screenshot", response_model=ScanResult, status_code=status.HTTP_201_CREATED, summary="Upload Screenshot for OCR Extraction and Scam Detection")
async def analyze_screenshot(file: UploadFile = File(...), repo: RepositoryType = Depends(get_repository)) -> ScanResult:
    chunks = []
    total_read = 0
    while True:
        chunk = await file.read(65536)
        if not chunk:
            break
        total_read += len(chunk)
        if total_read > MAX_SCREENSHOT_BYTES:
            raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail=f"Screenshot exceeds maximum allowed size of {MAX_SCREENSHOT_BYTES // (1024 * 1024)} MB.")
        chunks.append(chunk)
    raw_bytes = b"".join(chunks)
    try:
        extracted_text, ocr_preview = extract_text_from_screenshot(raw_bytes, file.filename)
    except ScreenshotValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except OcrExtractionError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    report = evaluate_content("screenshot", extracted_text)
    safe_name = (file.filename or "screenshot.png").strip()
    result = ScanResult(
        scan_id=f"SCN-{uuid4().hex[:8].upper()}",
        channel="screenshot",
        target_preview=f"{safe_name} — {ocr_preview[:65]}",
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
    s3_bucket = os.getenv("S3_SCREENSHOT_BUCKET", "digital-scam-shield-screenshots-ap-south-1")
    s3_region = os.getenv("S3_SCREENSHOT_REGION", "ap-south-1")
    s3_key = f"screenshots/{result.scan_id}-{safe_name}"
    s3_client = boto3.client("s3", region_name=s3_region)
    s3_client.put_object(
        Bucket=s3_bucket,
        Key=s3_key,
        Body=raw_bytes,
        ContentType=file.content_type or "application/octet-stream",
    )
    result.s3_bucket = s3_bucket
    result.s3_key = s3_key
    return repo.save_scan(result)

@router.post("/{scan_id}/enrich", response_model=ScanResult, summary="Enrich Scan Indicator with VirusTotal API v3 (Cached)")
def enrich_scan_virustotal(scan_id: str, repo: RepositoryType = Depends(get_repository), settings: Settings = Depends(get_settings)) -> ScanResult:
    target_scan = next((s for s in repo.list_scans(limit=100) if s.scan_id == scan_id), None)
    if not target_scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan '{scan_id}' not found.")
    use_dynamo = isinstance(repo, DynamoDBScanRepository)
    cache_get = repo.get_vt_cache if use_dynamo else _LOCAL_VT_CACHE.get
    cache_set = repo.set_vt_cache if use_dynamo else lambda k, v, ttl_seconds=86400: _LOCAL_VT_CACHE.__setitem__(k, v)
    try:
        vt_result = enrich_indicator_with_vt(target_preview=target_scan.target_preview, api_key=settings.virustotal_api_key, cache_get_fn=cache_get, cache_set_fn=cache_set, ttl_seconds=settings.virustotal_cache_ttl_seconds)
    except VirusTotalError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    updated_intel = {**(target_scan.threat_intel or {}), "virustotal": vt_result}
    target_scan.threat_intel = updated_intel
    if use_dynamo:
        persisted = repo.update_scan_threat_intel(scan_id, updated_intel)
        if persisted:
            return persisted
    return target_scan

@router.post("/{scan_id}/detonate", response_model=ScanResult, summary="Detonate Scan URL in urlscan.io Sandbox (Cached)")
def detonate_scan_sandbox(scan_id: str, repo: RepositoryType = Depends(get_repository), settings: Settings = Depends(get_settings)) -> ScanResult:
    target_scan = next((s for s in repo.list_scans(limit=100) if s.scan_id == scan_id), None)
    if not target_scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan '{scan_id}' not found.")
    use_dynamo = isinstance(repo, DynamoDBScanRepository)
    cache_get = repo.get_sandbox_cache if use_dynamo else _LOCAL_SANDBOX_CACHE.get
    cache_set = repo.set_sandbox_cache if use_dynamo else lambda k, v, ttl_seconds=86400: _LOCAL_SANDBOX_CACHE.__setitem__(k, v)
    try:
        sandbox_result = detonate_url_in_sandbox(target_preview=target_scan.target_preview, api_key=settings.urlscan_api_key, cache_get_fn=cache_get, cache_set_fn=cache_set, ttl_seconds=settings.sandbox_cache_ttl_seconds)
    except SandboxError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    updated_intel = {**(target_scan.threat_intel or {}), "sandbox": sandbox_result}
    target_scan.threat_intel = updated_intel
    if use_dynamo:
        persisted = repo.update_scan_threat_intel(scan_id, updated_intel)
        if persisted:
            return persisted
    return target_scan

@router.get("", response_model=ScanHistoryResponse, summary="Retrieve Recent Scan History and KPI Summary")
def list_scan_history(limit: int = Query(default=25, ge=1, le=100), repo: RepositoryType = Depends(get_repository)) -> ScanHistoryResponse:
    items = repo.list_scans(limit=limit)
    total = len(items)
    elevated = sum(1 for item in items if item.risk_level in ("High Risk", "Critical"))
    avg_score = round(sum(item.risk_score for item in items) / total) if total else 0
    return ScanHistoryResponse(total_scans=total, high_or_critical_count=elevated, average_risk_score=avg_score, items=items)

@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a Scan Incident Record")
def delete_scan_record(
    scan_id: str,
    repo: RepositoryType = Depends(get_repository),
    _admin: dict = Depends(require_admin_role),
) -> None:
    deleted = repo.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan '{scan_id}' not found.")


def _forward_scan_to_sentinel(scan_obj: Any, source_action: str, triggered_by: str) -> Dict[str, Any]:
    scan_dict = scan_obj.model_dump() if hasattr(scan_obj, "model_dump") else dict(scan_obj)
    try:
        return sentinel_service.ingest_scan(scan_dict, source_action=source_action, triggered_by=triggered_by)
    except Exception as exc:
        return {"sent": False, "status": "error", "detail": str(exc)}


@router.post("/{scan_id}/sentinel", summary="Forward Scan Telemetry to Microsoft Sentinel (DigitalScamShield_CL)")
def forward_scan_to_sentinel(scan_id: str, repo: RepositoryType = Depends(get_repository)) -> Dict[str, Any]:
    target_scan = next((s for s in repo.list_scans(limit=100) if s.scan_id == scan_id), None)
    if not target_scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan '{scan_id}' not found.")
    result = _forward_scan_to_sentinel(target_scan, source_action="manual_forward", triggered_by="soc_workbench")
    if not result.get("sent") and result.get("status") != "not_configured":
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=result.get("detail", "Sentinel ingestion failed"))
    return {"scan_id": scan_id, "sentinel": result}


class IpLookupRequest(BaseModel):
    ip: str


@router.post("/ip", summary="Lookup IP Reputation (AbuseIPDB) and Geolocation Including City")
async def lookup_ip_indicator(
    payload: IpLookupRequest,
    repo: RepositoryType = Depends(get_repository),
) -> Dict[str, Any]:
    lookup = await perform_ip_lookup(payload.ip)
    score = int(lookup.get("abuseConfidenceScore", 0))
    if score >= 80:
        risk_level = "Critical"
    elif score >= 50:
        risk_level = "High Risk"
    elif score >= 15:
        risk_level = "Suspicious"
    else:
        risk_level = "Safe"

    location_str = ", ".join(
        [part for part in [lookup.get("city"), lookup.get("region"), lookup.get("country")] if part and part != "Unknown"]
    ) or "Unknown location"

    scan_record = ScanResult(
        scan_id=f"SCN-{uuid4().hex[:8].upper()}",
        channel="ip",
        target_preview=lookup["ip"],
        risk_score=score,
        risk_level=risk_level,
        scam_category="IP Reputation & Geolocation Lookup",
        indicators=[
            f"AbuseIPDB Confidence: {score}% ({lookup.get('totalReports', 0)} reports)",
            f"GeoIP Location: {location_str}",
            f"ISP / ASN: {lookup.get('isp', 'Unknown')} ({lookup.get('asn', 'Unknown')})",
        ],
        explanation=(
            f"IP {lookup['ip']} scored {score}% abuse confidence on AbuseIPDB with "
            f"{lookup.get('totalReports', 0)} reports in {location_str} ({lookup.get('isp', 'Unknown')})."
        ),
        recommendations=[
            "Cross-check associated domains, logs, or recent alerts before taking containment action.",
            "Consider blocking or adding to watchlist if abuse confidence remains elevated.",
        ],
        engine_stage="abuseipdb+geoip",
        created_at_utc=datetime.now(timezone.utc),
        threat_intel={"ip_lookup": lookup},
    )

    saved = repo.save_scan(scan_record)
    if getattr(saved, "risk_score", 0) >= sentinel_service.auto_ingest_min_risk:
        _forward_scan_to_sentinel(saved, source_action="auto_high_risk", triggered_by="ip_lookup")

    return {
        **lookup,
        "scan_id": saved.scan_id,
        "incident": saved.model_dump(mode="json"),
    }
