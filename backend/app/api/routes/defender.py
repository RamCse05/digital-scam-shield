from typing import Any, Dict, Union
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from app.core.config import Settings, get_settings
from app.db.database import ScanRepository
from app.db.dynamo_repository import DynamoDBScanRepository
from app.services.defender_service import defender_service

router = APIRouter(prefix="/defender", tags=["Microsoft Defender"])

RepositoryType = Union[ScanRepository, DynamoDBScanRepository]


def get_repository(settings: Settings = Depends(get_settings)) -> RepositoryType:
    if settings.storage_backend == "dynamodb":
        return DynamoDBScanRepository(
            table_name=settings.dynamodb_table_name,
            region_name=settings.aws_region,
        )
    return ScanRepository(settings.database_path)


class DefenderSyncRequest(BaseModel):
    action: str = "alert"


@router.get("/status", summary="Get Microsoft Defender XDR & TI Indicator Sync Status")
def get_defender_status() -> Dict[str, Any]:
    return defender_service.get_status()


@router.post("/indicators/sync/{scan_id}", summary="Sync Scan IOC to Microsoft Defender Threat Indicators")
async def sync_indicator_to_defender(
    scan_id: str,
    payload: DefenderSyncRequest | None = None,
    action: str = Query(default="alert"),
    repo: RepositoryType = Depends(get_repository),
) -> Dict[str, Any]:
    target_scan = next((s for s in repo.list_scans(limit=100) if s.scan_id == scan_id), None)
    if not target_scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    scan_dict = target_scan.model_dump() if hasattr(target_scan, "model_dump") else dict(target_scan)
    chosen_action = payload.action if payload and payload.action else action
    record = await defender_service.sync_scan_indicator(
        scan_dict,
        action=chosen_action,
        source_action="manual_defender_sync",
    )
    return {"scan_id": scan_id, "defender": record}
