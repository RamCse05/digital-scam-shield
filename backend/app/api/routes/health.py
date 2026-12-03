from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Request
from app.core.config import Settings, get_settings
from app.schemas.health import HealthResponse

router = APIRouter(tags=["Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service Health Check",
    description="Returns operational status, version, environment, and current UTC timestamp.",
)
def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    return HealthResponse(
        status="healthy",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        timestamp_utc=datetime.now(timezone.utc),
    )


@router.get("/client-ip", summary="Client Public IP")
def get_client_ip(request: Request) -> dict:
    xff = (request.headers.get("x-forwarded-for") or "").split(",", 1)[0].strip()
    ip = xff or (request.client.host if request.client else "unknown")
    return {"ip": ip}
