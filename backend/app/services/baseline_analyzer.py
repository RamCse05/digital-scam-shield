from datetime import datetime, timezone
from uuid import uuid4
from app.schemas.scan import ScanAnalyzeRequest, ScanResult


def _build_safe_preview(content: str, max_len: int = 90) -> str:
    single_line = " ".join(content.split())
    if len(single_line) <= max_len:
        return single_line
    return f"{single_line[:max_len - 3]}..."


def run_baseline_analysis(payload: ScanAnalyzeRequest) -> ScanResult:
    scan_id = f"SCN-{uuid4().hex[:8].upper()}"
    preview = _build_safe_preview(payload.content)

    return ScanResult(
        scan_id=scan_id,
        channel=payload.channel,
        target_preview=preview,
        risk_score=0,
        risk_level="Safe",
        scam_category="Pending Detection Engine (Module 6)",
        indicators=[
            f"Validated {payload.channel} payload ({len(payload.content)} characters)",
            "Passive inspection mode active — no outbound network requests made",
        ],
        explanation=(
            "End-to-end API pipeline verified (Module 5). Full heuristic, URL, "
            "and scam pattern scoring rules will be activated in Module 6."
        ),
        recommendations=[
            "Avoid clicking unverified links or sharing OTPs, PINs, or passwords.",
            "Proceed to Module 6 to enable full scam heuristic and domain scoring.",
        ],
        engine_stage="module-5-integration-baseline",
        created_at_utc=datetime.now(timezone.utc),
    )
