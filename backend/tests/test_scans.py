from pathlib import Path
from fastapi.testclient import TestClient
from app.api.routes.scans import get_repository
from app.db.database import ScanRepository
from app.main import app


def test_analyze_and_history_flow(tmp_path: Path) -> None:
    test_db = tmp_path / "test_scans.db"
    app.dependency_overrides[get_repository] = lambda: ScanRepository(str(test_db))

    try:
        client = TestClient(app)

        # 1. Submit high-risk brand-impersonating phishing URL
        post_res = client.post(
            "/api/v1/scans/analyze",
            json={
                "channel": "url",
                "content": "http://sbi-kyc-update.xyz/verify-pan",
            },
        )
        assert post_res.status_code == 201
        created = post_res.json()
        assert created["scan_id"].startswith("SCN-")
        assert created["channel"] == "url"
        assert created["risk_score"] >= 75
        assert created["risk_level"] == "Critical"
        assert len(created["indicators"]) >= 3

        # 2. Fetch history and verify KPI aggregation
        hist_res = client.get("/api/v1/scans")
        assert hist_res.status_code == 200
        history = hist_res.json()
        assert history["total_scans"] == 1
        assert history["high_or_critical_count"] == 1
        assert history["items"][0]["scan_id"] == created["scan_id"]

        # 3. Reject whitespace-only input via Pydantic validation
        bad_res = client.post(
            "/api/v1/scans/analyze",
            json={"channel": "message", "content": "   "},
        )
        assert bad_res.status_code == 422
    finally:
        app.dependency_overrides.clear()
