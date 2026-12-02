from datetime import datetime, timezone
from typing import Any, Dict, List
from app.db.dynamo_repository import DynamoDBScanRepository
from app.schemas.scan import ScanResult


class FakeDynamoTable:
    def __init__(self) -> None:
        self.stored: List[Dict[str, Any]] = []

    def put_item(self, Item: Dict[str, Any]) -> None:
        self.stored.append(Item)

    def query(self, **kwargs: Any) -> Dict[str, Any]:
        limit = kwargs.get("Limit", 25)
        ordered = sorted(self.stored, key=lambda x: x["sk"], reverse=True)
        return {"Items": ordered[:limit]}


class FakeDynamoResource:
    def __init__(self) -> None:
        self.table = FakeDynamoTable()

    def Table(self, name: str) -> FakeDynamoTable:
        return self.table


def test_dynamo_repository_save_and_query_descending() -> None:
    fake_resource = FakeDynamoResource()
    repo = DynamoDBScanRepository(
        table_name="digital-scam-shield-scans",
        region_name="ap-southeast-1",
        dynamodb_resource=fake_resource,
    )

    first = ScanResult(
        scan_id="SCN-11111111",
        channel="url",
        target_preview="https://example.com",
        risk_score=0,
        risk_level="Safe",
        scam_category="No Known Scam Indicators Detected",
        indicators=["No suspicious indicators"],
        explanation="Safe link.",
        recommendations=["Stay vigilant."],
        engine_stage="module-6-detection-engine-v1",
        created_at_utc=datetime(2026, 12, 2, 18, 0, 0, tzinfo=timezone.utc),
    )
    second = ScanResult(
        scan_id="SCN-22222222",
        channel="message",
        target_preview="URGENT: SBI KYC suspended",
        risk_score=95,
        risk_level="Critical",
        scam_category="Fake Banking / KYC Scam",
        indicators=["KYC suspension threat"],
        explanation="Critical phishing SMS.",
        recommendations=["Do not click."],
        engine_stage="module-6-detection-engine-v1",
        created_at_utc=datetime(2026, 12, 2, 19, 0, 0, tzinfo=timezone.utc),
    )

    repo.save_scan(first)
    repo.save_scan(second)

    items = repo.list_scans(limit=10)
    assert len(items) == 2
    assert items[0].scan_id == "SCN-22222222"
    assert items[1].scan_id == "SCN-11111111"
