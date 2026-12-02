from typing import Any, List, Optional
import boto3
from boto3.dynamodb.conditions import Key
from app.schemas.scan import ScanResult

PARTITION_KEY_VALUE = "SCAN"


class DynamoDBScanRepository:
    def __init__(
        self,
        table_name: str,
        region_name: str = "ap-southeast-1",
        dynamodb_resource: Optional[Any] = None,
    ) -> None:
        self.table_name = table_name
        self.region_name = region_name
        self._resource = dynamodb_resource or boto3.resource(
            "dynamodb", region_name=region_name
        )
        self._table = self._resource.Table(table_name)

    def save_scan(self, result: ScanResult) -> ScanResult:
        created_iso = result.created_at_utc.isoformat()
        item: dict[str, Any] = {
            "pk": PARTITION_KEY_VALUE,
            "sk": f"{created_iso}#{result.scan_id}",
            "scan_id": result.scan_id,
            "channel": result.channel,
            "target_preview": result.target_preview,
            "risk_score": int(result.risk_score),
            "risk_level": result.risk_level,
            "scam_category": result.scam_category,
            "indicators": list(result.indicators),
            "explanation": result.explanation,
            "recommendations": list(result.recommendations),
            "engine_stage": result.engine_stage,
            "created_at_utc": created_iso,
        }
        if result.extracted_text_preview is not None:
            item["extracted_text_preview"] = result.extracted_text_preview

        self._table.put_item(Item=item)
        return result

    def list_scans(self, limit: int = 25) -> List[ScanResult]:
        response = self._table.query(
            KeyConditionExpression=Key("pk").eq(PARTITION_KEY_VALUE),
            ScanIndexForward=False,
            Limit=limit,
        )
        items = response.get("Items", [])
        results: List[ScanResult] = []
        for item in items:
            results.append(
                ScanResult(
                    scan_id=item["scan_id"],
                    channel=item["channel"],
                    target_preview=item["target_preview"],
                    risk_score=int(item["risk_score"]),
                    risk_level=item["risk_level"],
                    scam_category=item["scam_category"],
                    indicators=list(item.get("indicators", [])),
                    explanation=item["explanation"],
                    recommendations=list(item.get("recommendations", [])),
                    engine_stage=item["engine_stage"],
                    created_at_utc=item["created_at_utc"],
                    extracted_text_preview=item.get("extracted_text_preview"),
                )
            )
        return results
