import logging, time
from typing import Any, Dict, List, Optional
import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError
from app.schemas.scan import ScanResult

logger = logging.getLogger(__name__)

PARTITION_KEY_VALUE = "SCAN"
CACHE_PK_VALUE = "VT_CACHE"
SANDBOX_CACHE_PK_VALUE = "SANDBOX_CACHE"

class DynamoDBScanRepository:
    def __init__(self, table_name: str, region_name: str = "ap-southeast-1", dynamodb_resource: Optional[Any] = None) -> None:
        self.table_name = table_name
        self.region_name = region_name
        self._resource = dynamodb_resource or boto3.resource("dynamodb", region_name=region_name)
        self._table = self._resource.Table(table_name)

    def _item_to_scan_result(self, item: Dict[str, Any]) -> ScanResult:
        return ScanResult(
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
            threat_intel=item.get("threat_intel"),
        )

    def save_scan(self, result: ScanResult) -> ScanResult:
        created_iso = result.created_at_utc.isoformat()
        item: Dict[str, Any] = {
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
        if result.threat_intel is not None:
            item["threat_intel"] = result.threat_intel
        self._table.put_item(Item=item)
        return result

    def get_scan_by_id(self, scan_id: str, scan_limit: int = 100) -> Optional[ScanResult]:
        for scan in self.list_scans(limit=scan_limit):
            if scan.scan_id == scan_id:
                return scan
        return None

    def update_scan_threat_intel(self, scan_id: str, threat_intel: Dict[str, Any]) -> Optional[ScanResult]:
        response = self._table.query(KeyConditionExpression=Key("pk").eq(PARTITION_KEY_VALUE), ScanIndexForward=False, Limit=100)
        for item in response.get("Items", []):
            if item.get("scan_id") == scan_id:
                try:
                    self._table.update_item(Key={"pk": item["pk"], "sk": item["sk"]}, UpdateExpression="SET threat_intel = :ti", ExpressionAttributeValues={":ti": threat_intel})
                except ClientError as exc:
                    logger.warning("Failed to persist threat_intel for %s: %s", scan_id, exc)
                item["threat_intel"] = threat_intel
                return self._item_to_scan_result(item)
        return None

    def get_vt_cache(self, cache_key: str) -> Optional[Dict[str, Any]]:
        resp = self._table.get_item(Key={"pk": CACHE_PK_VALUE, "sk": cache_key})
        item = resp.get("Item")
        if not item:
            return None
        ttl = int(item.get("ttl", 0))
        if ttl and ttl < int(time.time()):
            return None
        return item.get("payload")

    def set_vt_cache(self, cache_key: str, payload: Dict[str, Any], ttl_seconds: int = 86400) -> None:
        now_epoch = int(time.time())
        self._table.put_item(Item={"pk": CACHE_PK_VALUE, "sk": cache_key, "payload": payload, "ttl": now_epoch + ttl_seconds, "cached_at_epoch": now_epoch})

    def get_sandbox_cache(self, cache_key: str) -> Optional[Dict[str, Any]]:
        resp = self._table.get_item(Key={"pk": SANDBOX_CACHE_PK_VALUE, "sk": cache_key})
        item = resp.get("Item")
        if not item:
            return None
        ttl = int(item.get("ttl", 0))
        if ttl and ttl < int(time.time()):
            return None
        return item.get("payload")

    def set_sandbox_cache(self, cache_key: str, payload: Dict[str, Any], ttl_seconds: int = 86400) -> None:
        now_epoch = int(time.time())
        self._table.put_item(Item={"pk": SANDBOX_CACHE_PK_VALUE, "sk": cache_key, "payload": payload, "ttl": now_epoch + ttl_seconds, "cached_at_epoch": now_epoch})

    def list_scans(self, limit: int = 25) -> List[ScanResult]:
        response = self._table.query(KeyConditionExpression=Key("pk").eq(PARTITION_KEY_VALUE), ScanIndexForward=False, Limit=limit)
        return [self._item_to_scan_result(item) for item in response.get("Items", [])]

    def delete_scan(self, scan_id: str) -> bool:
        response = self._table.query(KeyConditionExpression=Key("pk").eq(PARTITION_KEY_VALUE), ScanIndexForward=False, Limit=100)
        for item in response.get("Items", []):
            if item.get("scan_id") == scan_id:
                self._table.delete_item(Key={"pk": item["pk"], "sk": item["sk"]})
                return True
        return False
