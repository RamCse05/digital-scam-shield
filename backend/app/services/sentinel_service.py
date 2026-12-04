import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict


class SentinelIngestionService:
    def __init__(self) -> None:
        self.tenant_id = os.getenv("AZURE_TENANT_ID", "").strip()
        self.client_id = os.getenv("AZURE_CLIENT_ID", "").strip()
        self.client_secret = os.getenv("AZURE_CLIENT_SECRET", "").strip()
        self.dce_endpoint = os.getenv("AZURE_DCE_ENDPOINT", "").strip().rstrip("/")
        self.dcr_immutable_id = os.getenv("AZURE_DCR_IMMUTABLE_ID", "").strip()
        self.stream_name = os.getenv("AZURE_DCR_STREAM_NAME", "Custom-DigitalScamShield_CL").strip()
        self.auto_ingest_min_risk = int(os.getenv("SENTINEL_AUTO_INGEST_MIN_RISK", "70"))
        self._token: str = ""
        self._token_expiry: float = 0.0

    def is_configured(self) -> bool:
        return all([
            self.tenant_id,
            self.client_id,
            self.client_secret,
            self.dce_endpoint,
            self.dcr_immutable_id,
            self.stream_name,
        ])

    def _get_access_token(self) -> str:
        now = time.time()
        if self._token and now < self._token_expiry - 60:
            return self._token

        token_url = f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"
        body = urllib.parse.urlencode({
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "scope": "https://monitor.azure.com/.default",
            "grant_type": "client_credentials",
        }).encode("utf-8")

        req = urllib.request.Request(
            token_url,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8"))

        self._token = payload["access_token"]
        self._token_expiry = now + int(payload.get("expires_in", 3600))
        return self._token

    @staticmethod
    def build_log_record(
        scan: Dict[str, Any],
        source_action: str = "scan_ingest",
        triggered_by: str = "system",
    ) -> Dict[str, Any]:
        signals = scan.get("signals") or scan.get("matched_signals") or []
        signals_str = "; ".join(str(s) for s in signals) if isinstance(signals, list) else str(signals)
        vt = scan.get("virustotal") or {}
        vt_malicious = int(scan.get("vt_malicious_count") or vt.get("malicious") or 0)

        return {
            "TimeGenerated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ScanId": str(scan.get("scan_id") or scan.get("id") or ""),
            "Channel": str(scan.get("channel") or scan.get("input_type") or "url"),
            "TargetValue": str(scan.get("target") or scan.get("value") or scan.get("input_value") or ""),
            "RiskScore": int(scan.get("risk_score") or 0),
            "Verdict": str(scan.get("verdict") or scan.get("severity") or "Unknown"),
            "Classification": str(scan.get("classification") or scan.get("title") or ""),
            "Signals": signals_str,
            "ClientIp": str(scan.get("client_ip") or ""),
            "VtMaliciousCount": vt_malicious,
            "SourceAction": source_action,
            "TriggeredBy": triggered_by,
        }

    def ingest_scan(
        self,
        scan: Dict[str, Any],
        source_action: str = "scan_ingest",
        triggered_by: str = "system",
    ) -> Dict[str, Any]:
        if not self.is_configured():
            return {
                "sent": False,
                "status": "not_configured",
                "detail": "Sentinel DCE/DCR/secret environment variables are not set.",
            }

        token = self._get_access_token()
        record = self.build_log_record(scan, source_action=source_action, triggered_by=triggered_by)
        encoded_stream = urllib.parse.quote(self.stream_name)
        url = (
            f"{self.dce_endpoint}/dataCollectionRules/{self.dcr_immutable_id}"
            f"/streams/{encoded_stream}?api-version=2023-01-01"
        )

        req = urllib.request.Request(
            url,
            data=json.dumps([record]).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return {
                    "sent": True,
                    "status": "ingested",
                    "http_status": resp.status,
                    "stream": self.stream_name,
                    "scan_id": record["ScanId"],
                }
        except urllib.error.HTTPError as exc:
            return {
                "sent": False,
                "status": "http_error",
                "http_status": exc.code,
                "detail": exc.read().decode("utf-8", errors="replace"),
            }


sentinel_service = SentinelIngestionService()
