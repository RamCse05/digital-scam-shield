import ipaddress
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse
import httpx

STORE_PATH = Path(os.getenv("DEFENDER_STORE_PATH", "/app/data/defender_indicators.json"))

HUNTING_QUERIES = [
    {
        "id": "url-clicks",
        "title": "Hunt Scam URL Clicks Across Endpoints",
        "table": "UrlClickEvents",
        "kql": (
            "UrlClickEvents\n"
            "| where Timestamp > ago(7d)\n"
            '| where Url contains "kyc" or Url contains "verify" or ActionType == "ClickBlocked"\n'
            "| summarize Clicks = count(), DistinctDevices = dcount(DeviceId) by Url, ActionType, bin(Timestamp, 1h)\n"
            "| order by Timestamp desc"
        ),
    },
    {
        "id": "network-ips",
        "title": "Hunt Outbound Connections to Flagged Scam IPs",
        "table": "DeviceNetworkEvents",
        "kql": (
            "DeviceNetworkEvents\n"
            "| where Timestamp > ago(7d)\n"
            '| where RemoteIPType == "Public"\n'
            "| summarize Connections = count(), Processes = make_set(InitiatingProcessFileName, 10) by DeviceName, RemoteIP, RemotePort\n"
            "| top 50 by Connections desc"
        ),
    },
    {
        "id": "phishing-lures",
        "title": "Correlate Phishing / Scam Lure Emails",
        "table": "EmailEvents",
        "kql": (
            "EmailEvents\n"
            "| where Timestamp > ago(7d)\n"
            '| where ThreatTypes != "" or DeliveryAction != "Delivered"\n'
            "| summarize Messages = count() by SenderFromDomain, ThreatTypes, DeliveryAction\n"
            "| order by Messages desc"
        ),
    },
]


class DefenderService:
    def __init__(self) -> None:
        self.tenant_id = os.getenv("AZURE_TENANT_ID", "").strip()
        self.client_id = os.getenv("AZURE_CLIENT_ID", "").strip()
        self.client_secret = os.getenv("AZURE_CLIENT_SECRET", "").strip()
        self.auto_sync_min_risk = int(os.getenv("DEFENDER_AUTO_SYNC_MIN_RISK", "70"))

    def is_azure_configured(self) -> bool:
        return bool(self.tenant_id and self.client_id and self.client_secret)

    def _load_indicators(self) -> List[Dict[str, Any]]:
        if not STORE_PATH.exists():
            return []
        try:
            data = json.loads(STORE_PATH.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save_indicators(self, items: List[Dict[str, Any]]) -> None:
        STORE_PATH.parent.mkdir(parents=True, exist_ok=True)
        STORE_PATH.write_text(json.dumps(items[-200:], indent=2), encoding="utf-8")

    def extract_indicator(self, scan_dict: Dict[str, Any]) -> tuple[str, str]:
        target = str(scan_dict.get("target_preview") or "").strip()
        channel = str(scan_dict.get("channel") or "").lower()

        if channel == "ip":
            try:
                ipaddress.ip_address(target)
                return ("ip", target)
            except ValueError:
                pass

        if target.startswith(("http://", "https://")):
            parsed = urlparse(target)
            if parsed.hostname:
                return ("url", target)

        try:
            ipaddress.ip_address(target)
            return ("ip", target)
        except ValueError:
            pass

        return ("indicator", target or str(scan_dict.get("scan_id", "unknown")))

    async def _get_graph_token(self) -> str | None:
        if not self.is_azure_configured():
            return None
        token_url = f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                token_url,
                data={
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "scope": "https://graph.microsoft.com/.default",
                    "grant_type": "client_credentials",
                },
            )
            if resp.status_code == 200:
                return resp.json().get("access_token")
        return None

    async def sync_scan_indicator(
        self,
        scan_dict: Dict[str, Any],
        action: str = "alert",
        source_action: str = "manual_sync",
    ) -> Dict[str, Any]:
        indicator_type, indicator_value = self.extract_indicator(scan_dict)
        risk_score = int(scan_dict.get("risk_score", 0))
        resolved_action = "alert"

        graph_status = "ledger_alert_ti"
        graph_detail = (
            "Recorded in Defender TI indicator ledger and queued for Sentinel / Defender XDR alert correlation."
        )

        token = await self._get_graph_token()
        if token:
            scan_id_val = scan_dict.get("scan_id")
            scam_cat_val = scan_dict.get("scam_category", "Scam IOC")
            payload: Dict[str, Any] = {
                "@odata.type": "#microsoft.graph.security.indicator",
                "action": resolved_action,
                "confidence": min(100, max(10, risk_score)),
                "description": f"DIGITAL SCAM SHIELD ({scan_id_val}): {scam_cat_val}",
                "tags": ["DigitalScamShield", f"Risk-{risk_score}"],
                "targetProduct": "Microsoft Defender ATP",
                "threatType": "Phishing",
                "tlpLevel": "amber",
            }
            if indicator_type == "ip":
                payload["networkIPv4"] = indicator_value
            elif indicator_type == "url":
                payload["urlValue"] = indicator_value
            else:
                payload["domainName"] = indicator_value

            async with httpx.AsyncClient(timeout=10.0) as client:
                g_resp = await client.post(
                    "https://graph.microsoft.com/v1.0/security/threatIntelligence/indicators",
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    json=payload,
                )
                if g_resp.status_code in (200, 201):
                    graph_status = "synced_graph_ti"
                    graph_detail = "Published to Microsoft Graph Security threatIntelligence indicators."

        ind_seq = len(self._load_indicators()) + 1
        scan_id_str = scan_dict.get("scan_id", "SCAN")
        record = {
            "indicator_id": f"TI-{scan_id_str}-{ind_seq:03d}",
            "scan_id": scan_dict.get("scan_id"),
            "indicator_type": indicator_type,
            "indicator_value": indicator_value,
            "risk_score": risk_score,
            "risk_level": scan_dict.get("risk_level", "Unknown"),
            "action": resolved_action,
            "source_action": source_action,
            "status": graph_status,
            "detail": graph_detail,
            "synced_at_utc": datetime.now(timezone.utc).isoformat(),
        }

        items = self._load_indicators()
        items.insert(0, record)
        self._save_indicators(items)

        try:
            from app.services.sentinel_service import sentinel_service
            if sentinel_service.is_configured():
                await sentinel_service.ingest_scan_event(scan_dict, source_action="defender_alert_ti")
        except Exception:
            pass

        return record

    def get_status(self) -> Dict[str, Any]:
        items = self._load_indicators()
        return {
            "azure_app_configured": self.is_azure_configured(),
            "tenant_id": self.tenant_id or "Not configured",
            "auto_sync_min_risk": self.auto_sync_min_risk,
            "synced_count": len(items),
            "block_count": sum(1 for i in items if i.get("action") == "block"),
            "alert_count": sum(1 for i in items if i.get("action") != "block"),
            "indicators": items[:25],
            "hunting_queries": HUNTING_QUERIES,
        }


defender_service = DefenderService()
