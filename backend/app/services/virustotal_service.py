import base64, hashlib, json, re
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

URL_RE = re.compile(r"https?://[^\s<>\"\x27]+", re.IGNORECASE)
DOM_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.IGNORECASE)

class VirusTotalError(Exception):
    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code

def extract_ioc_target(target_preview: str) -> Optional[Tuple[str, str]]:
    m = URL_RE.search(target_preview or "")
    if m:
        raw = m.group(0).rstrip(".,);]")
        u = urlparse(raw)
        if u.scheme in ("http", "https") and u.netloc:
            return ("url", raw)
    d = DOM_RE.search(target_preview or "")
    if d:
        return ("domain", d.group(0).lower())
    return None

def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")

def _vt_get(endpoint: str, api_key: str) -> Tuple[Optional[Dict[str, Any]], bool]:
    req = Request(endpoint, headers={"x-apikey": api_key, "Accept": "application/json", "User-Agent": "DIGITAL-SCAM-SHIELD/0.3.0"}, method="GET")
    try:
        with urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8")), True
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore") if exc.fp else ""
        if exc.code in (400, 404) or "InvalidArgumentError" in detail:
            return None, False
        if exc.code == 429:
            raise VirusTotalError("VirusTotal free-tier rate limit (4 req/min) hit. Wait 20s and retry.", 429) from exc
        if exc.code in (401, 403):
            raise VirusTotalError("VirusTotal API key rejected (401/403).", 502) from exc
        raise VirusTotalError(f"VirusTotal HTTP {exc.code}: {detail[:180] or exc.reason}", 502) from exc
    except URLError as exc:
        raise VirusTotalError(f"Network error contacting VirusTotal: {exc.reason}", 502) from exc
    except Exception as exc:
        raise VirusTotalError(f"Unexpected VirusTotal response error: {exc}", 502) from exc

def _query_virustotal(ioc_type: str, indicator: str, api_key: str) -> Dict[str, Any]:
    if ioc_type == "domain":
        gui_url = f"https://www.virustotal.com/gui/domain/{indicator}"
        body, ok = _vt_get(f"https://www.virustotal.com/api/v3/domains/{indicator}", api_key)
        attrs = ((body or {}).get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        if not ok or not stats:
            return {"found": False, "status_label": "Item not found", "ioc_type": "domain", "indicator": indicator, "gui_url": gui_url, "checked_at_utc": datetime.now(timezone.utc).isoformat()}
        return {"found": True, "status_label": "Found", "ioc_type": "domain", "indicator": indicator, "malicious": int(stats.get("malicious", 0)), "suspicious": int(stats.get("suspicious", 0)), "harmless": int(stats.get("harmless", 0)), "undetected": int(stats.get("undetected", 0)), "reputation": int(attrs.get("reputation", 0)), "gui_url": gui_url, "checked_at_utc": datetime.now(timezone.utc).isoformat()}
    url_id = _vt_url_id(indicator)
    gui_url = f"https://www.virustotal.com/gui/url/{url_id}/detection"
    body, ok = _vt_get(f"https://www.virustotal.com/api/v3/urls/{url_id}", api_key)
    attrs = ((body or {}).get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    if not ok or not stats:
        return {"found": False, "status_label": "Item not found", "ioc_type": "url", "indicator": indicator, "gui_url": gui_url, "checked_at_utc": datetime.now(timezone.utc).isoformat()}
    return {"found": True, "status_label": "Found", "ioc_type": "url", "indicator": indicator, "malicious": int(stats.get("malicious", 0)), "suspicious": int(stats.get("suspicious", 0)), "harmless": int(stats.get("harmless", 0)), "undetected": int(stats.get("undetected", 0)), "reputation": int(attrs.get("reputation", 0)), "gui_url": gui_url, "checked_at_utc": datetime.now(timezone.utc).isoformat()}

def enrich_indicator_with_vt(target_preview: str, api_key: Optional[str], cache_get_fn, cache_set_fn, ttl_seconds: int = 86400) -> Dict[str, Any]:
    if not api_key or not api_key.strip():
        raise VirusTotalError("VIRUSTOTAL_API_KEY is not configured in environment.", 503)
    extracted = extract_ioc_target(target_preview)
    if not extracted:
        raise VirusTotalError("No extractable URL or domain indicator found in this scan record.", 400)
    ioc_type, indicator = extracted
    h = hashlib.sha256((ioc_type + ":" + indicator).encode("utf-8")).hexdigest()
    cache_key = f"{ioc_type}:{h}"
    cached = cache_get_fn(cache_key)
    if cached and "found" in cached:
        return {**cached, "cache_hit": True}
    fresh = _query_virustotal(ioc_type, indicator, api_key.strip())
    cache_set_fn(cache_key, fresh, ttl_seconds=ttl_seconds)
    return {**fresh, "cache_hit": False}
