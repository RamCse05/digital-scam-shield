import hashlib, json, re
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

URL_RE = re.compile(r"https?://[^\s<>\"\x27]+", re.IGNORECASE)

class SandboxError(Exception):
    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code

def extract_sandbox_url(target_preview: str) -> Optional[str]:
    raw = (target_preview or "").strip()
    m = URL_RE.search(raw)
    candidate = m.group(0).rstrip(".,);]") if m else (raw.split()[0].rstrip(".,);]") if raw else "")
    if not candidate:
        return None
    if not candidate.lower().startswith(("http://", "https://")):
        candidate = "https://" + candidate
    p = urlparse(candidate)
    if p.scheme in ("http", "https") and p.netloc:
        return candidate
    return None

def detonate_url_in_sandbox(target_preview: str, api_key: Optional[str], cache_get_fn, cache_set_fn, ttl_seconds: int = 86400) -> Dict[str, Any]:
    url = extract_sandbox_url(target_preview)
    if not url:
        raise SandboxError("No URL or domain found in this scan record for sandbox lookup.", 400)
    host = (urlparse(url).hostname or "").lower()
    h = hashlib.sha256(url.encode("utf-8")).hexdigest()
    cache_key = f"url:{h}"
    cached = cache_get_fn(cache_key)
    if cached and "found" in cached:
        return {**cached, "cache_hit": True}
    q = quote(f"page.domain:{host}")
    req = Request(f"https://urlscan.io/api/v1/search/?q={q}&size=1", headers={"Accept": "application/json", "User-Agent": "DIGITAL-SCAM-SHIELD/0.3.0"}, method="GET")
    try:
        with urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        if exc.code == 429:
            raise SandboxError("urlscan.io rate limit reached. Wait a moment and retry.", 429) from exc
        raise SandboxError(f"urlscan.io HTTP {exc.code}: {exc.reason}", 502) from exc
    except URLError as exc:
        raise SandboxError(f"Network error contacting urlscan.io: {exc.reason}", 502) from exc
    results = data.get("results") or []
    if not results:
        out = {"found": False, "status_label": "Item not found", "provider": "urlscan.io", "submitted_url": url, "detonated_at_utc": datetime.now(timezone.utc).isoformat()}
        cache_set_fn(cache_key, out, ttl_seconds=ttl_seconds)
        return {**out, "cache_hit": False}
    top = results[0]
    task = top.get("task") or {}
    page = top.get("page") or {}
    verdicts = (top.get("verdicts") or {}).get("overall") or {}
    uuid = task.get("uuid") or top.get("_id") or ""
    out = {
        "found": True,
        "provider": "urlscan.io",
        "uuid": uuid,
        "submitted_url": url,
        "final_url": page.get("url") or url,
        "domain": page.get("domain") or host,
        "ip": page.get("ip") or "",
        "country": page.get("country") or "",
        "malicious": bool(verdicts.get("malicious", False)),
        "verdict_score": int(verdicts.get("score", 0)),
        "screenshot_url": top.get("screenshot") or (f"https://urlscan.io/screenshots/{uuid}.png" if uuid else ""),
        "report_url": top.get("result") or (f"https://urlscan.io/result/{uuid}/" if uuid else ""),
        "detonated_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    cache_set_fn(cache_key, out, ttl_seconds=ttl_seconds)
    return {**out, "cache_hit": False}
