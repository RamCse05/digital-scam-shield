import ipaddress
import os
import httpx
from fastapi import HTTPException


def _get_api_key() -> str:
    return os.getenv("ABUSEIPDB_API_KEY", "").strip()


def validate_public_ip(raw_ip: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        raise HTTPException(status_code=400, detail="Please enter a valid IPv4 or IPv6 address.")

    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast:
        raise HTTPException(
            status_code=400,
            detail=f"{ip_obj} is a private, reserved, or loopback IP and has no public threat reputation.",
        )
    return str(ip_obj)


async def perform_ip_lookup(raw_ip: str) -> dict:
    ip = validate_public_ip(raw_ip)
    api_key = _get_api_key()
    if not api_key:
        raise HTTPException(status_code=500, detail="ABUSEIPDB_API_KEY is not configured on the server.")

    abuse_data: dict = {}
    geo_data: dict = {}

    async with httpx.AsyncClient(timeout=8.0) as client:
        abuse_resp = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": "90", "verbose": ""},
            headers={"Key": api_key, "Accept": "application/json"},
        )
        if abuse_resp.status_code != 200:
            raise HTTPException(
                status_code=abuse_resp.status_code,
                detail=f"AbuseIPDB lookup failed ({abuse_resp.status_code}).",
            )
        abuse_data = abuse_resp.json().get("data", {})

        geo_resp = await client.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,countryCode,regionName,city,isp,org,as"},
        )
        if geo_resp.status_code == 200 and geo_resp.json().get("status") == "success":
            geo_data = geo_resp.json()

    score = int(abuse_data.get("abuseConfidenceScore", 0))
    verdict = "High Risk" if score >= 50 else ("Suspicious" if score >= 15 else "Clean")

    return {
        "ip": ip,
        "verdict": verdict,
        "abuseConfidenceScore": score,
        "totalReports": abuse_data.get("totalReports", 0),
        "distinctUsers": abuse_data.get("numDistinctUsers", 0),
        "city": geo_data.get("city") or "Unknown",
        "region": geo_data.get("regionName") or "Unknown",
        "country": geo_data.get("country") or abuse_data.get("countryName") or "Unknown",
        "countryCode": geo_data.get("countryCode") or abuse_data.get("countryCode") or "",
        "isp": abuse_data.get("isp") or geo_data.get("isp") or "Unknown",
        "asn": geo_data.get("as") or geo_data.get("org") or "Unknown",
        "domain": abuse_data.get("domain") or "N/A",
        "usageType": abuse_data.get("usageType") or "Unknown",
        "isTor": bool(abuse_data.get("isTor", False)),
        "isWhitelisted": bool(abuse_data.get("isWhitelisted", False)),
        "lastReportedAt": abuse_data.get("lastReportedAt"),
    }
