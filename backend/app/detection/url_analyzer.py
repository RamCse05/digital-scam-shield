import ipaddress
import re
from typing import List
from urllib.parse import unquote, urlparse
from app.detection.models import DetectionSignal

SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "link",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "vip",
    "work",
    "buzz",
    "loan",
    "rest",
    "icu",
    "shop",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
}

PROTECTED_BRANDS = {
    "sbi": {"onlinesbi.sbi", "sbi.co.in"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "pnb": {"pnbindia.in"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "gpay": {"pay.google.com", "google.com"},
    "npci": {"npci.org.in"},
    "upi": {"npci.org.in"},
    "epfo": {"epfindia.gov.in"},
    "incometax": {"incometax.gov.in"},
    "uidai": {"uidai.gov.in"},
    "aadhaar": {"uidai.gov.in"},
    "indiapost": {"indiapost.gov.in"},
    "delhivery": {"delhivery.com"},
    "bluedart": {"bluedart.com"},
    "amazon": {"amazon.in", "amazon.com"},
    "flipkart": {"flipkart.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "paypal": {"paypal.com"},
}

PHISHING_PATH_TOKENS = (
    "kyc",
    "verify",
    "verification",
    "update-pan",
    "pan-update",
    "unlock",
    "suspend",
    "suspended",
    "login",
    "signin",
    "refund",
    "reward",
    "claim",
    "customs",
    "redelivery",
    "wallet",
    "otp",
)


def _normalize_url_candidate(raw_url: str) -> str:
    cleaned = raw_url.strip()
    # Refang common defanged notation like hxxp:// or [.]
    cleaned = re.sub(r"^hxxps?://", lambda m: "https://" if "s" in m.group(0).lower() else "http://", cleaned, flags=re.I)
    cleaned = cleaned.replace("[.]", ".")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = f"http://{cleaned}"
    return cleaned


def _matches_official_domain(hostname: str, official_domains: set[str]) -> bool:
    for domain in official_domains:
        if hostname == domain or hostname.endswith(f".{domain}"):
            return True
    return False


def analyze_url(raw_url: str) -> List[DetectionSignal]:
    signals: List[DetectionSignal] = []
    candidate = _normalize_url_candidate(raw_url)
    parsed = urlparse(candidate)

    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower().strip(".")
    full_lower = unquote(candidate).lower()

    if not hostname:
        signals.append(
            DetectionSignal(
                code="URL_MALFORMED",
                weight=30,
                category="Suspicious Link / Phishing",
                indicator="Malformed or obscured URL structure",
                detail="The submitted link does not contain a standard resolvable domain name.",
            )
        )
        return signals

    # 1. Non-standard / dangerous URI schemes
    if scheme not in ("http", "https"):
        signals.append(
            DetectionSignal(
                code="URL_UNUSUAL_SCHEME",
                weight=45,
                category="Malicious Link / Script Injection",
                indicator=f"Unusual URI scheme detected ({scheme}:)",
                detail="Links using non-web schemes can trigger local handlers or script execution.",
            )
        )
    elif scheme == "http":
        signals.append(
            DetectionSignal(
                code="URL_INSECURE_HTTP",
                weight=15,
                category="Suspicious Link / Phishing",
                indicator="Unencrypted HTTP connection (no TLS/HTTPS)",
                detail="Legitimate banking, payment, and government portals enforce HTTPS.",
            )
        )

    # 2. Userinfo '@' obfuscation
    if "@" in (parsed.netloc or ""):
        signals.append(
            DetectionSignal(
                code="URL_AT_USERINFO",
                weight=35,
                category="Phishing / URL Obfuscation",
                indicator="URL contains '@' credential/redirect obfuscation",
                detail="Browsers ignore text before '@' in the authority section, masking the true destination host.",
            )
        )

    # 3. IP-address host & SSRF / internal network target detection
    is_ip_host = False
    try:
        ip_obj = ipaddress.ip_address(hostname)
        is_ip_host = True
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or hostname == "169.254.169.254"
        ):
            signals.append(
                DetectionSignal(
                    code="URL_INTERNAL_OR_METADATA_IP",
                    weight=55,
                    category="Suspicious Internal / SSRF Target",
                    indicator=f"Link targets internal, loopback, or cloud-metadata IP ({hostname})",
                    detail="Direct internal or link-local IP addresses are never valid for public consumer services.",
                )
            )
        else:
            signals.append(
                DetectionSignal(
                    code="URL_RAW_PUBLIC_IP",
                    weight=35,
                    category="Phishing / Unverified Infrastructure",
                    indicator=f"Direct public IP address used instead of domain ({hostname})",
                    detail="Scam campaigns frequently host disposable phishing pages on raw IP addresses.",
                )
            )
    except ValueError:
        if hostname in ("localhost", "localhost.localdomain") or hostname.endswith(".local"):
            signals.append(
                DetectionSignal(
                    code="URL_LOCALHOST_TARGET",
                    weight=50,
                    category="Suspicious Internal / SSRF Target",
                    indicator=f"Link points to local host target ({hostname})",
                    detail="Localhost addresses cannot be legitimate external websites.",
                )
            )

    # 4. Punycode / IDN homograph indicator
    if "xn--" in hostname:
        signals.append(
            DetectionSignal(
                code="URL_PUNYCODE_IDN",
                weight=30,
                category="Brand Impersonation / Homograph Phishing",
                indicator="Internationalized punycode domain (xn--) detected",
                detail="Punycode domains are commonly used in homograph attacks to visually mimic trusted brands.",
            )
        )

    # 5. URL shortener masking destination
    if hostname in URL_SHORTENERS:
        signals.append(
            DetectionSignal(
                code="URL_SHORTENER",
                weight=22,
                category="Obfuscated Link / Phishing",
                indicator=f"URL shortener service ({hostname}) hides final destination",
                detail="Attackers use link shorteners in SMS and WhatsApp messages to bypass domain scrutiny.",
            )
        )

    # 6. TLD & subdomain depth checks (for non-IP domains)
    if not is_ip_host and "." in hostname:
        parts = hostname.split(".")
        tld = parts[-1]
        if tld in SUSPICIOUS_TLDS:
            signals.append(
                DetectionSignal(
                    code="URL_HIGH_RISK_TLD",
                    weight=20,
                    category="Suspicious Link / Phishing",
                    indicator=f"High-abuse top-level domain (.{tld})",
                    detail=f"Low-cost .{tld} domains are disproportionately used in disposable phishing kits.",
                )
            )
        if len(parts) >= 4:
            signals.append(
                DetectionSignal(
                    code="URL_EXCESSIVE_SUBDOMAINS",
                    weight=18,
                    category="Phishing / Domain Spoofing",
                    indicator=f"Deep subdomain nesting ({len(parts)} domain levels)",
                    detail="Multiple subdomains are often used to place a trusted brand name on the left of an unrelated domain.",
                )
            )

    # 7. Brand impersonation outside official domains
    for brand, official_domains in PROTECTED_BRANDS.items():
        if re.search(rf"(^|[-.]){re.escape(brand)}([-.]|$)", hostname):
            if not _matches_official_domain(hostname, official_domains):
                signals.append(
                    DetectionSignal(
                        code=f"URL_BRAND_IMPERSONATION_{brand.upper()}",
                        weight=42,
                        category="Fake Banking / Brand Impersonation Phishing",
                        indicator=f"Impersonates '{brand.upper()}' on unofficial domain '{hostname}'",
                        detail=f"Official {brand.upper()} services operate on {', '.join(sorted(official_domains))}, not '{hostname}'.",
                    )
                )
                break

    # 8. Phishing lures in URL path or query
    matched_tokens = [tok for tok in PHISHING_PATH_TOKENS if tok in full_lower]
    if matched_tokens:
        sample = ", ".join(matched_tokens[:4])
        signals.append(
            DetectionSignal(
                code="URL_PHISHING_PATH_KEYWORDS",
                weight=20,
                category="Credential / KYC Phishing",
                indicator=f"Sensitive action keywords in URL path ({sample})",
                detail="URLs containing account verification, KYC, or refund lures frequently lead to credential harvesting forms.",
            )
        )

    # 9. Unusual non-standard web port
    if parsed.port and parsed.port not in (80, 443):
        signals.append(
            DetectionSignal(
                code="URL_NON_STANDARD_PORT",
                weight=20,
                category="Suspicious Infrastructure",
                indicator=f"Non-standard web port (:{parsed.port})",
                detail="Legitimate consumer portals rarely ask users to visit custom high port numbers.",
            )
        )

    return signals
