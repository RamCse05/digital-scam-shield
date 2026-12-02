import re
from typing import List, Tuple
from app.detection.models import DetectionSignal
from app.schemas.scan import ScanChannel

URL_EXTRACT_REGEX = re.compile(
    r"(?:hxxps?|https?)://[^\s<>'\"()]+|(?:www\.)[^\s<>'\"()]+",
    re.IGNORECASE,
)

# (rule_code, weight, category, indicator, detail, pattern)
TEXT_RULES: List[Tuple[str, int, str, str, str, re.Pattern[str]]] = [
    (
        "BANK_KYC_SUSPENSION",
        34,
        "Fake Banking / KYC Scam",
        "Account/KYC suspension or PAN/Aadhaar update threat",
        "Scammers fabricate urgent KYC, PAN, or account-block deadlines to panic victims into submitting banking credentials.",
        re.compile(
            r"\b(kyc|pan\s*card|aadhaar|account\s*(will\s*be\s*)?(blocked|suspended|frozen|deactivated)|net\s*banking|yono|debit\s*card\s*blocked)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "UPI_PAYMENT_COLLECT_LURE",
        32,
        "Banking / UPI Payment Scam",
        "UPI PIN, QR scan-to-receive, or refund approval lure",
        "Receiving money via UPI never requires entering your UPI PIN or scanning a QR code.",
        re.compile(
            r"\b(upi\s*pin|scan\s*(the\s*)?qr\s*(code\s*)?(to\s*)?(receive|get|claim)|collect\s*request|cashback\s*credited|refund\s*approved)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "OTP_CREDENTIAL_HARVEST",
        38,
        "Credential & OTP Harvesting",
        "Requests sensitive OTP, CVV, PIN, or password disclosure",
        "No legitimate bank, courier, or support agent will ever ask you to share an OTP, CVV, or password.",
        re.compile(
            r"\b(share\s*(your\s*)?otp|enter\s*(your\s*)?otp|cvv|atm\s*pin|mpin|password|verification\s*code)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "URGENCY_PRESSURE",
        18,
        "Social Engineering / Urgency Lure",
        "Artificial countdown or immediate-action pressure",
        "High-pressure phrases ('within 24 hours', 'immediately', 'final warning') are used to prevent victims from verifying claims.",
        re.compile(
            r"\b(urgent|immediately|within\s*(2|12|24)\s*hours|today\s*only|final\s*(notice|warning)|act\s*now|expires\s*today)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "JOB_TASK_SCAM",
        34,
        "Job / Prepaid Task Scam",
        "Unrealistic daily income, part-time liking/review task, or registration fee lure",
        "Fraudulent job offers promise high daily payouts for simple online tasks and later demand upfront deposits.",
        re.compile(
            r"\b(work\s*from\s*home|part[\s-]*time\s*job|earn\s*(rs\.?|₹|\$)?\s*\d{3,6}\s*(per\s*day|daily)|like\s*(youtube\s*)?videos|telegram\s*(task|hr|mentor)|registration\s*fee)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "DELIVERY_CUSTOMS_SCAM",
        32,
        "Delivery / Customs Fee Scam",
        "Held parcel, incomplete address, or small re-delivery/customs fee request",
        "Courier impersonators claim a package is held at a warehouse or customs and ask for a small fee to harvest card details.",
        re.compile(
            r"\b(parcel\s*(is\s*)?(held|on\s*hold|returned)|customs\s*(duty|clearance|fee)|re-?delivery\s*(fee|charge)|incomplete\s*address|india\s*post|warehouse\s*delivery)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "LOTTERY_PRIZE_IMPERSONATION",
        30,
        "Advance-Fee / Prize Scam",
        "Unsolicited lottery, lucky draw, or government grant claim",
        "Unexpected prize notifications demanding processing taxes or verification fees are classic advance-fee frauds.",
        re.compile(
            r"\b(congratulations[,!]?\s*you\s*(have\s*)?won|lucky\s*draw|lottery\s*winner|claim\s*your\s*prize|processing\s*fee)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "DIGITAL_ARREST_IMPERSONATION",
        42,
        "Law Enforcement / Digital Arrest Extortion",
        "Impersonation of police, CBI, TRAI, or customs threatening arrest/disconnection",
        "Authorities do not conduct 'digital arrests' over video calls or demand immediate wire/UPI transfers to clear a case.",
        re.compile(
            r"\b(digital\s*arrest|trai|cbi|narcotics|cyber\s*cell|sim\s*(will\s*be\s*)?(blocked|disconnected)|arrest\s*warrant)\b",
            re.IGNORECASE,
        ),
    ),
]

EMAIL_SPECIFIC_RULES: List[Tuple[str, int, str, str, str, re.Pattern[str]]] = [
    (
        "EMAIL_EXECUTABLE_OR_ARCHIVE_ATTACHMENT",
        30,
        "Malicious Email Attachment Lure",
        "References risky attachment format (.exe, .scr, .html, .iso, .zip)",
        "Phishing emails frequently deliver credential-harvesting forms inside HTML attachments or malware inside archives.",
        re.compile(
            r"\b[\w-]+\.(exe|scr|bat|js|vbs|iso|img|html|htm|zip|rar)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EMAIL_GENERIC_GREETING_SECURITY_ALERT",
        16,
        "Email Phishing / Account Spoofing",
        "Generic greeting ('Dear Customer/User') paired with security alert",
        "Targeted account notices from real institutions normally address you by name rather than generic placeholders.",
        re.compile(
            r"\b(dear\s*(valued\s*)?(customer|user|client|member)|unusual\s*sign-?in\s*activity|mailbox\s*(is\s*)?full)\b",
            re.IGNORECASE,
        ),
    ),
]


def extract_urls_from_text(text: str) -> List[str]:
    matches = URL_EXTRACT_REGEX.findall(text)
    cleaned: List[str] = []
    for item in matches:
        stripped = item.rstrip(".,;:!?)]}\"'")
        if stripped and stripped not in cleaned:
            cleaned.append(stripped)
    return cleaned


def analyze_text_content(content: str, channel: ScanChannel) -> List[DetectionSignal]:
    signals: List[DetectionSignal] = []

    for code, weight, category, indicator, detail, pattern in TEXT_RULES:
        if pattern.search(content):
            signals.append(
                DetectionSignal(
                    code=code,
                    weight=weight,
                    category=category,
                    indicator=indicator,
                    detail=detail,
                )
            )

    if channel == "email":
        for code, weight, category, indicator, detail, pattern in EMAIL_SPECIFIC_RULES:
            if pattern.search(content):
                signals.append(
                    DetectionSignal(
                        code=code,
                        weight=weight,
                        category=category,
                        indicator=indicator,
                        detail=detail,
                    )
                )

    return signals
