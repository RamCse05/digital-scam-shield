from collections import Counter
from datetime import datetime, timezone
from typing import List
from uuid import uuid4
from app.detection.models import DetectionReport, DetectionSignal
from app.detection.text_analyzer import analyze_text_content, extract_urls_from_text
from app.detection.url_analyzer import analyze_url
from app.schemas.scan import RiskLevel, ScanAnalyzeRequest, ScanResult


def _classify_score(score: int) -> RiskLevel:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High Risk"
    if score >= 25:
        return "Suspicious"
    return "Safe"


def _select_primary_category(signals: List[DetectionSignal]) -> str:
    if not signals:
        return "No Known Scam Indicators Detected"

    weighted_votes: Counter[str] = Counter()
    for sig in signals:
        weighted_votes[sig.category] += sig.weight

    return weighted_votes.most_common(1)[0][0]


def _build_recommendations(risk_level: RiskLevel, category: str) -> List[str]:
    base_actions = [
        "Never share OTPs, UPI PINs, CVV numbers, or passwords with anyone.",
    ]

    if risk_level in ("High Risk", "Critical"):
        actions = [
            "Do NOT click any links, scan QR codes, or reply to this sender.",
            "Verify the claim independently using the official app, bank helpline, or website bookmark.",
        ]
        if "Banking" in category or "UPI" in category or "Credential" in category:
            actions.append(
                "If you already entered details or approved a transaction, freeze your card/account immediately and report it on cybercrime.gov.in (1930 in India)."
            )
        else:
            actions.append(
                "Block and report the sender inside WhatsApp, SMS, or your email client."
            )
        return actions + base_actions

    if risk_level == "Suspicious":
        return [
            "Treat this content with caution until verified through an official channel.",
            "Inspect the full sender email address or domain name carefully before acting.",
        ] + base_actions

    return [
        "No strong scam signatures were triggered, but always verify unexpected payment or login requests.",
    ] + base_actions


def _build_explanation(risk_level: RiskLevel, score: int, category: str, signals: List[DetectionSignal]) -> str:
    if not signals:
        return (
            "Passive structural and heuristic analysis found no high-risk phishing URLs, "
            "brand impersonation patterns, or social-engineering lures in this submission."
        )

    top_details = " ".join(sig.detail for sig in signals[:3])
    return (
        f"Classified as {risk_level} ({score}/100) under '{category}' based on "
        f"{len(signals)} detected risk signal(s). {top_details}"
    )


def evaluate_content(channel: str, content: str) -> DetectionReport:
    signals: List[DetectionSignal] = []

    if channel == "url":
        signals.extend(analyze_url(content))
        # Also inspect URL text for social-engineering tokens if present
        signals.extend(analyze_text_content(content, "url"))
    else:
        signals.extend(analyze_text_content(content, channel))  # type: ignore[arg-type]
        embedded_urls = extract_urls_from_text(content)
        for url in embedded_urls[:5]:
            url_signals = analyze_url(url)
            for sig in url_signals:
                sig.indicator = f"[Embedded Link] {sig.indicator}"
                signals.append(sig)

    # Deduplicate signals by code while preserving order
    unique_signals: List[DetectionSignal] = []
    seen_codes: set[str] = set()
    for sig in sorted(signals, key=lambda s: s.weight, reverse=True):
        if sig.code not in seen_codes:
            seen_codes.add(sig.code)
            unique_signals.append(sig)

    raw_score = sum(sig.weight for sig in unique_signals)
    # Multi-signal synergy bonus when 3+ distinct threat indicators co-occur
    if len(unique_signals) >= 3:
        raw_score += 10

    bounded_score = max(0, min(100, raw_score))
    risk_level = _classify_score(bounded_score)
    category = _select_primary_category(unique_signals)
    indicators = [sig.indicator for sig in unique_signals] or [
        "No suspicious URL structures, brand spoofing, or scam keywords detected",
    ]
    explanation = _build_explanation(risk_level, bounded_score, category, unique_signals)
    recommendations = _build_recommendations(risk_level, category)

    return DetectionReport(
        risk_score=bounded_score,
        risk_level=risk_level,
        scam_category=category,
        indicators=indicators,
        explanation=explanation,
        recommendations=recommendations,
        signals=unique_signals,
    )


def analyze_scan_request(payload: ScanAnalyzeRequest) -> ScanResult:
    report = evaluate_content(payload.channel, payload.content)
    single_line = " ".join(payload.content.split())
    preview = single_line if len(single_line) <= 90 else f"{single_line[:87]}..."

    return ScanResult(
        scan_id=f"SCN-{uuid4().hex[:8].upper()}",
        channel=payload.channel,
        target_preview=preview,
        risk_score=report.risk_score,
        risk_level=report.risk_level,
        scam_category=report.scam_category,
        indicators=report.indicators,
        explanation=report.explanation,
        recommendations=report.recommendations,
        engine_stage="module-6-detection-engine-v1",
        created_at_utc=datetime.now(timezone.utc),
    )
