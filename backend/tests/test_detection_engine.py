from app.detection.engine import evaluate_content


def test_safe_message_scores_low() -> None:
    report = evaluate_content(
        "message",
        "Hi team, our weekly cloud architecture sync is moved to 4 PM tomorrow.",
    )
    assert report.risk_score < 25
    assert report.risk_level == "Safe"


def test_upi_kyc_sms_with_embedded_link_is_critical() -> None:
    report = evaluate_content(
        "message",
        "URGENT: Your HDFC Bank account will be suspended within 24 hours. "
        "Update KYC and share OTP immediately at http://hdfc-kyc-help.click/login",
    )
    assert report.risk_score >= 75
    assert report.risk_level == "Critical"
    assert any("HDFC" in ind for ind in report.indicators)


def test_ssrf_metadata_ip_url_detected_passively() -> None:
    report = evaluate_content("url", "http://169.254.169.254/latest/meta-data/")
    assert report.risk_score >= 70
    assert report.risk_level in ("High Risk", "Critical")
    assert any("169.254.169.254" in ind for ind in report.indicators)


def test_delivery_scam_detection() -> None:
    report = evaluate_content(
        "message",
        "India Post: Your parcel is held at warehouse due to incomplete address. "
        "Pay re-delivery fee today at https://bit.ly/parcel-fee-check",
    )
    assert report.risk_score >= 50
    assert report.risk_level in ("High Risk", "Critical")
    assert "Delivery" in report.scam_category


def test_email_attachment_lure_detection() -> None:
    report = evaluate_content(
        "email",
        "Dear Customer, unusual sign-in activity detected. Open invoice_details.html to verify password.",
    )
    assert report.risk_score >= 50
    assert report.risk_level in ("High Risk", "Critical")
