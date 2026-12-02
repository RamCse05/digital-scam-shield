import io
from pathlib import Path
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw
from app.api.routes.scans import get_repository
from app.db.database import ScanRepository
from app.main import app


def _make_text_png(text: str) -> bytes:
    img = Image.new("RGB", (900, 220), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.text((24, 60), text, fill=(0, 0, 0))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_screenshot_ocr_and_scam_evaluation(tmp_path: Path) -> None:
    test_db = tmp_path / "test_ocr.db"
    app.dependency_overrides[get_repository] = lambda: ScanRepository(str(test_db))

    try:
        client = TestClient(app)
        png_bytes = _make_text_png(
            "URGENT: SBI KYC suspended today. Share OTP at http://sbi-kyc-alert.xyz/verify"
        )

        res = client.post(
            "/api/v1/scans/analyze-screenshot",
            files={"file": ("scam_chat.png", png_bytes, "image/png")},
        )
        assert res.status_code == 201
        data = res.json()
        assert data["channel"] == "screenshot"
        assert data["engine_stage"] == "module-7-ocr-detection-v1"
        assert data["extracted_text_preview"]
        assert data["risk_score"] >= 50
        assert data["risk_level"] in ("High Risk", "Critical")
    finally:
        app.dependency_overrides.clear()


def test_reject_non_image_file_upload(tmp_path: Path) -> None:
    test_db = tmp_path / "test_ocr_bad.db"
    app.dependency_overrides[get_repository] = lambda: ScanRepository(str(test_db))

    try:
        client = TestClient(app)
        res = client.post(
            "/api/v1/scans/analyze-screenshot",
            files={"file": ("payload.png", b"not-a-real-png-binary", "image/png")},
        )
        assert res.status_code == 400
    finally:
        app.dependency_overrides.clear()
