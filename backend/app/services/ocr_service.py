import io
import os
import tempfile
from pathlib import Path
from typing import Tuple
from PIL import Image, ImageOps, UnidentifiedImageError
import pytesseract

MAX_SCREENSHOT_BYTES = 10 * 1024 * 1024  # 5 MB
MAX_IMAGE_DIMENSION = 4096
MAX_IMAGE_PIXELS = 12_000_000
OCR_TIMEOUT_SECONDS = 15

ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_FORMATS = {"PNG", "JPEG", "WEBP"}


class ScreenshotValidationError(ValueError):
    """Raised when an uploaded file fails security or format validation."""


class OcrExtractionError(RuntimeError):
    """Raised when OCR fails or produces no usable text."""


def _validate_and_preprocess_image(raw_bytes: bytes, filename: str | None) -> Image.Image:
    if not raw_bytes:
        raise ScreenshotValidationError("Uploaded screenshot file is empty.")

    if len(raw_bytes) > MAX_SCREENSHOT_BYTES:
        raise ScreenshotValidationError(
            f"Screenshot exceeds maximum allowed size of {MAX_SCREENSHOT_BYTES // (1024 * 1024)} MB."
        )

    ext = Path(filename or "").suffix.lower()
    if ext and ext not in ALLOWED_EXTENSIONS:
        raise ScreenshotValidationError(
            f"Unsupported file extension '{ext}'. Allowed formats: PNG, JPG, JPEG, WEBP."
        )

    # Guard against Pillow decompression bombs before opening full image
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

    try:
        with Image.open(io.BytesIO(raw_bytes)) as probe:
            img_format = (probe.format or "").upper()
            if img_format not in ALLOWED_FORMATS:
                raise ScreenshotValidationError(
                    f"Unsupported image format '{img_format or 'unknown'}'. Only PNG, JPEG, and WEBP are allowed."
                )
            width, height = probe.size
            if width < 10 or height < 10:
                raise ScreenshotValidationError("Image dimensions are too small to contain readable text.")
            if width > MAX_IMAGE_DIMENSION or height > MAX_IMAGE_DIMENSION:
                raise ScreenshotValidationError(
                    f"Image dimensions ({width}x{height}) exceed maximum allowed {MAX_IMAGE_DIMENSION}px."
                )
            probe.verify()

        # Re-open cleanly after verify() for actual processing
        with Image.open(io.BytesIO(raw_bytes)) as img:
            normalized = ImageOps.exif_transpose(img).convert("RGB")
            # Slight grayscale & contrast normalization helps OCR on UI screenshots
            gray = ImageOps.grayscale(normalized)
            return ImageOps.autocontrast(gray)
    except ScreenshotValidationError:
        raise
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ScreenshotValidationError("Invalid or corrupted image file.") from exc


def extract_text_from_screenshot(raw_bytes: bytes, filename: str | None = None) -> Tuple[str, str]:
    """
    Validate screenshot bytes, run Tesseract OCR via a temporary file with cleanup,
    and return (extracted_text, preview_text).
    """
    processed_img = _validate_and_preprocess_image(raw_bytes, filename)

    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp_file:
            tmp_path = tmp_file.name
            processed_img.save(tmp_path, format="PNG")

        raw_text = pytesseract.image_to_string(
            tmp_path,
            lang="eng",
            config="--psm 6",
            timeout=OCR_TIMEOUT_SECONDS,
        )
    except RuntimeError as exc:
        # pytesseract raises RuntimeError on timeout or tesseract execution failure
        raise OcrExtractionError(f"OCR processing failed: {exc}") from exc
    finally:
        processed_img.close()
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    cleaned_lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
    extracted_text = "\n".join(cleaned_lines).strip()

    if len(extracted_text) < 3:
        raise OcrExtractionError(
            "No readable text could be extracted from the screenshot. Try a clearer, higher-contrast image."
        )

    single_line = " ".join(extracted_text.split())
    preview = single_line if len(single_line) <= 140 else f"{single_line[:137]}..."
    return extracted_text, preview
