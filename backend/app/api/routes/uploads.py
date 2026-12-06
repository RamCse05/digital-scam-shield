import os
import uuid
import boto3
from fastapi import APIRouter, File, HTTPException, UploadFile

router = APIRouter()

ALLOWED_TYPES = {
    "image/png": "png",
    "image/jpeg": "jpg",
    "image/webp": "webp",
}
MAX_BYTES = 5 * 1024 * 1024


def _get_s3_client():
    region = os.getenv("S3_SCREENSHOT_REGION", "ap-south-1")
    return boto3.client("s3", region_name=region)


@router.post("/uploads/screenshot")
async def upload_screenshot(file: UploadFile = File(...)):
    bucket = os.getenv(
        "S3_SCREENSHOT_BUCKET",
        "digital-scam-shield-screenshots-ap-south-1",
    )
    if file.content_type not in ALLOWED_TYPES:
        raise HTTPException(
            status_code=415,
            detail="Unsupported image type (use PNG, JPG, or WEBP)",
        )

    data = await file.read()
    if not data or len(data) > MAX_BYTES:
        raise HTTPException(
            status_code=400,
            detail="File must be between 1 byte and 5 MB",
        )

    ext = ALLOWED_TYPES[file.content_type]
    key = f"screenshots/{uuid.uuid4()}.{ext}"

    s3 = _get_s3_client()
    s3.put_object(
        Bucket=bucket,
        Key=key,
        Body=data,
        ContentType=file.content_type,
    )
    return {"bucket": bucket, "s3_key": key, "size_bytes": len(data)}
