"""RailGuard API: validated scan uploads and a tamper-evident evidence ledger."""

from __future__ import annotations

import hashlib
import os
import tempfile
import warnings
from contextlib import asynccontextmanager
from io import BytesIO
from pathlib import Path
from typing import AsyncIterator

import blockchain
import detector
import uvicorn
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from PIL import Image, UnidentifiedImageError


MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_IMAGE_PIXELS = 36_000_000
SUPPORTED_FORMATS = {"JPEG": ".jpg", "PNG": ".png", "WEBP": ".webp"}
CORS_ORIGINS = [
    origin.strip()
    for origin in os.environ.get(
        "RAILGUARD_CORS_ORIGINS",
        "http://127.0.0.1:8080,http://localhost:8080",
    ).split(",")
    if origin.strip()
]


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    blockchain.init_db()
    yield


app = FastAPI(
    title="RailGuard API",
    description="Railway scan demo with a SHA-256 linked evidence ledger.",
    version="1.0.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.get("/health")
def health() -> dict[str, object]:
    model_info = detector.get_model_info()
    return {
        "status": "ok",
        "using_real_model": model_info["using_real_model"],
        "mode": model_info["mode"],
        "note": (
            "A YOLO model is active. Results depend on its training labels."
            if model_info["using_real_model"]
            else "Demo mode is active; uploaded image pixels are not analyzed."
        ),
    }


@app.post("/scan")
async def scan(
    file: UploadFile = File(...),
    officer_id: str = Form("RPF001", min_length=1, max_length=64),
    location: str = Form("Platform 1 - New Delhi", min_length=1, max_length=180),
) -> dict[str, object]:
    officer_id = officer_id.strip()
    location = location.strip()
    if not officer_id or not location:
        raise HTTPException(status_code=422, detail="Officer ID and location cannot be blank.")

    image_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if not image_bytes:
        raise HTTPException(status_code=400, detail="The uploaded image is empty.")
    if len(image_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Image is too large. Maximum size is 20 MB.")

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(BytesIO(image_bytes)) as image:
                image_format = image.format
                width, height = image.size
                if image_format not in SUPPORTED_FORMATS:
                    raise HTTPException(
                        status_code=415,
                        detail="Use a JPEG, PNG, or WebP image.",
                    )
                if width < 1 or height < 1 or width * height > MAX_IMAGE_PIXELS:
                    raise HTTPException(
                        status_code=413,
                        detail="Image dimensions are too large to scan safely.",
                    )
                image.verify()
    except HTTPException:
        raise
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError, Image.DecompressionBombWarning) as error:
        raise HTTPException(status_code=400, detail="The uploaded file is not a valid supported image.") from error

    image_sha256 = hashlib.sha256(image_bytes).hexdigest()
    extension = SUPPORTED_FORMATS[image_format]
    with tempfile.TemporaryDirectory(prefix="railguard-scan-") as temp_dir:
        image_path = Path(temp_dir) / f"scan{extension}"
        image_path.write_bytes(image_bytes)
        result = detector.predict(str(image_path), content_sha256=image_sha256)

    logged_block = None
    if result["flagged"]:
        logged_block = blockchain.add_block(
            officer_id=officer_id,
            location=location,
            item=str(result["item"]),
            confidence=float(result["confidence"]),
            image_sha256=image_sha256,
        )

    return {
        "result": result,
        "logged_to_chain": logged_block is not None,
        "block": logged_block,
        "image_sha256": image_sha256,
    }


@app.get("/chain")
def chain() -> list[dict[str, object]]:
    return blockchain.get_chain()


@app.get("/verify")
def verify() -> dict[str, object]:
    return blockchain.verify_chain()


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=os.environ.get("RAILGUARD_HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8000")),
        reload=False,
    )
