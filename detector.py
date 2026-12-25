"""YOLO wrapper with a deterministic, explicitly labeled demo fallback."""

from __future__ import annotations

import hashlib
import os
import random
from pathlib import Path
from typing import Any


MODEL_PATH = Path(os.environ.get("RAILGUARD_MODEL_PATH", Path(__file__).with_name("model.pt")))
_model: Any = None
_model_load_error: str | None = None

try:
    if MODEL_PATH.is_file():
        from ultralytics import YOLO

        _model = YOLO(str(MODEL_PATH))
except Exception as error:  # Keep the API usable when optional model setup is incomplete.
    _model_load_error = str(error)
    print(f"[detector] Could not load model; demo mode is active: {error}")


THREAT_CLASSES = ("explosive_shaped_object", "firearm", "knife")


def _mock_predict(content_sha256: str) -> dict[str, Any]:
    """Return a repeatable demo result for identical image bytes.

    This does not inspect image pixels and must not be treated as a real detector.
    """
    seed = int(content_sha256[:16], 16)
    rng = random.Random(seed)
    flagged = seed / float(0xFFFFFFFFFFFFFFFF) < 0.30
    if flagged:
        return {
            "flagged": True,
            "item": rng.choice(THREAT_CLASSES),
            "confidence": round(rng.uniform(0.72, 0.96), 2),
            "bbox": None,
            "mode": "mock",
            "note": "Simulated demo result; image pixels were not analyzed.",
        }
    return {
        "flagged": False,
        "item": "clear",
        "confidence": round(rng.uniform(0.85, 0.99), 2),
        "bbox": None,
        "mode": "mock",
        "note": "Simulated demo result; image pixels were not analyzed.",
    }


def _real_predict(image_path: str) -> dict[str, Any]:
    results = _model.predict(image_path, verbose=False)
    detections = []
    if results:
        result = results[0]
        for box in result.boxes:
            class_id = int(box.cls[0])
            names = _model.names
            label = names.get(class_id, str(class_id)) if isinstance(names, dict) else names[class_id]
            detections.append(
                {
                    "item": label,
                    "confidence": round(float(box.conf[0]), 3),
                    "bbox": [round(float(value), 1) for value in box.xyxy[0].tolist()],
                }
            )

    best = max(detections, key=lambda detection: detection["confidence"], default=None)
    return {
        "flagged": best is not None,
        "item": best["item"] if best else "clear",
        "confidence": best["confidence"] if best else 0.99,
        "bbox": best["bbox"] if best else None,
        "detections": detections,
        "mode": "model",
        "note": "YOLO model inference completed.",
    }


def predict(image_path: str, content_sha256: str | None = None) -> dict[str, Any]:
    if _model is not None:
        return _real_predict(image_path)

    digest = content_sha256
    if digest is None:
        digest = hashlib.sha256(Path(image_path).read_bytes()).hexdigest()
    return _mock_predict(digest)


def get_model_info() -> dict[str, Any]:
    return {
        "using_real_model": _model is not None,
        "model_path": str(MODEL_PATH),
        "load_error": _model_load_error,
        "mode": "model" if _model is not None else "mock",
    }


def is_using_real_model() -> bool:
    return _model is not None
