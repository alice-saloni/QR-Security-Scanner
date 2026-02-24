"""
Scan API Router

Exposes the main /scan endpoint that accepts QR image uploads or raw
text payloads and returns a structured JSON security report.
"""

from typing import Optional

from fastapi import APIRouter, File, Form, HTTPException, UploadFile

from app.core.content_parser import ContentType, classify_payload
from app.core.decoder import decode_qr_from_bytes
from app.core.heuristics import run_heuristics
from app.core.reputation import get_reputation
from app.core.scoring_engine import compute_score
from app.core.url_analyzer import analyze_url
from app.api.ml_model import predict_url
from app.api.report import save_report

router = APIRouter(prefix="/api", tags=["scan"])


def _analyze_payload(raw_text: str) -> dict:
    """Run the full analysis pipeline on a decoded QR payload.

    Args:
        raw_text: Decoded QR code content string.

    Returns:
        Structured security report dict.
    """
    parsed = classify_payload(raw_text)

    report = {
        "payload": raw_text,
        "content_type": parsed.content_type.value,
        "metadata": parsed.metadata,
        "url_analysis": None,
        "reputation": None,
        "heuristics": None,
        "ml_prediction": None,
        "score": None,
    }

    reputation_score = 0.0
    heuristic_score = 0.0
    ml_score = None
    url_analysis_data = None

    if parsed.content_type in (ContentType.URL, ContentType.FILE_LINK):
        url = parsed.metadata.get("url", raw_text)

        # URL deep analysis
        url_analysis_data = analyze_url(url)
        report["url_analysis"] = url_analysis_data

        # Reputation checks
        rep = get_reputation(url)
        report["reputation"] = rep
        reputation_score = rep["reputation_score"]

        # Heuristic analysis
        heur = run_heuristics(url, raw_text)
        report["heuristics"] = heur
        heuristic_score = heur["heuristic_score"]

        # ML prediction
        ml_result = predict_url(url)
        report["ml_prediction"] = ml_result
        if ml_result and ml_result.get("probability") is not None:
            ml_score = ml_result["probability"] * 100

    elif parsed.content_type == ContentType.TEXT:
        # Run heuristics on raw text for obfuscation detection
        heur = run_heuristics("", raw_text)
        report["heuristics"] = heur
        heuristic_score = heur["heuristic_score"]

    elif parsed.content_type == ContentType.WIFI:
        # Wi-Fi QR: check for open/weak encryption
        enc = parsed.metadata.get("encryption", "").upper()
        if enc in ("", "NONE", "nopass"):
            heuristic_score = 40  # Open Wi-Fi is risky
            report["heuristics"] = {"warning": "Open Wi-Fi network (no encryption)", "heuristic_score": 40}
        elif enc == "WEP":
            heuristic_score = 30
            report["heuristics"] = {"warning": "WEP encryption is weak and easily cracked", "heuristic_score": 30}

    # Compute final score
    score_result = compute_score(
        reputation_score=reputation_score,
        heuristic_score=heuristic_score,
        url_analysis=url_analysis_data,
        ml_score=ml_score,
    )
    report["score"] = score_result

    # Persist to database so reports are tracked
    report_id = save_report(report)
    report["report_id"] = report_id

    return report


@router.post("/scan/image")
async def scan_image(file: UploadFile = File(...)):
    """Scan a QR code from an uploaded image.

    Accepts image files (PNG, JPEG, BMP, GIF). The image is decoded
    to extract the QR payload, then analyzed for security threats.

    Returns:
        JSON security report.
    """
    if not file.content_type or not file.content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Uploaded file must be an image")

    image_bytes = await file.read()
    decoded_text = decode_qr_from_bytes(image_bytes)

    if decoded_text is None:
        raise HTTPException(status_code=400, detail="No QR code found in the uploaded image")

    return _analyze_payload(decoded_text)


@router.post("/scan/text")
async def scan_text(payload: str = Form(...)):
    """Analyze a raw QR payload (text/URL) directly.

    Useful when the QR has already been decoded on the client side.

    Returns:
        JSON security report.
    """
    if not payload or not payload.strip():
        raise HTTPException(status_code=400, detail="Payload must not be empty")

    return _analyze_payload(payload.strip())
