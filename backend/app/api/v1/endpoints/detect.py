import json
import logging
from fastapi import APIRouter, File, UploadFile, HTTPException, status
from backend.app.schemas.scan_schemas import TextScanRequest, URLScanRequest, ScanResponse
from backend.app.services.predictor import get_predictor
from backend.app.services.parser import parse_eml_bytes
from backend.ml.features.url_features import extract_url_features
from backend.app.core.config import settings

logger = logging.getLogger(__name__)
router = APIRouter()


@router.post("/detect/text", response_model=ScanResponse)
def scan_text(request: TextScanRequest):
    """
    Scans email text, sender, reply-to, subject, and URLs synchronously in worker threadpool.
    """
    try:
        predictor = get_predictor()
        result = predictor.predict(
            sender=request.sender or "",
            reply_to=request.reply_to or "",
            subject=request.subject or "",
            body=request.body,
            urls=request.urls
        )
        return result
    except Exception as e:
        logger.error(f"Error during text scan: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while processing the email scan."
        )


@router.post("/detect/file", response_model=ScanResponse)
def scan_file(file: UploadFile = File(...)):
    """
    Uploads and analyzes a raw .eml, .txt, or RFC822 email file with payload size enforcement.
    """
    try:
        content = file.file.read()
        if len(content) > settings.MAX_FILE_SIZE_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"File exceeds maximum allowed size of {settings.MAX_FILE_SIZE_BYTES // (1024*1024)}MB."
            )

        parsed = parse_eml_bytes(content)
        predictor = get_predictor()
        result = predictor.predict(
            sender=parsed["sender"],
            reply_to=parsed["reply_to"],
            subject=parsed["subject"],
            body=parsed["body"],
            urls=parsed["urls"],
            attachments=parsed["attachments"]
        )
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error during file scan: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while parsing and analyzing the uploaded file."
        )


@router.post("/detect/url")
def scan_standalone_url(request: URLScanRequest):
    """
    Analyzes a standalone URL for phishing, typo-squatting, and IP heuristics.
    """
    try:
        features = extract_url_features([request.url])
        is_phishing = (
            features["url_has_ip"] == 1 or
            features["url_has_at_symbol"] == 1 or
            features["url_has_suspicious_tld"] == 1 or
            features["url_has_double_slash_redirect"] == 1 or
            features["url_max_subdomains"] >= 3
        )
        return {
            "url": request.url,
            "verdict": "MALICIOUS_PHISHING" if is_phishing else "LIKELY_CLEAN",
            "threat_level": "HIGH" if is_phishing else "LOW",
            "url_features": features
        }
    except Exception as e:
        logger.error(f"Error during URL scan: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while analyzing the URL."
        )


@router.get("/metrics")
def get_model_metrics():
    """
    Returns the benchmark metrics of the trained models from centralized configuration.
    """
    if settings.METRICS_PATH.exists():
        with open(settings.METRICS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Model evaluation metrics not found. Please run training pipeline first."
    )
