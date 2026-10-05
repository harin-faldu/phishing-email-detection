import sys
from pathlib import Path

# Add project root to sys.path dynamically
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from backend.app.core.config import settings
from backend.app.api.v1.endpoints import detect

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Multi-layered AI & NLP phishing detection engine for emails, headers, and URLs.",
    version=settings.VERSION
)

# Explicit CORS configuration per security guidelines
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# Include API Routers
app.include_router(detect.router, prefix=settings.API_V1_PREFIX, tags=["Detection"])


@app.get("/health", tags=["Health"])
def health_check():
    return {
        "status": "online",
        "service": "Phishing Detection Engine",
        "version": settings.VERSION
    }


@app.get("/", response_class=HTMLResponse, tags=["Dashboard"])
def index_ui():
    """
    Serves the Cyber Threat Intelligence Interactive Scanner UI.
    """
    template_file = settings.TEMPLATES_DIR / "index.html"
    if template_file.exists():
        with open(template_file, "r", encoding="utf-8") as f:
            return f.read()
    return "<h1>CyberShield AI Scanner Online</h1><p>Visit <a href='/docs'>/docs</a> for API documentation.</p>"
