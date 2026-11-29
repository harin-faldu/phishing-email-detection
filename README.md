# Phishing Email Detection

AI-based phishing email detector. Paste an email or upload a `.eml` and get a verdict (PHISHING/LEGITIMATE), a confidence score, and an explainable breakdown of why — header spoofing, urgency language, suspicious URLs, and (optionally) VirusTotal lookups on any links or attachments.

## Features
- Header, subject, URL and NLP feature extraction from raw `.eml` / MIME emails
- Trained classifier (SGD, **98%+ accuracy/F1** — see `backend/ml/models/artifacts/evaluation_metrics.json`) over 80k+ real phishing/legitimate emails
- Explainable output: a plain-language list of exactly which signals triggered the verdict
- Optional VirusTotal integration — checks links and attachments, overrides the verdict if VT flags something malicious
- Simple built-in web UI, no separate frontend build needed
- REST API (FastAPI) — `/api/v1/detect/text`, `/detect/file`, `/detect/url`, `/metrics`

## Quick start
```bash
pip install -r backend/requirements.txt
python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```
Open `http://localhost:8000/`. API docs at `/docs`.

Full setup, retraining, VirusTotal setup, deployment, and what's left to build: see **[INSTRUCTIONS.md](INSTRUCTIONS.md)**.
Architecture and feature-engineering details: see **[docs/PROJECT_DOCUMENTATION.md](docs/PROJECT_DOCUMENTATION.md)**.

## Tech stack
FastAPI · scikit-learn · pandas/numpy/scipy · NLTK · BeautifulSoup
