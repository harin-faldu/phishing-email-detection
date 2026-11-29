"""
Minimal VirusTotal v3 integration: checks a URL or a file's hash against VT's
database, submitting it for analysis the first time VT hasn't seen it.
No-ops (returns None) when no API key is configured, so the rest of the app
works unchanged without one.
"""
import base64
import hashlib
import logging

import requests

from backend.app.core.config import settings

logger = logging.getLogger(__name__)
VT_BASE = "https://www.virustotal.com/api/v3"
# shortcut: free-tier VT allows 4 req/min, so callers should cap how many URLs/attachments they check per scan


def _headers() -> dict:
    return {"x-apikey": settings.VIRUSTOTAL_API_KEY}


def _stats_result(payload: dict, extra: dict) -> dict:
    stats = payload["data"]["attributes"]["last_analysis_stats"]
    return {**extra, "malicious": stats.get("malicious", 0), "total": sum(stats.values()), "status": "analyzed"}


def check_url(url: str) -> dict | None:
    """Returns {'malicious', 'total', 'status', 'url'} or None if VT is unconfigured/unreachable."""
    if not settings.VIRUSTOTAL_API_KEY:
        return None
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        r = requests.get(f"{VT_BASE}/urls/{url_id}", headers=_headers(), timeout=10)
        if r.status_code == 200:
            return _stats_result(r.json(), {"url": url})
        if r.status_code == 404:
            sub = requests.post(f"{VT_BASE}/urls", headers=_headers(), data={"url": url}, timeout=10)
            if sub.status_code in (200, 201):
                return {"url": url, "malicious": 0, "total": 0, "status": "queued"}
        return None
    except requests.RequestException as e:
        logger.warning(f"VirusTotal URL check failed for {url}: {e}")
        return None


def check_file(content: bytes, filename: str = "attachment") -> dict | None:
    """Returns {'malicious', 'total', 'status', 'filename', 'sha256'} or None if VT is unconfigured/unreachable."""
    if not settings.VIRUSTOTAL_API_KEY:
        return None
    sha256 = hashlib.sha256(content).hexdigest()
    try:
        r = requests.get(f"{VT_BASE}/files/{sha256}", headers=_headers(), timeout=10)
        if r.status_code == 200:
            return _stats_result(r.json(), {"filename": filename, "sha256": sha256})
        if r.status_code == 404:
            up = requests.post(f"{VT_BASE}/files", headers=_headers(), files={"file": (filename, content)}, timeout=30)
            if up.status_code in (200, 201):
                return {"filename": filename, "sha256": sha256, "malicious": 0, "total": 0, "status": "queued"}
        return None
    except requests.RequestException as e:
        logger.warning(f"VirusTotal file check failed for {filename}: {e}")
        return None
