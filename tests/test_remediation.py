import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app.core.config import settings
from backend.app.services.predictor import get_predictor

client = TestClient(app)


def test_paths_and_config():
    print("Testing Centralized Config & Dynamic Paths...")
    assert settings.PROJECT_ROOT.exists(), "PROJECT_ROOT must exist"
    assert settings.MODEL_PATH.exists(), f"MODEL_PATH must exist at {settings.MODEL_PATH}"
    assert settings.METRICS_PATH.exists(), f"METRICS_PATH must exist at {settings.METRICS_PATH}"
    print("  -> Config & Path tests PASSED!")


def test_metrics_endpoint():
    print("\nTesting /api/v1/metrics Endpoint...")
    response = client.get("/api/v1/metrics")
    assert response.status_code == 200, f"Expected 200, got {response.status_code}"
    data = response.json()
    assert "SGD Classifier (Modified Huber)" in data or "Logistic Regression (C=1.0)" in data
    print("  -> /api/v1/metrics endpoint PASSED!")


def test_reply_to_mismatch():
    print("\nTesting Reply-To Mismatch Detection...")
    payload = {
        "sender": "PayPal Security Alerts <alerts@paypal.com>",
        "reply_to": "scammer@totally-different-domain.ru",
        "subject": "Important notification regarding your account",
        "body": "Please reply to this email immediately with your PIN code."
    }
    response = client.post("/api/v1/detect/text", json=payload)
    assert response.status_code == 200, f"Expected 200, got {response.status_code}"
    data = response.json()
    assert data["extracted_metadata"]["reply_to"] == "scammer@totally-different-domain.ru"
    indicators_str = " ".join(data["threat_indicators"])
    assert "Reply-To" in indicators_str or "mismatches" in indicators_str
    print("  -> Reply-To Mismatch Detection PASSED!")


def test_plaintext_phishing_explainability():
    print("\nTesting Model-Driven Explainability on plain-text phishing...")
    # Phishing text without urgency words in subject, without free email sender, without URLs
    payload = {
        "sender": "Finance Notice <notice@bankofamerica-portal.net>",
        "subject": "Statement notification update",
        "body": "Dear customer, your online banking session requires re-authentication. Wire transfer routing and funds settlement are on hold until login credentials verification is completed."
    }
    response = client.post("/api/v1/detect/text", json=payload)
    assert response.status_code == 200, f"Expected 200, got {response.status_code}"
    data = response.json()
    assert data["verdict"] == "PHISHING"
    assert len(data["threat_indicators"]) > 0, "Phishing verdict MUST have non-empty threat indicators"
    print(f"  -> Threat indicators: {data['threat_indicators']}")
    print("  -> Plaintext Phishing Explainability PASSED!")


def test_legitimate_email():
    print("\nTesting Legitimate Email Analysis...")
    payload = {
        "sender": "Harin Faldu <harin@company.com>",
        "reply_to": "harin@company.com",
        "subject": "Weekly Team Retrospective Notes",
        "body": "Hi team, please find the action items from yesterday's retrospective attached. Let's sync on Thursday."
    }
    response = client.post("/api/v1/detect/text", json=payload)
    assert response.status_code == 200, f"Expected 200, got {response.status_code}"
    data = response.json()
    assert data["verdict"] == "LEGITIMATE"
    assert len(data["positive_indicators"]) > 0
    print("  -> Legitimate Email Analysis PASSED!")


if __name__ == "__main__":
    test_paths_and_config()
    test_metrics_endpoint()
    test_reply_to_mismatch()
    test_plaintext_phishing_explainability()
    test_legitimate_email()
    print("\n" + "="*50)
    print("ALL REMEDIATION TESTS PASSED SUCCESSFULLY!")
    print("="*50)
