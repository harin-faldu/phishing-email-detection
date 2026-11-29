import os
import re
import joblib
import pandas as pd
import numpy as np
from scipy.sparse import issparse

from backend.app.core.config import settings

URL_REGEX = re.compile(r'(?:https?://|www\.)[^\s<>"\'\(\)]+', re.IGNORECASE)


class PhishingPredictor:
    def __init__(self):
        self.model_data = None
        self.pipeline = None
        self.model = None
        self.all_feature_names = []
        self._load_model()

    def _load_model(self):
        if settings.MODEL_PATH.exists():
            self.model_data = joblib.load(settings.MODEL_PATH)
            self.pipeline = self.model_data["pipeline"]
            self.model = self.model_data["model"]
            
            # Combine tabular + tfidf feature names for attribution
            tabular_names = self.model_data.get("tabular_features", [])
            tfidf_names = list(self.pipeline.vectorizer.get_feature_names_out())
            self.all_feature_names = tabular_names + tfidf_names
        else:
            raise FileNotFoundError(f"Model artifact not found at {settings.MODEL_PATH}")

    def _get_feature_attributions(self, X, top_k: int = 5) -> list:
        """
        Calculates dynamic model-derived token & feature contributions for explainability.
        Returns top positive (phishing-pushing) signals.
        """
        if not hasattr(self.model, "coef_"):
            return []

        coefs = self.model.coef_[0]
        if issparse(X):
            coo = X.tocoo()
            contributions = []
            for col_idx, val in zip(coo.col, coo.data):
                weight = coefs[col_idx]
                contrib = val * weight
                if contrib > 0.1:  # Positive push toward phishing
                    feat_name = self.all_feature_names[col_idx] if col_idx < len(self.all_feature_names) else f"feature_{col_idx}"
                    # Ignore tabular feature names in NLP text attribution list
                    if not feat_name.startswith(("header_", "subj_", "url_")):
                        contributions.append((feat_name, contrib))
            
            # Sort by highest positive contribution
            contributions.sort(key=lambda x: x[1], reverse=True)
            return [name for name, _ in contributions[:top_k]]
        return []

    def predict(self, sender: str = "", reply_to: str = "", subject: str = "", body: str = "", urls: list = None, attachments: list = None) -> dict:
        """
        Runs multi-layered inference and generates a comprehensive explainable threat breakdown.
        """
        if urls is None or len(urls) == 0:
            urls = URL_REGEX.findall(str(body)) if body else []

        combined_text = f"{subject} {body}".strip()

        # Build single-row DataFrame for pipeline
        df_input = pd.DataFrame([{
            "sender": sender or "",
            "reply_to": reply_to or "",
            "subject": subject or "",
            "body": body or "",
            "text_combined": combined_text,
            "urls_extracted": urls
        }])

        # Transform features
        X = self.pipeline.transform(df_input)

        # Model Inference
        prediction = int(self.model.predict(X)[0])
        probabilities = self.model.predict_proba(X)[0] if hasattr(self.model, "predict_proba") else [0.5, 0.5]
        phishing_confidence = float(probabilities[1]) * 100.0
        legitimate_confidence = float(probabilities[0]) * 100.0

        verdict = "PHISHING" if prediction == 1 or phishing_confidence >= 50.0 else "LEGITIMATE"
        threat_level = "CRITICAL" if phishing_confidence >= 80.0 else "SUSPICIOUS" if phishing_confidence >= 50.0 else "LOW"

        # Generate Explainable Threat Indicators
        threat_indicators = []
        positive_indicators = []

        # 1. Header Checks
        if sender or reply_to:
            from backend.ml.features.header_features import extract_header_features
            h_feats = extract_header_features(sender=sender, reply_to=reply_to)
            if h_feats.get("header_reply_to_mismatch"):
                threat_indicators.append("Reply-To address domain mismatches From sender domain (spoofing / redirection threat).")
            if h_feats.get("header_is_free_email"):
                threat_indicators.append("Sender is using a free public webmail provider (e.g. Gmail/Yahoo).")
            if h_feats.get("header_has_subdomains"):
                threat_indicators.append("Sender domain has excessive subdomains (potential typo-squatting).")
            if h_feats.get("header_domain_entropy", 0) > 3.5:
                threat_indicators.append("Sender domain exhibits high entropy (randomized DGA pattern).")

        # 2. Subject Checks
        if subject:
            from backend.ml.features.subject_features import extract_subject_features
            s_feats = extract_subject_features(subject)
            if s_feats.get("subj_urgent_word_count", 0) > 0:
                threat_indicators.append(f"Subject contains {s_feats['subj_urgent_word_count']} psychological urgency / coercion trigger word(s).")
            if s_feats.get("subj_uppercase_ratio", 0) > 0.35:
                threat_indicators.append("Subject contains abnormally high uppercase capitalization.")

        # 3. URL Checks
        if urls:
            from backend.ml.features.url_features import extract_url_features
            u_feats = extract_url_features(urls)
            if u_feats.get("url_has_ip"):
                threat_indicators.append("Email contains links pointing directly to unauthenticated numerical IP addresses.")
            if u_feats.get("url_has_shortener"):
                threat_indicators.append("Email contains obfuscated URL shorteners (e.g. Bitly/TinyURL).")
            if u_feats.get("url_has_suspicious_tld"):
                threat_indicators.append("Email contains links with high-risk TLDs (e.g. .xyz, .top, .buzz).")
            if u_feats.get("url_has_at_symbol"):
                threat_indicators.append("Email contains deceptive '@' character in URL structure.")
            if u_feats.get("url_has_double_slash_redirect"):
                threat_indicators.append("Email contains double-slash URL redirect evasion structure.")

        # 4. Model-Driven Dynamic NLP Semantic Attribution
        top_tokens = self._get_feature_attributions(X, top_k=5)
        if top_tokens and verdict == "PHISHING":
            tokens_str = ", ".join(f"'{t}'" for t in top_tokens)
            threat_indicators.append(f"Semantic language cues strongly associated with phishing: {tokens_str}.")

        # 5. VirusTotal Checks (URLs + attachments) - no-op if VIRUSTOTAL_API_KEY is unset
        from backend.app.services.virustotal import check_url, check_file
        vt_hit = False
        for u in (urls or [])[:5]:  # shortcut: capped at 5/scan for VT free-tier rate limit (4 req/min)
            vt = check_url(u)
            if not vt:
                continue
            if vt["status"] == "queued":
                threat_indicators.append(f"VirusTotal has not seen '{vt['url']}' before — submitted for analysis, re-scan shortly for results.")
            elif vt["malicious"] > 0:
                vt_hit = True
                threat_indicators.append(f"VirusTotal: {vt['malicious']}/{vt['total']} security vendors flag '{vt['url']}' as malicious.")
            else:
                positive_indicators.append(f"VirusTotal: '{vt['url']}' is clean across {vt['total']} vendors.")

        for att in (attachments or []):
            vt = check_file(att["content"], att["filename"])
            if not vt:
                continue
            if vt["status"] == "queued":
                threat_indicators.append(f"VirusTotal has not seen attachment '{vt['filename']}' before — uploaded for analysis, re-scan shortly for results.")
            elif vt["malicious"] > 0:
                vt_hit = True
                threat_indicators.append(f"VirusTotal: attachment '{vt['filename']}' flagged malicious by {vt['malicious']}/{vt['total']} vendors.")
            else:
                positive_indicators.append(f"VirusTotal: attachment '{vt['filename']}' is clean across {vt['total']} vendors.")

        if vt_hit:
            verdict = "PHISHING"
            threat_level = "CRITICAL"
            phishing_confidence = max(phishing_confidence, 95.0)
            legitimate_confidence = 100.0 - phishing_confidence

        # Fallback if no specific rule triggered but model still scored high phishing
        if not threat_indicators and verdict == "PHISHING":
            threat_indicators.append("Overall email syntax, vocabulary distribution, and linguistic structure match high-risk phishing corpora.")

        if not threat_indicators and verdict == "LEGITIMATE":
            positive_indicators.append("No overt deceptive URL structures, IP links, or coercive psychological triggers detected.")
            positive_indicators.append("Clean sender domain and standard communication structure.")

        return {
            "verdict": verdict,
            "threat_level": threat_level,
            "confidence": {
                "phishing_percentage": round(phishing_confidence, 2),
                "legitimate_percentage": round(legitimate_confidence, 2)
            },
            "extracted_metadata": {
                "sender": sender,
                "reply_to": reply_to,
                "subject": subject,
                "url_count": len(urls),
                "detected_urls": urls[:10]
            },
            "threat_indicators": threat_indicators,
            "positive_indicators": positive_indicators,
            "model_used": self.model_data.get("model_name", "Logistic Regression")
        }


# Singleton instance
_predictor_instance = None


def get_predictor() -> PhishingPredictor:
    global _predictor_instance
    if _predictor_instance is None:
        _predictor_instance = PhishingPredictor()
    return _predictor_instance
