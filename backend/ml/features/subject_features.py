import re

URGENT_KEYWORDS = {
    "urgent", "action required", "verify", "suspended", "account", "security",
    "alert", "immediate", "password", "confirm", "warning", "unauthorized",
    "invoice", "billing", "compromised", "locked", "expire", "winner",
    "claim", "lottery", "beneficiary", "fund", "transfer", "bank"
}


def extract_subject_features(subject: str = "") -> dict:
    """
    Extracts psychological coercion, urgency, and formatting features from email subject.
    """
    subject = str(subject or "").strip()
    if not subject:
        return {
            "subj_length": 0,
            "subj_word_count": 0,
            "subj_uppercase_ratio": 0.0,
            "subj_exclamation_count": 0,
            "subj_question_count": 0,
            "subj_urgent_word_count": 0,
            "subj_fake_re_fwd": 0
        }

    subj_lower = subject.lower()
    total_chars = len(subject)
    alpha_chars = sum(1 for c in subject if c.isalpha())
    upper_chars = sum(1 for c in subject if c.isupper())

    uppercase_ratio = (upper_chars / alpha_chars) if alpha_chars > 0 else 0.0
    urgent_count = sum(1 for kw in URGENT_KEYWORDS if re.search(r'\b' + re.escape(kw) + r'\b', subj_lower))
    fake_re_fwd = 1 if re.match(r'^(?:re:|fwd:)\s*(?:re:|fwd:)', subj_lower) else 0

    return {
        "subj_length": total_chars,
        "subj_word_count": len(subject.split()),
        "subj_uppercase_ratio": round(uppercase_ratio, 3),
        "subj_exclamation_count": subject.count('!'),
        "subj_question_count": subject.count('?'),
        "subj_urgent_word_count": urgent_count,
        "subj_fake_re_fwd": fake_re_fwd
    }
