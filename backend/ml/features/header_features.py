import re
import math
from collections import Counter

FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "mail.com", "protonmail.com", "yandex.com", "icloud.com", "zoho.com",
    "gmx.com", "live.com"
}


def calculate_entropy(text: str) -> float:
    """Calculates Shannon Entropy of a domain string to detect DGA/random domains."""
    if not text:
        return 0.0
    freqs = Counter(text)
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in freqs.values())


def extract_header_features(sender: str = "", reply_to: str = "") -> dict:
    """
    Extracts structural security features from email headers (From & Reply-To).
    """
    sender = str(sender or "").strip()
    reply_to = str(reply_to or "").strip()

    # 1. Extract email domain from sender
    sender_domain_match = re.search(r'@([A-Za-z0-9.-]+\.[A-Za-z]{2,})', sender)
    sender_domain = sender_domain_match.group(1).lower() if sender_domain_match else ""

    # 2. Extract email domain from reply_to
    reply_to_domain_match = re.search(r'@([A-Za-z0-9.-]+\.[A-Za-z]{2,})', reply_to)
    reply_to_domain = reply_to_domain_match.group(1).lower() if reply_to_domain_match else ""

    # 3. Compute security features
    is_free_email = 1 if sender_domain in FREE_EMAIL_DOMAINS else 0
    
    # Reply-to mismatch: sender and reply-to are both present and their registered domains differ
    reply_to_mismatch = 0
    if sender_domain and reply_to_domain:
        # Check if root domains differ (e.g. support@paypal.com vs evil@gmail.com)
        s_parts = sender_domain.split('.')
        r_parts = reply_to_domain.split('.')
        s_root = '.'.join(s_parts[-2:]) if len(s_parts) >= 2 else sender_domain
        r_root = '.'.join(r_parts[-2:]) if len(r_parts) >= 2 else reply_to_domain
        if s_root != r_root:
            reply_to_mismatch = 1

    domain_length = len(sender_domain)
    domain_entropy = calculate_entropy(sender_domain)
    has_subdomains = 1 if sender_domain.count('.') > 1 else 0
    has_digits_in_domain = 1 if any(c.isdigit() for c in sender_domain) else 0

    return {
        "header_is_free_email": is_free_email,
        "header_reply_to_mismatch": reply_to_mismatch,
        "header_domain_length": domain_length,
        "header_domain_entropy": round(domain_entropy, 3),
        "header_has_subdomains": has_subdomains,
        "header_has_digits_in_domain": has_digits_in_domain
    }
