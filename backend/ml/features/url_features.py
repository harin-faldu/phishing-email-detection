import re
from urllib.parse import urlparse

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "ow.ly", "t.co", "is.gd", "buff.ly", "goo.gl",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "adf.ly"
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".click", ".buzz", ".work", ".gq", ".cf",
    ".ga", ".cc", ".icu", ".cam", ".rest", ".fit", ".monster", ".sbs"
}

IP_REGEX = re.compile(r'https?://(?:\d{1,3}\.){3}\d{1,3}')
HEX_IP_REGEX = re.compile(r'https?://0x[0-9a-fA-F]+')


def extract_url_features(urls: list = None) -> dict:
    """
    Extracts structural threat metrics from list of URLs found in email body.
    """
    if not urls:
        return {
            "url_total_count": 0,
            "url_has_ip": 0,
            "url_has_shortener": 0,
            "url_has_at_symbol": 0,
            "url_has_double_slash_redirect": 0,
            "url_max_length": 0,
            "url_max_subdomains": 0,
            "url_has_suspicious_tld": 0,
            "url_has_https": 0
        }

    has_ip = 0
    has_shortener = 0
    has_at = 0
    has_double_slash = 0
    max_len = 0
    max_subdomains = 0
    has_suspicious_tld = 0
    has_https = 0

    for url in urls:
        url_str = str(url).strip()
        if not url_str:
            continue
        max_len = max(max_len, len(url_str))

        if IP_REGEX.search(url_str) or HEX_IP_REGEX.search(url_str):
            has_ip = 1
        if "@" in url_str:
            has_at = 1
        if url_str.lower().startswith("https://"):
            has_https = 1

        try:
            full_url = url_str if "://" in url_str else "http://" + url_str
            parsed = urlparse(full_url)
            domain = parsed.netloc.lower()

            # Check for double slash redirection trick (in path, netloc, or query parameters)
            scheme_sep = url_str.find("://")
            url_after_scheme = url_str[scheme_sep + 3:] if scheme_sep != -1 else url_str
            if "//" in url_after_scheme or "//" in parsed.path:
                has_double_slash = 1

            if any(shortener in domain for shortener in SHORTENER_DOMAINS):
                has_shortener = 1
            if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
                has_suspicious_tld = 1

            dots = domain.count('.')
            subdomains_count = max(0, dots - 1)
            max_subdomains = max(max_subdomains, subdomains_count)
        except Exception:
            continue

    return {
        "url_total_count": len(urls),
        "url_has_ip": has_ip,
        "url_has_shortener": has_shortener,
        "url_has_at_symbol": has_at,
        "url_has_double_slash_redirect": has_double_slash,
        "url_max_length": max_len,
        "url_max_subdomains": max_subdomains,
        "url_has_suspicious_tld": has_suspicious_tld,
        "url_has_https": has_https
    }
