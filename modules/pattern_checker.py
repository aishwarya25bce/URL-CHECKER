# modules/pattern_checker.py

import re
from urllib.parse import urlparse


# Suspicious keywords often used in phishing
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account",
    "bank", "password", "confirm", "signin", "wp",
    "admin", "ebayisapi", "webscr"
]

# Suspicious top-level domains
SUSPICIOUS_TLDS = [
    ".tk", ".ml", ".ga", ".cf", ".xyz", ".top"
]


def analyze_url_patterns(url: str) -> dict:
    """
    Analyze URL for suspicious patterns.
    Returns dictionary of pattern results.
    """

    parsed = urlparse(url)
    domain = parsed.netloc
    path = parsed.path

    result = {
        "url_length": len(url),
        "long_url": False,
        "suspicious_keywords": [],
        "too_many_subdomains": False,
        "uses_ip_address": False,
        "suspicious_tld": False,
        "has_at_symbol": False,
        "double_slash_redirect": False,
        "special_character_count": 0,
        "risk_points": 0
    }

    # 1️⃣ Check URL length
    if len(url) > 75:
        result["long_url"] = True
        result["risk_points"] += 10

    # 2️⃣ Suspicious keywords
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in url.lower():
            result["suspicious_keywords"].append(keyword)
            result["risk_points"] += 8

    # 3️⃣ Too many subdomains
    if domain.count('.') > 3:
        result["too_many_subdomains"] = True
        result["risk_points"] += 10

    # 4️⃣ IP address instead of domain
    ip_pattern = r"\b\d{1,3}(?:\.\d{1,3}){3}\b"
    if re.search(ip_pattern, domain):
        result["uses_ip_address"] = True
        result["risk_points"] += 15

    # 5️⃣ Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            result["suspicious_tld"] = True
            result["risk_points"] += 10

    # 6️⃣ @ symbol misuse
    if "@" in url:
        result["has_at_symbol"] = True
        result["risk_points"] += 12

    # 7️⃣ Double slash in path
    if "//" in path:
        result["double_slash_redirect"] = True
        result["risk_points"] += 8

    # 8️⃣ Special character count
    special_chars = re.findall(r"[!#$%^&*()+={}[\]|\\]", url)
    result["special_character_count"] = len(special_chars)

    if len(special_chars) > 5:
        result["risk_points"] += 10

    return result