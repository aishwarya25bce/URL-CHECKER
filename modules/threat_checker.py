import requests
from config import Config


def check_google_safe_browsing(url: str) -> dict:
    """
    Check URL against Google Safe Browsing API
    """

    result = {
        "is_malicious": False,
        "threats": [],
        "risk_points": 0
    }

    if not Config.ENABLE_GOOGLE_CHECK:
        return result

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={Config.GOOGLE_SAFE_BROWSING_API_KEY}"

    payload = {
        "client": {
            "clientId": "safeclick",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [
                {"url": url}
            ]
        }
    }

    try:
        response = requests.post(endpoint, json=payload)
        data = response.json()

        if "matches" in data:
            result["is_malicious"] = True
            result["threats"] = data["matches"]
            result["risk_points"] = 50  # Heavy penalty

    except Exception:
        pass

    return result