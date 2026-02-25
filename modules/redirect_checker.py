# modules/redirect_checker.py

import requests
from urllib.parse import urlparse
from config import Config


def check_redirects(url: str) -> dict:
    """
    Checks redirect chain and detects suspicious behavior.
    """

    result = {
        "redirect_count": 0,
        "redirect_chain": [],
        "multiple_redirects": False,
        "redirect_loop": False,
        "final_domain": None,
        "domain_mismatch": False,
        "risk_points": 0
    }

    try:
        session = requests.Session()
        response = session.get(
            url,
            timeout=Config.REQUEST_TIMEOUT,
            allow_redirects=True
        )

        history = response.history

        # 🔹 Count redirects
        result["redirect_count"] = len(history)

        # 🔹 Store redirect chain
        for resp in history:
            result["redirect_chain"].append(resp.url)

        result["redirect_chain"].append(response.url)

        result["final_domain"] = urlparse(response.url).netloc

        # 🔹 Multiple redirect detection
        if len(history) >= 3:
            result["multiple_redirects"] = True
            result["risk_points"] += 15

        # 🔹 Too many redirects (possible loop)
        if len(history) > Config.MAX_REDIRECTS:
            result["redirect_loop"] = True
            result["risk_points"] += 25

        # 🔹 Domain mismatch detection
        original_domain = urlparse(url).netloc
        final_domain = urlparse(response.url).netloc

        if original_domain != final_domain:
            result["domain_mismatch"] = True
            result["risk_points"] += 10

    except requests.exceptions.TooManyRedirects:
        result["redirect_loop"] = True
        result["risk_points"] += 25

    except requests.exceptions.Timeout:
        result["risk_points"] += 10

    except Exception:
        result["risk_points"] += 10

    return result