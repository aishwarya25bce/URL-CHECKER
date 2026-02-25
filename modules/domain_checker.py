# modules/domain_checker.py

import socket
import ssl
import whois
from urllib.parse import urlparse
from datetime import datetime
from config import Config


def check_domain_info(url: str) -> dict:
    """
    Analyze domain properties:
    - IP resolution
    - SSL certificate
    - WHOIS (if enabled)
    - Domain age
    """

    parsed = urlparse(url)
    domain = parsed.netloc.replace("www.", "")

    result = {
        "domain": domain,
        "ip_address": None,
        "has_ssl": False,
        "whois_available": True,
        "is_new_domain": False,
        "domain_age_days": None,
        "registrar": None,
        "risk_points": 0
    }
    # 🔹 Resolve IP Address
    try:
        result["ip_address"] = socket.gethostbyname(domain)
    except Exception:
        result["ip_address"] = None
        result["risk_points"] += 5  # Minor suspicion

    # 🔹 SSL Certificate Check
    if Config.ENABLE_SSL_CHECK:
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    certificate = ssock.getpeercert()
                    if certificate:
                        result["has_ssl"] = True
        except Exception:
            result["has_ssl"] = False
            result["risk_points"] += 15  # No SSL = risky

    # 🔹 WHOIS & Domain Age Check
    if Config.ENABLE_WHOIS_CHECK:
        try:
            domain_info = whois.whois(domain)

            creation_date = domain_info.creation_date
            registrar = domain_info.registrar

            # Handle list format dates
            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            result["registrar"] = registrar

            if creation_date:
                age_days = (datetime.now() - creation_date).days
                result["domain_age_days"] = age_days

                # Flag new domains (< 6 months)
                if age_days < 180:
                    result["is_new_domain"] = True
                    result["risk_points"] += 25

        except Exception:
            result["whois_available"] = False
            result["risk_points"] += 10

    return result