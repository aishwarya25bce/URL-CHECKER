import os


class Config:
    # General Settings
    SECRET_KEY = os.environ.get("SECRET_KEY", "super-secret-key")

    # Database
    BASE_DIR = os.getcwd()
    DATABASE = os.path.join(BASE_DIR, "url_scanner.db")

    # Request Settings
    REQUEST_TIMEOUT = 5
    MAX_REDIRECTS = 5

    # Risk Thresholds
    HIGH_RISK_THRESHOLD = 70
    MEDIUM_RISK_THRESHOLD = 40

    # Feature Toggles
    ENABLE_SSL_CHECK = True
    ENABLE_WHOIS_CHECK = True

    # ✅ Google Safe Browsing
    GOOGLE_SAFE_BROWSING_API_KEY = "AIzaSyB2aDX9_SWpZApJAqJuZs3n1ugKLLX4PMI"
    ENABLE_GOOGLE_CHECK = True

    DEBUG = True