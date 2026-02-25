# modules/url_expander.py

import requests
from urllib.parse import urlparse
from config import Config


def expand_url(url: str) -> str:
    """
    Expands shortened URLs by following redirects.
    Returns the final expanded URL.
    """

    # Add scheme if missing
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    try:
        session = requests.Session()

        # Prevent too many redirects
        response = session.get(
            url,
            timeout=Config.REQUEST_TIMEOUT,
            allow_redirects=True
        )

        # Limit maximum redirects
        if len(response.history) > Config.MAX_REDIRECTS:
            raise Exception("Too many redirects detected")

        final_url = response.url

        return final_url

    except requests.exceptions.Timeout:
        raise Exception("Request timed out while expanding URL")

    except requests.exceptions.ConnectionError:
        raise Exception("Failed to connect to the URL")

    except requests.exceptions.TooManyRedirects:
        raise Exception("Too many redirects")

    except Exception as e:
        raise Exception(f"URL expansion failed: {str(e)}")
    