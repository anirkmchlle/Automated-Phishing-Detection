# src/url_checker.py
"""
url_checker.py
Simple URL checking utilities.
- checks against a local blacklist
- optionally checks URL reachability (HEAD then GET fallback)
- optional VirusTotal integration if API key provided
"""

import os
import requests
from urllib.parse import urlparse

# small demo blacklist - extend this or load from file
BLACKLISTED_DOMAINS = {
    "malicious-example.com",
    "phishy-link.net",
    "example-bad-site.tld"
}

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")  # Optional: set this in your env if you have a key

def domain_from_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        return parsed.hostname or ""
    except Exception:
        return ""

def is_blacklisted(url: str) -> bool:
    domain = domain_from_url(url)
    if not domain:
        return False
    domain = domain.lower()
    # check exact domain or domain suffix match (e.g., sub.example.com)
    for bad in BLACKLISTED_DOMAINS:
        if domain == bad or domain.endswith("." + bad):
            return True
    return False

def check_url_reachability(url: str, timeout: int = 5) -> str:
    """
    Check URL by sending HEAD request, fallback to GET.
    Returns: "Safe", "BadResponse", "ConnectionError"
    """
    try:
        # Use HEAD first to avoid downloading large content
        resp = requests.head(url, allow_redirects=True, timeout=timeout)
        code = resp.status_code
        # treat 2xx and 3xx as okay; 4xx/5xx as bad
        if code >= 400:
            return "BadResponse"
        return "Safe"
    except requests.RequestException:
        # try GET as a fallback; some servers block HEAD
        try:
            resp = requests.get(url, allow_redirects=True, timeout=timeout, stream=True)
            if resp.status_code >= 400:
                return "BadResponse"
            return "Safe"
        except requests.RequestException:
            return "ConnectionError"

def check_virustotal(url: str) -> str:
    """
    (Optional) Query VirusTotal URL scan/report endpoint.
    Requires environment variable VIRUSTOTAL_API_KEY.
    Returns summary string or 'NoAPIKey'/'VTError'.
    NOTE: This is a basic example — follow VirusTotal docs and rate limits.
    """
    if not VT_API_KEY:
        return "NoAPIKey"
    try:
        headers = {"x-apikey": VT_API_KEY}
        # VirusTotal v3 example: https://www.virustotal.com/api/v3/urls
        # The API requires submitting the URL (sometimes base64-encoded) and then querying the analysis.
        resp = requests.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={"url": url}, timeout=10)
        if resp.status_code not in (200, 201):
            return "VTError"
        j = resp.json()
        # The response contains an analysis id; for a simple demo return 'Submitted'
        return "VTSubmitted"
    except Exception:
        return "VTError"

def assess_url(url: str) -> dict:
    """
    Returns a dictionary with fields:
    - url, domain, blacklisted (bool), reachability (Safe/BadResponse/ConnectionError), vt (string)
    """
    domain = domain_from_url(url)
    blacklisted = is_blacklisted(url)
    reach = check_url_reachability(url)
    vt = check_virustotal(url) if not blacklisted else "Skipped (Blacklisted)"
    return {
        "url": url,
        "domain": domain,
        "blacklisted": blacklisted,
        "reachability": reach,
        "virustotal": vt
    }
