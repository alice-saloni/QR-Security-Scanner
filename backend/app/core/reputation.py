"""
Reputation Module

Wraps blocklist lookups (Google Safe Browsing, PhishTank, local blocklists)
and returns a reputation score for a given URL or domain.
"""

import hashlib
import os
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import requests

# Environment variable API keys (optional)
GOOGLE_SAFE_BROWSING_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

# Local fallback blocklist of known malicious domains
LOCAL_BLOCKLIST = {
    "malware.testing.google.test",
    "phishing.example.com",
    "evil-download.xyz",
    "fakepaypal.tk",
    "login-secure-update.ml",
}


def check_google_safe_browsing(url: str) -> Dict[str, Any]:
    """Check a URL against Google Safe Browsing API.

    Requires GOOGLE_SAFE_BROWSING_API_KEY environment variable.

    Args:
        url: URL to check.

    Returns:
        Dict with is_flagged bool and matched threat types.
    """
    if not GOOGLE_SAFE_BROWSING_API_KEY:
        return {"is_flagged": False, "error": "API key not configured", "source": "google_safe_browsing"}

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SAFE_BROWSING_API_KEY}"
    payload = {
        "client": {"clientId": "qr-security-scanner", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE", "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        resp = requests.post(endpoint, json=payload, timeout=10)
        data = resp.json()
        matches = data.get("matches", [])
        return {
            "is_flagged": len(matches) > 0,
            "threats": [m.get("threatType") for m in matches],
            "source": "google_safe_browsing",
        }
    except requests.RequestException as exc:
        return {"is_flagged": False, "error": str(exc), "source": "google_safe_browsing"}


def check_virustotal(url: str) -> Dict[str, Any]:
    """Check a URL against VirusTotal API.

    Requires VIRUSTOTAL_API_KEY environment variable.

    Args:
        url: URL to check.

    Returns:
        Dict with detection stats.
    """
    if not VIRUSTOTAL_API_KEY:
        return {"is_flagged": False, "error": "API key not configured", "source": "virustotal"}

    url_id = hashlib.sha256(url.encode()).hexdigest()
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    try:
        resp = requests.get(endpoint, headers=headers, timeout=10)
        if resp.status_code == 200:
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            return {
                "is_flagged": malicious > 0,
                "malicious_count": malicious,
                "stats": stats,
                "source": "virustotal",
            }
        return {"is_flagged": False, "error": f"HTTP {resp.status_code}", "source": "virustotal"}
    except requests.RequestException as exc:
        return {"is_flagged": False, "error": str(exc), "source": "virustotal"}


def check_local_blocklist(url: str) -> Dict[str, Any]:
    """Check a URL's domain against the local blocklist.

    Args:
        url: URL to check.

    Returns:
        Dict with is_flagged bool.
    """
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    flagged = hostname in LOCAL_BLOCKLIST
    return {"is_flagged": flagged, "source": "local_blocklist"}


def get_reputation(url: str) -> Dict[str, Any]:
    """Run all reputation checks and compute a reputation score.

    Score: 0 = clean, 100 = definitely malicious.

    Args:
        url: URL to check.

    Returns:
        Dict with individual check results and overall reputation_score.
    """
    gsb = check_google_safe_browsing(url)
    vt = check_virustotal(url)
    local = check_local_blocklist(url)

    checks = {"google_safe_browsing": gsb, "virustotal": vt, "local_blocklist": local}

    score = 0
    if gsb["is_flagged"]:
        score += 40
    if vt["is_flagged"]:
        score += 40
    if local["is_flagged"]:
        score += 30

    return {
        "checks": checks,
        "reputation_score": min(score, 100),
        "is_malicious": score >= 40,
    }
