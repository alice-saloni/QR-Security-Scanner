"""
Heuristics Module

Human-readable threat detection functions that identify suspicious
patterns in URLs, text payloads, and QR content.
"""

import math
import re
from typing import Any, Dict, List
from urllib.parse import urlparse

# TLDs frequently abused in phishing campaigns
SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club",
    ".work", ".buzz", ".surf", ".rest", ".icu", ".cam", ".monster",
}

# Keywords commonly seen in phishing / social-engineering URLs
PHISHING_KEYWORDS = [
    "login", "signin", "verify", "account", "secure", "update",
    "confirm", "banking", "paypal", "password", "credential",
    "suspend", "unusual", "alert", "wallet", "recover",
]

# Patterns indicating encoded or obfuscated payloads in text
OBFUSCATION_PATTERNS = [
    re.compile(r"eval\s*\(", re.IGNORECASE),
    re.compile(r"document\.write\s*\(", re.IGNORECASE),
    re.compile(r"atob\s*\(", re.IGNORECASE),
    re.compile(r"base64", re.IGNORECASE),
    re.compile(r"&#x[0-9a-f]+;", re.IGNORECASE),  # HTML hex entities
    re.compile(r"%[0-9a-f]{2}", re.IGNORECASE),  # URL-encoded chars (many)
    re.compile(r"\\x[0-9a-f]{2}", re.IGNORECASE),  # Hex-escaped chars
    re.compile(r"<script", re.IGNORECASE),
    re.compile(r"javascript:", re.IGNORECASE),
]


def calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string.

    High entropy in a URL or payload can indicate randomized / obfuscated content.

    Args:
        text: Input string.

    Returns:
        Shannon entropy value (bits per character).
    """
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def check_suspicious_tld(url: str) -> bool:
    """Check if the URL uses a TLD commonly abused in phishing.

    Args:
        url: The URL to check.

    Returns:
        True if the TLD is suspicious.
    """
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    return any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS)


def check_ip_address_url(url: str) -> bool:
    """Check if the URL uses a raw IP address instead of a domain name.

    Args:
        url: The URL to check.

    Returns:
        True if the hostname is an IP address.
    """
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname))


def check_excessive_subdomains(url: str, threshold: int = 3) -> bool:
    """Check for an excessive number of subdomains (common in phishing).

    Args:
        url: The URL to check.
        threshold: Max number of dots before flagging.

    Returns:
        True if subdomain count exceeds the threshold.
    """
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    return hostname.count(".") > threshold


def check_phishing_keywords(url: str) -> List[str]:
    """Find phishing-related keywords in the URL path or query.

    Args:
        url: The URL to check.

    Returns:
        List of matched phishing keywords.
    """
    lower = url.lower()
    return [kw for kw in PHISHING_KEYWORDS if kw in lower]


def check_url_entropy(url: str, threshold: float = 4.5) -> bool:
    """Flag URLs with unusually high entropy.

    Args:
        url: The URL to check.
        threshold: Entropy threshold above which a URL is suspicious.

    Returns:
        True if the URL's entropy exceeds the threshold.
    """
    parsed = urlparse(url)
    path_query = parsed.path + (parsed.query or "")
    return calculate_entropy(path_query) > threshold


def check_obfuscated_content(text: str) -> List[str]:
    """Detect encoded scripts or obfuscation patterns in text.

    Args:
        text: Raw text payload.

    Returns:
        List of matched obfuscation pattern descriptions.
    """
    matches = []
    for pattern in OBFUSCATION_PATTERNS:
        if pattern.search(text):
            matches.append(pattern.pattern)
    return matches


def check_long_url(url: str, threshold: int = 200) -> bool:
    """Flag unusually long URLs.

    Args:
        url: The URL to check.
        threshold: Length threshold.

    Returns:
        True if URL length exceeds the threshold.
    """
    return len(url) > threshold


def run_heuristics(url: str, text: str = "") -> Dict[str, Any]:
    """Run all heuristic checks and return a summary.

    Args:
        url: URL extracted from the QR code.
        text: Full raw text payload (may include the URL).

    Returns:
        Dict with results of each heuristic check and an overall threat score.
    """
    findings: Dict[str, Any] = {
        "suspicious_tld": check_suspicious_tld(url),
        "ip_address_url": check_ip_address_url(url),
        "excessive_subdomains": check_excessive_subdomains(url),
        "phishing_keywords": check_phishing_keywords(url),
        "high_entropy": check_url_entropy(url),
        "obfuscated_content": check_obfuscated_content(text or url),
        "long_url": check_long_url(url),
        "url_entropy_value": round(calculate_entropy(url), 3),
    }

    # Calculate a heuristic threat score (0-100)
    score = 0
    if findings["suspicious_tld"]:
        score += 20
    if findings["ip_address_url"]:
        score += 25
    if findings["excessive_subdomains"]:
        score += 15
    if findings["phishing_keywords"]:
        score += min(len(findings["phishing_keywords"]) * 10, 30)
    if findings["high_entropy"]:
        score += 15
    if findings["obfuscated_content"]:
        score += min(len(findings["obfuscated_content"]) * 10, 30)
    if findings["long_url"]:
        score += 10

    findings["heuristic_score"] = min(score, 100)
    return findings
