"""
URL Analyzer Module

Performs deep analysis of URLs including header inspection, redirect
resolution, WHOIS lookups, HTTPS certificate checks, and blocklist queries.
"""

import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests
import whois


def resolve_redirects(url: str, timeout: int = 10) -> Dict[str, Any]:
    """Follow redirects and return the chain and final URL.

    Args:
        url: Starting URL.
        timeout: Request timeout in seconds.

    Returns:
        Dict with redirect_chain (list of URLs) and final_url.
    """
    chain: List[str] = []
    try:
        resp = requests.get(url, allow_redirects=True, timeout=timeout, stream=True)
        for r in resp.history:
            chain.append(r.url)
        return {
            "redirect_chain": chain,
            "final_url": resp.url,
            "redirect_count": len(chain),
            "status_code": resp.status_code,
        }
    except requests.RequestException as exc:
        return {
            "redirect_chain": chain,
            "final_url": url,
            "redirect_count": len(chain),
            "status_code": None,
            "error": str(exc),
        }


def fetch_headers(url: str, timeout: int = 10) -> Dict[str, Any]:
    """Fetch HTTP response headers from a URL.

    Args:
        url: Target URL.
        timeout: Request timeout in seconds.

    Returns:
        Dict of response headers and status code.
    """
    try:
        resp = requests.head(url, allow_redirects=True, timeout=timeout)
        return {
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
        }
    except requests.RequestException as exc:
        return {"status_code": None, "headers": {}, "error": str(exc)}


def check_ssl_certificate(hostname: str, port: int = 443) -> Dict[str, Any]:
    """Check SSL/TLS certificate validity for a hostname.

    Args:
        hostname: Domain name to check.
        port: TLS port (default 443).

    Returns:
        Dict with issuer, expiry, days_remaining, and is_valid flag.
    """
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as sock:
            sock.settimeout(10)
            sock.connect((hostname, port))
            cert = sock.getpeercert()

        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
        days_remaining = (not_after - datetime.now(timezone.utc)).days
        issuer = dict(x[0] for x in cert.get("issuer", []))

        return {
            "is_valid": days_remaining > 0,
            "issuer": issuer.get("organizationName", "Unknown"),
            "expires": not_after.isoformat(),
            "days_remaining": days_remaining,
        }
    except Exception as exc:
        return {"is_valid": False, "error": str(exc)}


def whois_lookup(domain: str) -> Dict[str, Any]:
    """Perform WHOIS lookup and extract domain age and registrar info.

    Args:
        domain: Domain name (e.g., "example.com").

    Returns:
        Dict with creation_date, domain_age_days, and registrar.
    """
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]

        age_days = None
        if creation:
            age_days = (datetime.now() - creation).days

        return {
            "creation_date": str(creation) if creation else None,
            "domain_age_days": age_days,
            "registrar": w.registrar,
            "expiration_date": str(w.expiration_date) if w.expiration_date else None,
        }
    except Exception as exc:
        return {"creation_date": None, "domain_age_days": None, "error": str(exc)}


def analyze_url(url: str) -> Dict[str, Any]:
    """Run full URL analysis pipeline.

    Combines redirect resolution, header fetching, SSL checks,
    and WHOIS lookup into a single analysis result.

    Args:
        url: The URL to analyze.

    Returns:
        Comprehensive analysis dict.
    """
    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    redirects = resolve_redirects(url)
    headers = fetch_headers(url)
    ssl_info = check_ssl_certificate(hostname) if parsed.scheme == "https" else {"is_valid": False, "error": "Not HTTPS"}
    whois_info = whois_lookup(hostname)

    return {
        "url": url,
        "hostname": hostname,
        "scheme": parsed.scheme,
        "path": parsed.path,
        "redirects": redirects,
        "headers": headers,
        "ssl": ssl_info,
        "whois": whois_info,
    }
