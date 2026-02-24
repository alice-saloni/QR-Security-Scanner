"""Tests for the heuristics module."""

from app.core.heuristics import (
    calculate_entropy,
    check_suspicious_tld,
    check_ip_address_url,
    check_excessive_subdomains,
    check_phishing_keywords,
    check_url_entropy,
    check_obfuscated_content,
    check_long_url,
    run_heuristics,
)


def test_entropy_empty():
    assert calculate_entropy("") == 0.0


def test_entropy_single_char():
    assert calculate_entropy("aaaa") == 0.0


def test_entropy_varied():
    e = calculate_entropy("abcdef")
    assert e > 2.0


def test_suspicious_tld_true():
    assert check_suspicious_tld("http://evil.tk/path") is True
    assert check_suspicious_tld("http://phish.xyz/login") is True


def test_suspicious_tld_false():
    assert check_suspicious_tld("https://google.com") is False
    assert check_suspicious_tld("https://example.org") is False


def test_ip_address_url():
    assert check_ip_address_url("http://192.168.1.1/login") is True
    assert check_ip_address_url("https://google.com") is False


def test_excessive_subdomains():
    assert check_excessive_subdomains("http://a.b.c.d.e.com/x") is True
    assert check_excessive_subdomains("https://www.google.com") is False


def test_phishing_keywords():
    keywords = check_phishing_keywords("http://evil.com/login/verify/account")
    assert "login" in keywords
    assert "verify" in keywords
    assert "account" in keywords


def test_phishing_keywords_empty():
    assert check_phishing_keywords("https://example.com") == []


def test_obfuscated_content():
    matches = check_obfuscated_content("<script>eval(atob('...'))</script>")
    assert len(matches) > 0


def test_obfuscated_content_clean():
    assert check_obfuscated_content("Hello world") == []


def test_long_url():
    assert check_long_url("http://x.com/" + "a" * 200) is True
    assert check_long_url("https://google.com") is False


def test_run_heuristics_safe():
    result = run_heuristics("https://www.google.com")
    assert result["heuristic_score"] == 0
    assert result["suspicious_tld"] is False


def test_run_heuristics_suspicious():
    result = run_heuristics("http://192.168.1.1/login/verify")
    assert result["heuristic_score"] > 0
    assert result["ip_address_url"] is True
