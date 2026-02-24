"""Tests for the content parser module."""

from app.core.content_parser import classify_payload, ContentType


def test_classify_url():
    result = classify_payload("https://www.google.com")
    assert result.content_type == ContentType.URL
    assert result.metadata["url"] == "https://www.google.com"


def test_classify_http_url():
    result = classify_payload("http://example.com/path?q=test")
    assert result.content_type == ContentType.URL


def test_classify_file_link():
    result = classify_payload("https://example.com/malware.exe")
    assert result.content_type == ContentType.FILE_LINK


def test_classify_file_link_zip():
    result = classify_payload("https://example.com/archive.zip")
    assert result.content_type == ContentType.FILE_LINK


def test_classify_wifi():
    result = classify_payload("WIFI:T:WPA;S:MyNetwork;P:secret123;;")
    assert result.content_type == ContentType.WIFI
    assert result.metadata["ssid"] == "MyNetwork"
    assert result.metadata["password"] == "secret123"
    assert result.metadata["encryption"] == "WPA"


def test_classify_email():
    result = classify_payload("mailto:test@example.com")
    assert result.content_type == ContentType.EMAIL
    assert result.metadata["address"] == "test@example.com"


def test_classify_phone():
    result = classify_payload("tel:+1234567890")
    assert result.content_type == ContentType.PHONE
    assert result.metadata["number"] == "+1234567890"


def test_classify_sms():
    result = classify_payload("sms:+1234567890?body=Hello")
    assert result.content_type == ContentType.SMS


def test_classify_vcard():
    result = classify_payload("BEGIN:VCARD\nVERSION:3.0\nFN:John Doe\nEND:VCARD")
    assert result.content_type == ContentType.VCARD


def test_classify_plain_text():
    result = classify_payload("Hello, this is just text")
    assert result.content_type == ContentType.TEXT


def test_classify_strips_whitespace():
    result = classify_payload("  https://example.com  ")
    assert result.content_type == ContentType.URL
    assert result.raw == "https://example.com"
