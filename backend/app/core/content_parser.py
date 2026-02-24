"""
Content Parser Module

Classifies QR code payloads into content types (URL, text, Wi-Fi
credentials, file link, etc.) and dispatches to the appropriate analyzer.
"""

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional


class ContentType(str, Enum):
    URL = "url"
    WIFI = "wifi"
    EMAIL = "email"
    PHONE = "phone"
    SMS = "sms"
    VCARD = "vcard"
    FILE_LINK = "file_link"
    TEXT = "text"


@dataclass
class ParsedContent:
    """Parsed representation of QR code payload."""
    content_type: ContentType
    raw: str
    metadata: Dict[str, Any] = field(default_factory=dict)


# Common file extensions that indicate a direct file download link
_FILE_EXTENSIONS = re.compile(
    r"\.(exe|msi|dmg|apk|deb|rpm|zip|tar|gz|rar|7z|iso|bat|cmd|sh|ps1|jar|pdf|doc|docx)$",
    re.IGNORECASE,
)

_URL_PATTERN = re.compile(r"^https?://", re.IGNORECASE)
_WIFI_PATTERN = re.compile(r"^WIFI:", re.IGNORECASE)
_EMAIL_PATTERN = re.compile(r"^mailto:", re.IGNORECASE)
_PHONE_PATTERN = re.compile(r"^tel:", re.IGNORECASE)
_SMS_PATTERN = re.compile(r"^sms:", re.IGNORECASE)
_VCARD_PATTERN = re.compile(r"^BEGIN:VCARD", re.IGNORECASE)


def parse_wifi(raw: str) -> Dict[str, Any]:
    """Extract SSID, password, and encryption type from a Wi-Fi QR string.

    Format: WIFI:T:<encryption>;S:<ssid>;P:<password>;H:<hidden>;;
    """
    meta: Dict[str, Any] = {}
    for match in re.finditer(r"([TSPH]):([^;]*)", raw):
        key, value = match.group(1), match.group(2)
        mapping = {"T": "encryption", "S": "ssid", "P": "password", "H": "hidden"}
        if key in mapping:
            meta[mapping[key]] = value
    return meta


def classify_payload(raw: str) -> ParsedContent:
    """Classify and parse a raw QR code payload.

    Args:
        raw: Decoded text from a QR code.

    Returns:
        ParsedContent with the detected type and extracted metadata.
    """
    text = raw.strip()

    if _WIFI_PATTERN.match(text):
        return ParsedContent(
            content_type=ContentType.WIFI,
            raw=text,
            metadata=parse_wifi(text),
        )

    if _VCARD_PATTERN.match(text):
        return ParsedContent(content_type=ContentType.VCARD, raw=text)

    if _EMAIL_PATTERN.match(text):
        return ParsedContent(
            content_type=ContentType.EMAIL,
            raw=text,
            metadata={"address": text[len("mailto:"):]},
        )

    if _PHONE_PATTERN.match(text):
        return ParsedContent(
            content_type=ContentType.PHONE,
            raw=text,
            metadata={"number": text[len("tel:"):]},
        )

    if _SMS_PATTERN.match(text):
        return ParsedContent(content_type=ContentType.SMS, raw=text)

    if _URL_PATTERN.match(text):
        if _FILE_EXTENSIONS.search(text.split("?")[0]):
            return ParsedContent(
                content_type=ContentType.FILE_LINK,
                raw=text,
                metadata={"url": text},
            )
        return ParsedContent(
            content_type=ContentType.URL,
            raw=text,
            metadata={"url": text},
        )

    return ParsedContent(content_type=ContentType.TEXT, raw=text)
