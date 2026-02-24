"""
QR Code Decoder Module

Decodes QR codes from images using pyzbar. Supports decoding from
file paths, byte streams, and PIL Image objects.
"""

import io
from typing import Optional

from PIL import Image
from pyzbar.pyzbar import decode, ZBarSymbol


def decode_qr_from_image(image: Image.Image) -> Optional[str]:
    """Decode QR code content from a PIL Image.

    Args:
        image: PIL Image containing a QR code.

    Returns:
        Decoded string content, or None if no QR code found.
    """
    results = decode(image, symbols=[ZBarSymbol.QRCODE])
    if results:
        return results[0].data.decode("utf-8")
    return None


def decode_qr_from_bytes(image_bytes: bytes) -> Optional[str]:
    """Decode QR code content from raw image bytes.

    Args:
        image_bytes: Raw bytes of an image file (PNG, JPEG, etc.).

    Returns:
        Decoded string content, or None if no QR code found.
    """
    image = Image.open(io.BytesIO(image_bytes))
    return decode_qr_from_image(image)


def decode_qr_from_path(file_path: str) -> Optional[str]:
    """Decode QR code content from an image file path.

    Args:
        file_path: Path to the image file.

    Returns:
        Decoded string content, or None if no QR code found.
    """
    image = Image.open(file_path)
    return decode_qr_from_image(image)
