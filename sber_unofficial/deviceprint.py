"""Synthetic device fingerprints in the browser's ``window.bfd`` shapes.

These let the SDK authenticate with **no browser and no CLI**:

- :func:`generate_deviceprint` returns a ``window.bfd.getData()``-shaped
  ``key=value&...`` string (used at login and stored in the session bundle);
- :func:`generate_antifraud_deviceprint` returns the ``getEncodedData()``-shaped
  percent-encoded form (used for mutations — card rename, transfers).

Generate once, reuse the same values across logins for a stable "device". Sber's
antifraud MAY reject a synthetic fingerprint (most often for transfers); if it
does, capture the real values once from the browser console
(``copy(window.bfd.getData())`` / ``copy(window.bfd.getEncodedData())``) and pass
those instead — the API is identical.
"""

from __future__ import annotations

import secrets
import uuid
from urllib.parse import quote

__all__ = ["generate_deviceprint", "generate_antifraud_deviceprint"]


def generate_deviceprint() -> str:
    """A ``window.bfd.getData()``-shaped ``key=value&...`` device string."""
    fields = {
        "version": "5.3.0",
        "os": "Windows",
        "osVersion": "10.0",
        "browser": "Chrome",
        "browserVersion": "146.0.0.0",
        "platform": "Win32",
        "screen": "1920x1080",
        "colorDepth": "24",
        "timezone": "-180",
        "language": "ru-RU",
        "cpuCores": "8",
        "canvas": secrets.token_hex(16),
        "webgl": secrets.token_hex(16),
        "fonts": secrets.token_hex(8),
        "audio": secrets.token_hex(8),
        "uuid": str(uuid.uuid4()),
    }
    return "&".join(f"{key}={value}" for key, value in fields.items())


def generate_antifraud_deviceprint(deviceprint: str | None = None) -> str:
    """The ``getEncodedData()``-shaped percent-encoded form.

    Pass the ``deviceprint`` from :func:`generate_deviceprint` to encode that same
    device; omit it to mint a fresh independent one.
    """
    source = deviceprint if deviceprint is not None else generate_deviceprint()
    return quote(source, safe="")
