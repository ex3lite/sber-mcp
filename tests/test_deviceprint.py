"""The core device-fingerprint generators (browserless, no CLI)."""

from urllib.parse import unquote

from sber_unofficial import generate_antifraud_deviceprint, generate_deviceprint


def test_deviceprint_shape_and_uniqueness():
    dp = generate_deviceprint()
    assert dp.startswith("version=5.3.0&")
    fields = dict(kv.split("=", 1) for kv in dp.split("&"))
    assert {"os", "browser", "platform", "canvas", "uuid"} <= fields.keys()
    assert len(fields["canvas"]) == 32          # secrets.token_hex(16)
    assert generate_deviceprint() != dp         # random per call


def test_antifraud_is_percent_encoded_form():
    dp = generate_deviceprint()
    af = generate_antifraud_deviceprint(dp)
    assert "&" not in af and "%26" in af        # separators are percent-encoded
    assert unquote(af) == dp                     # round-trips to the same device
    assert generate_antifraud_deviceprint() != af   # no-arg mints a fresh one
