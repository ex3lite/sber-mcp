from __future__ import annotations

import json

import pytest

from sber_unofficial import CookieRecord, MissingSession, SessionBundle


API_BASE = "https://web-node2.online.sberbank.ru"
WEB_BASE = "https://web2.online.sberbank.ru"


def test_v3_roundtrip_keeps_private_profile_and_full_cookie_metadata(tmp_path):
    deviceprint = "version=fixture&audio=opaque"
    antifraud_deviceprint = "version%3Dfixture%26audio%3Dopaque"
    cookies = (
        CookieRecord(
            "sb_user",
            "fixture-remembered-user",
            "online.sberbank.ru",
            path="/CSAFront",
            secure=True,
            http_only=True,
            host_only=True,
            expires=4_102_444_800,
        ),
        CookieRecord(
            "UFS-SESSION",
            "fixture-session",
            ".online.sberbank.ru",
            path="/",
            secure=True,
            http_only=True,
            host_only=False,
            expires=None,
        ),
        CookieRecord(
            "sb-id",
            "fixture-device-id",
            ".online.sberbank.ru",
            path="/",
            secure=False,
            http_only=False,
            host_only=False,
            expires=4_102_444_801,
        ),
    )
    original = SessionBundle(
        API_BASE,
        WEB_BASE,
        cookies,
        deviceprint=deviceprint,
        antifraud_deviceprint=antifraud_deviceprint,
    )
    path = tmp_path / "profile.json"

    original.save(path)
    stored = json.loads(path.read_text(encoding="utf-8"))
    restored = SessionBundle.load(path)

    assert stored["version"] == 3
    assert stored["deviceprint"] == deviceprint
    assert stored["antifraud_deviceprint"] == antifraud_deviceprint
    assert restored.deviceprint == deviceprint
    assert restored.antifraud_deviceprint == antifraud_deviceprint
    assert restored.cookies == cookies
    assert deviceprint not in repr(restored)
    assert deviceprint not in json.dumps(restored.redacted())
    assert antifraud_deviceprint not in json.dumps(restored.redacted())
    assert restored.redacted()["deviceprint"] == "<present>"
    assert restored.redacted()["antifraud_deviceprint"] == "<present>"


def test_empty_v3_profile_only_builds_non_ready_seed(tmp_path):
    profile = SessionBundle(API_BASE, WEB_BASE, (), deviceprint="version=fixture")
    path = tmp_path / "empty-profile.json"
    profile.save(path)
    restored = SessionBundle.load(path)

    assert restored.cookies == ()
    assert list(restored.to_seed(require_ready=False).cookies) == []
    with pytest.raises(MissingSession, match="cookies"):
        restored.to_seed()


def test_v1_file_loads_and_is_saved_as_v3(tmp_path):
    legacy = {
        "schema": "sber-unofficial-session",
        "version": 1,
        "api_base": API_BASE,
        "web_base": WEB_BASE,
        "captured_at": "2026-01-01T00:00:00+00:00",
        "browser": {"headers": []},
        "cookies": [{
            "name": "UFS-TOKEN",
            "value": "fixture-v1-token",
            "domain": "online.sberbank.ru",
            "path": "/",
            "secure": True,
            "http_only": True,
            "host_only": False,
            "expires": 4_102_444_800,
        }],
    }
    legacy_path = tmp_path / "v1.json"
    legacy_path.write_text(json.dumps(legacy), encoding="utf-8")
    legacy_path.chmod(0o600)

    migrated = SessionBundle.load(legacy_path)
    v3_path = tmp_path / "v3.json"
    migrated.save(v3_path)
    stored = json.loads(v3_path.read_text(encoding="utf-8"))

    assert migrated.schema_version == 3
    assert migrated.deviceprint is None
    assert migrated.antifraud_deviceprint is None
    assert migrated.cookies[0] == CookieRecord(
        "UFS-TOKEN",
        "fixture-v1-token",
        "online.sberbank.ru",
        path="/",
        secure=True,
        http_only=True,
        host_only=False,
        expires=4_102_444_800,
    )
    assert stored["version"] == 3
    assert stored["deviceprint"] is None
    assert stored["antifraud_deviceprint"] is None


def test_v2_file_loads_and_is_saved_as_v3(tmp_path):
    current = SessionBundle(API_BASE, WEB_BASE, (), deviceprint="version=fixture")
    legacy = current._secret_payload()
    legacy["version"] = 2
    del legacy["antifraud_deviceprint"]
    path = tmp_path / "v2.json"
    path.write_text(json.dumps(legacy), encoding="utf-8")
    path.chmod(0o600)

    migrated = SessionBundle.load(path)

    assert migrated.schema_version == 3
    assert migrated.deviceprint == "version=fixture"
    assert migrated.antifraud_deviceprint is None


def test_antifraud_deviceprint_is_imported_from_private_har_without_logging_it(tmp_path):
    encoded = "version%3Dfixture%26opaque%3Dvalue"
    har = tmp_path / "mutation.har"
    har.write_text(json.dumps({
        "log": {
            "entries": [
                {
                    "request": {
                        "url": f"{API_BASE}/ufs-productdetail/rest/v1/changeProductName",
                        "method": "POST",
                        "headers": [{
                            "name": "rsa-antifraud-device-print",
                            "value": encoded,
                        }],
                    },
                    "response": {"headers": []},
                },
                {
                    "request": {
                        "url": f"{API_BASE}/unrelated",
                        "method": "POST",
                        "headers": [{
                            "name": "rsa-antifraud-device-print",
                            "value": "must-not-be-imported",
                        }],
                    },
                    "response": {"headers": []},
                },
            ]
        }
    }), encoding="utf-8")
    har.chmod(0o600)
    profile = SessionBundle(API_BASE, WEB_BASE, ())

    updated = profile.with_antifraud_from_har(har)

    assert updated.antifraud_deviceprint == encoded
    assert encoded not in repr(updated)
    assert encoded not in json.dumps(updated.redacted())
