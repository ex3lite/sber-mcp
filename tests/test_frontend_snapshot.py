from __future__ import annotations

import base64
import json

from tools.build_frontend_snapshot import build_snapshot


def _entry(method, url, resource_type, mime, body, *, status=200):
    encoded = base64.b64encode(body).decode() if isinstance(body, bytes) else body
    return {
        "_resourceType": resource_type,
        "request": {
            "method": method,
            "url": url,
            "headers": [{"name": "Cookie", "value": "must-not-leak"}],
            "cookies": [{"name": "SID", "value": "must-not-leak"}],
        },
        "response": {
            "status": status,
            "content": {"mimeType": mime, "text": encoded, "encoding": "base64" if isinstance(body, bytes) else None},
        },
    }


def test_snapshot_keeps_static_get_and_drops_dynamic_secrets(tmp_path):
    har = tmp_path / "capture.har"
    har.write_text(json.dumps({"log": {"entries": [
        _entry("GET", "https://pl-res.online.sberbank.ru/pkg/1/index.js?token=bad", "script", "application/javascript", "console.log(1)"),
        _entry("GET", "https://online.sberbank.ru/app/main", "document", "text/html", '<!doctype html><meta http-equiv="Content-Security-Policy" content="script-src \'nonce-policy-secret\'"><script nonce="secret-nonce" src="/TSbd/secret"></script><script>startup({"nuid":"startup-secret-value"})</script><main>ok</main>'),
        _entry("GET", "https://web-node2.online.sberbank.ru/api/private", "xhr", "application/json", '{"secret":"api-secret"}'),
        _entry("POST", "https://pl-res.online.sberbank.ru/pkg/1/post.js", "script", "application/javascript", "post-secret"),
        _entry("GET", "https://avatars-web.online.sberbank.ru/UFSAVATAR/private.jpeg", "image", "image/jpeg", b"avatar-secret"),
    ]}}), encoding="utf-8")

    output = tmp_path / "snapshot"
    manifest = build_snapshot([har], output)
    joined = b"\n".join(path.read_bytes() for path in (output / "assets").rglob("*") if path.is_file())

    assert manifest["summary"]["downloaded"] == 2
    assert b"console.log(1)" in joined and b"<main>ok</main>" in joined
    assert b"must-not-leak" not in joined
    assert b"api-secret" not in joined and b"post-secret" not in joined and b"avatar-secret" not in joined
    assert b"secret-nonce" not in joined and b"policy-secret" not in joined
    assert b"startup-secret-value" not in joined and b"/TSbd/secret" not in joined
    assert all("?" not in item["url"] for item in manifest["assets"])
    manifest_text = (output / "manifest.json").read_text()
    assert "must-not-leak" not in manifest_text and "api-secret" not in manifest_text
