#!/usr/bin/env python3
"""Extract JavaScript response bodies from a HAR without exporting secrets."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit


SAFE_SEGMENT = re.compile(r"[^A-Za-z0-9._-]+")
OPAQUE_SEGMENT = re.compile(r"(?:[0-9a-fA-F]{24,}|[A-Za-z0-9_-]{40,})")


def _is_sber_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    return host in {"sberbank.ru", "sber.ru"} or host.endswith((".sberbank.ru", ".sber.ru"))


def _javascript(entry: Mapping[str, Any]) -> bool:
    request = entry.get("request") if isinstance(entry.get("request"), Mapping) else {}
    response = entry.get("response") if isinstance(entry.get("response"), Mapping) else {}
    content = response.get("content") if isinstance(response.get("content"), Mapping) else {}
    path = urlsplit(str(request.get("url", ""))).path.lower()
    mime = str(content.get("mimeType", "")).lower()
    return path.endswith((".js", ".mjs")) or "javascript" in mime


def _body(content: Mapping[str, Any]) -> bytes | None:
    text = content.get("text")
    if not isinstance(text, str):
        return None
    if content.get("encoding") == "base64":
        try:
            return base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            return None
    return text.encode("utf-8")


def _relative_path(host: str, path: str, digest: str) -> Path:
    parts = []
    for raw in path.split("/"):
        if not raw or raw in {".", ".."}:
            continue
        segment = f"opaque-{digest[:12]}" if OPAQUE_SEGMENT.fullmatch(raw) else SAFE_SEGMENT.sub("_", raw)[:160]
        parts.append(segment or "_")
    if not parts:
        parts = [f"script-{digest[:12]}.js"]
    elif not parts[-1].lower().endswith((".js", ".mjs")):
        parts[-1] = f"{parts[-1][:120]}-{digest[:12]}.js"
    return Path(host, *parts)


def _manifest_path(path: str) -> str:
    return "/" + "/".join(
        "{redacted}" if OPAQUE_SEGMENT.fullmatch(segment) else segment
        for segment in path.split("/")
        if segment
    )


def extract(har_path: Path, output: Path) -> list[dict[str, Any]]:
    with har_path.open(encoding="utf-8") as file:
        har = json.load(file)
    entries = har.get("log", {}).get("entries", []) if isinstance(har, Mapping) else []
    if not isinstance(entries, list):
        raise ValueError("HAR log.entries отсутствует")

    output.mkdir(parents=True, exist_ok=True)
    manifest: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, Mapping) or not _javascript(entry):
            continue
        request = entry.get("request") if isinstance(entry.get("request"), Mapping) else {}
        response = entry.get("response") if isinstance(entry.get("response"), Mapping) else {}
        content = response.get("content") if isinstance(response.get("content"), Mapping) else {}
        parsed = urlsplit(str(request.get("url", "")))
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or not _is_sber_host(host):
            continue

        payload = _body(content)
        digest = hashlib.sha256(payload or b"").hexdigest() if payload is not None else None
        item: dict[str, Any] = {
            "url": f"https://{host}{_manifest_path(parsed.path)}",
            "status": response.get("status"),
            "mime": content.get("mimeType"),
            "encoding": content.get("encoding"),
            "embedded": payload is not None,
            "size": len(payload) if payload is not None else 0,
            "sha256": digest,
            "file": None,
        }
        if payload is not None and digest is not None:
            relative = _relative_path(host, parsed.path, digest)
            target = output / relative
            if target.exists() and target.read_bytes() != payload:
                target = target.with_name(f"{target.stem}-{digest[:12]}{target.suffix}")
                relative = target.relative_to(output)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
            item["file"] = relative.as_posix()
        manifest.append(item)

    (output / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("har", type=Path)
    parser.add_argument("--output", type=Path, default=Path("work/har-js"))
    args = parser.parse_args()
    manifest = extract(args.har, args.output)
    print(json.dumps({
        "scripts": len(manifest),
        "embedded": sum(item["embedded"] for item in manifest),
        "missing": sum(not item["embedded"] for item in manifest),
        "bytes": sum(item["size"] for item in manifest),
        "output": str(args.output.resolve()),
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
