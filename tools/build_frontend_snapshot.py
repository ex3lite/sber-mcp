#!/usr/bin/env python3
"""Build a secret-free static frontend snapshot from one or more HAR files."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import ssl
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from tools.extract_har_js import _body


MAX_ASSET_BYTES = 128 * 1024 * 1024
SAFE_SEGMENT = re.compile(r"[^A-Za-z0-9._%-]+")
SOURCE_MAP = re.compile(r"(?:^|[\r\n])\s*//[#@]\s*sourceMappingURL=([^\s]+)")
CSS_URL = re.compile(r"url\(\s*(['\"]?)([^)'\"]+)\1\s*\)", re.IGNORECASE)
NONCE = re.compile(r"\s+nonce=(['\"])[^'\"]*\1", re.IGNORECASE)
CSP_NONCE = re.compile(r"(['\"])nonce-[^'\"]+\1", re.IGNORECASE)
STARTUP_NUID = re.compile(r"((?:['\"]nuid['\"]\s*:\s*))(['\"])[^'\"]+\2", re.IGNORECASE)
WAF_SCRIPT = re.compile(
    r"<script\b[^>]*\bsrc=(['\"])/TS[^'\"]*\1[^>]*>\s*</script>",
    re.IGNORECASE,
)

SCRIPT_EXTENSIONS = {".js", ".mjs"}
FONT_EXTENSIONS = {".woff", ".woff2", ".ttf", ".otf"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico"}
DYNAMIC_RESOURCE_TYPES = {"xhr", "fetch", "preflight", "websocket"}
STATIC_SEEDS = {
    "https://esa-res.online.sberbank.ru/ESA/sbol/r-95.0.0/index.js": "prior_local_download_log",
}


@dataclass(slots=True)
class Candidate:
    url: str
    kind: str
    har_sources: set[str] = field(default_factory=set)
    discovered_from: set[str] = field(default_factory=set)
    payload: bytes | None = field(default=None, repr=False)
    status: int | None = None
    content_type: str | None = None
    source: str | None = None
    error: str | None = None
    sanitized: tuple[str, ...] = ()
    attempted: bool = False
    har_hashes: set[str] = field(default_factory=set)
    seed_provenance: str | None = None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _canonical_url(raw_url: str) -> str | None:
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError:
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username
        or parsed.password
        or port not in (None, 443)
    ):
        return None
    decoded_parts = [unquote(part) for part in parsed.path.split("/")]
    if any(part in {".", ".."} for part in decoded_parts):
        return None
    return urlunsplit(("https", host, parsed.path or "/", "", ""))


def _kind_for_url(url: str) -> str | None:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path
    lower_path = path.lower()
    suffix = PurePosixPath(lower_path).suffix

    if host == "online.sberbank.ru":
        if lower_path == "/app/main":
            return "html"
        if lower_path == "/favicon.ico":
            return "image"
        return None
    if host == "pl-res.online.sberbank.ru":
        pass
    elif host in {"cms-res.online.sberbank.ru", "cms-res-web.online.sberbank.ru"}:
        if not lower_path.startswith("/plsbol/"):
            return None
    elif host == "esa-res.online.sberbank.ru":
        if not lower_path.startswith(("/esa/common/", "/esa/sbol/")):
            return None
    elif host == "node6.vito.sber.ru":
        if not lower_path.startswith("/jstag/managed/"):
            return None
    else:
        return None

    if suffix in SCRIPT_EXTENSIONS:
        return "script"
    if suffix == ".css":
        return "stylesheet"
    if suffix == ".map":
        return "source-map"
    if suffix in FONT_EXTENSIONS:
        return "font"
    if suffix in IMAGE_EXTENSIONS:
        return "image"
    if lower_path.endswith("/manifest.json"):
        return "manifest"
    return None


def _sanitize_html(payload: bytes) -> tuple[bytes, tuple[str, ...]]:
    text = payload.decode("utf-8", errors="strict")
    sanitized: list[str] = []
    text, count = WAF_SCRIPT.subn("", text)
    if count:
        sanitized.append("dynamic_waf_script")
    text, count = NONCE.subn("", text)
    if count:
        sanitized.append("csp_nonce_attributes")
    text, count = CSP_NONCE.subn("'nonce-redacted'", text)
    if count:
        sanitized.append("csp_nonce_policy")
    text, count = STARTUP_NUID.subn(r'\1"redacted"', text)
    if count:
        sanitized.append("startup_nuid")
    return text.encode("utf-8"), tuple(sanitized)


def _valid_payload(kind: str, content_type: str, payload: bytes) -> bool:
    if not payload or len(payload) > MAX_ASSET_BYTES:
        return False
    mime = content_type.lower().split(";", 1)[0].strip()
    leading = payload.lstrip()[:64].lower()
    if kind == "html":
        return mime in {"text/html", "application/xhtml+xml"} and leading.startswith((b"<!doctype", b"<html"))
    if leading.startswith((b"<!doctype", b"<html")):
        return False
    if kind == "script":
        return "javascript" in mime or mime in {"text/plain", "application/octet-stream"}
    if kind == "stylesheet":
        return mime in {"text/css", "text/plain", "application/octet-stream"}
    if kind == "font":
        return payload[:4] in {b"wOFF", b"wOF2", b"OTTO", b"ttcf", b"\x00\x01\x00\x00"}
    if kind == "image":
        return mime.startswith("image/")
    if kind in {"manifest", "source-map"}:
        try:
            value = json.loads(payload)
        except (UnicodeError, json.JSONDecodeError):
            return False
        return isinstance(value, Mapping) and (kind == "manifest" or isinstance(value.get("version"), int))
    return False


def _candidate_path(candidate: Candidate) -> Path:
    parsed = urlsplit(candidate.url)
    parts: list[str] = []
    for raw in parsed.path.split("/"):
        if not raw:
            continue
        part = SAFE_SEGMENT.sub("_", raw)[:180]
        parts.append(part or "_")
    if candidate.kind == "html" and (not parts or not PurePosixPath(parts[-1]).suffix):
        parts.append("index.html")
    return Path("assets", parsed.hostname or "unknown", *parts)


def _resource_type(entry: Mapping[str, Any]) -> str:
    value = entry.get("_resourceType")
    if not value and isinstance(entry.get("request"), Mapping):
        value = entry["request"].get("_resourceType")
    return str(value or "").lower()


def _load_hars(hars: list[Path]) -> tuple[dict[str, Candidate], Counter[str]]:
    candidates: dict[str, Candidate] = {}
    excluded: Counter[str] = Counter()
    for har_path in hars:
        with har_path.open(encoding="utf-8") as file:
            har = json.load(file)
        entries = har.get("log", {}).get("entries", []) if isinstance(har, Mapping) else []
        if not isinstance(entries, list):
            raise ValueError(f"HAR log.entries отсутствует: {har_path}")
        for entry in entries:
            if not isinstance(entry, Mapping):
                excluded["malformed_entry"] += 1
                continue
            request = entry.get("request") if isinstance(entry.get("request"), Mapping) else {}
            if request.get("method") != "GET":
                excluded["non_get"] += 1
                continue
            resource_type = _resource_type(entry)
            if resource_type in DYNAMIC_RESOURCE_TYPES:
                excluded["dynamic_resource_type"] += 1
                continue
            url = _canonical_url(str(request.get("url", "")))
            kind = _kind_for_url(url) if url else None
            if not url or not kind:
                excluded["non_frontend_url"] += 1
                continue

            response = entry.get("response") if isinstance(entry.get("response"), Mapping) else {}
            content = response.get("content") if isinstance(response.get("content"), Mapping) else {}
            status = response.get("status") if isinstance(response.get("status"), int) else None
            content_type = str(content.get("mimeType") or "").strip()
            candidate = candidates.setdefault(url, Candidate(url, kind))
            candidate.har_sources.add(har_path.name)
            if candidate.status is None:
                candidate.status = status
            if not candidate.content_type and content_type:
                candidate.content_type = content_type

            payload = _body(content)
            if payload is None or status != 200:
                continue
            sanitized: tuple[str, ...] = ()
            if kind == "html":
                try:
                    payload, sanitized = _sanitize_html(payload)
                except UnicodeError:
                    excluded["invalid_html"] += 1
                    continue
            if not _valid_payload(kind, content_type, payload):
                excluded["invalid_static_body"] += 1
                continue
            digest = hashlib.sha256(payload).hexdigest()
            candidate.har_hashes.add(digest)
            # Input order is chronological: prefer the last valid capture.
            candidate.payload = payload
            candidate.status = status
            candidate.content_type = content_type
            candidate.source = f"har:{har_path.name}"
            candidate.error = None
            candidate.sanitized = sanitized
    return candidates, excluded


def _add_discovered(candidates: dict[str, Candidate]) -> int:
    added = 0
    for candidate in list(candidates.values()):
        if candidate.payload is None or candidate.kind not in {"script", "stylesheet"}:
            continue
        try:
            text = candidate.payload.decode("utf-8")
        except UnicodeError:
            continue
        references: list[str] = []
        if candidate.kind == "script":
            references.extend(match.group(1).strip("'\"") for match in SOURCE_MAP.finditer(text))
        else:
            references.extend(match.group(2).strip() for match in CSS_URL.finditer(text))
        for reference in references:
            if not reference or reference.startswith(("data:", "blob:")):
                continue
            url = _canonical_url(urljoin(candidate.url, reference))
            kind = _kind_for_url(url) if url else None
            if not url or not kind or (candidate.kind == "script" and kind != "source-map"):
                continue
            if url not in candidates:
                candidates[url] = Candidate(url, kind)
                added += 1
            candidates[url].discovered_from.add(candidate.url)
    return added


def _fetch(candidate: Candidate, opener, timeout: float) -> None:  # noqa: ANN001
    candidate.attempted = True
    request = Request(
        candidate.url,
        method="GET",
        headers={
            "Accept": "*/*",
            "User-Agent": "static-frontend-archiver/1.0",
        },
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            content_type = response.headers.get_content_type()
            payload = response.read(MAX_ASSET_BYTES + 1)
    except HTTPError as error:
        candidate.status = error.code
        candidate.source = "network"
        candidate.error = f"http_{error.code}"
        return
    except (URLError, TimeoutError, OSError):
        candidate.source = "network"
        candidate.error = "network_error"
        return
    candidate.status = status
    candidate.content_type = content_type
    candidate.source = "network"
    if status != 200 or not _valid_payload(candidate.kind, content_type, payload):
        candidate.error = "invalid_static_response"
        return
    sanitized: tuple[str, ...] = ()
    if candidate.kind == "html":
        try:
            payload, sanitized = _sanitize_html(payload)
        except UnicodeError:
            candidate.error = "invalid_html"
            return
    candidate.payload = payload
    candidate.sanitized = sanitized
    candidate.error = None


def build_snapshot(
    hars: list[Path],
    output: Path,
    *,
    fetch: bool = False,
    source_maps: bool = True,
    timeout: float = 20.0,
) -> dict[str, Any]:
    candidates, excluded = _load_hars(hars)
    for raw_url, provenance in STATIC_SEEDS.items():
        url = _canonical_url(raw_url)
        kind = _kind_for_url(url) if url else None
        if not url or not kind:
            raise ValueError(f"некорректный статический seed URL: {raw_url}")
        candidate = candidates.setdefault(url, Candidate(url, kind))
        candidate.seed_provenance = provenance
    if source_maps:
        _add_discovered(candidates)

    if fetch:
        opener = build_opener(
            ProxyHandler({}),
            NoRedirect(),
            HTTPSHandler(context=ssl.create_default_context()),
        )
        while True:
            pending = [item for item in candidates.values() if item.payload is None and not item.attempted]
            if not pending:
                break
            for candidate in pending:
                _fetch(candidate, opener, timeout)
            if not source_maps or not _add_discovered(candidates):
                break

    assets_root = output / "assets"
    if assets_root.is_symlink():
        raise ValueError("output/assets не должен быть symlink")
    if assets_root.exists():
        shutil.rmtree(assets_root)
    assets_root.mkdir(parents=True, exist_ok=True)

    assets: list[dict[str, Any]] = []
    for candidate in sorted(candidates.values(), key=lambda item: item.url):
        digest = hashlib.sha256(candidate.payload).hexdigest() if candidate.payload is not None else None
        relative: Path | None = None
        if candidate.payload is not None:
            relative = _candidate_path(candidate)
            target = output / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(candidate.payload)
        assets.append({
            "url": candidate.url,
            "status": candidate.status,
            "content_type": candidate.content_type,
            "source": candidate.source or "har-reference",
            "sha256": digest,
            "bytes": len(candidate.payload) if candidate.payload is not None else 0,
            "file": relative.as_posix() if relative else None,
            "kind": candidate.kind,
            "har_sources": sorted(candidate.har_sources),
            "discovered_from": sorted(candidate.discovered_from),
            "sanitized": list(candidate.sanitized),
            "har_variants": len(candidate.har_hashes),
            "seed_provenance": candidate.seed_provenance,
            "error": candidate.error,
        })

    downloaded = [item for item in assets if item["file"]]
    manifest = {
        "schema": "sber-static-frontend-snapshot-v1",
        "har_sources": [path.name for path in hars],
        "policy": {
            "methods": ["GET"],
            "copied_request_headers": False,
            "copied_cookies": False,
            "copied_xhr_or_api_bodies": False,
            "query_strings_preserved": False,
            "network_redirects": False,
        },
        "summary": {
            "assets": len(assets),
            "downloaded": len(downloaded),
            "missing": len(assets) - len(downloaded),
            "bytes": sum(item["bytes"] for item in downloaded),
            "by_kind": dict(sorted(Counter(item["kind"] for item in downloaded).items())),
            "by_source": dict(sorted(Counter(item["source"] for item in downloaded).items())),
            "excluded_har_entries": dict(sorted(excluded.items())),
        },
        "assets": assets,
    }
    output.mkdir(parents=True, exist_ok=True)
    (output / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hars", nargs="+", type=Path)
    parser.add_argument("--output", type=Path, default=Path("original_source_client"))
    parser.add_argument("--fetch", action="store_true", help="GET missing safe static assets without cookies or redirects")
    parser.add_argument("--no-source-maps", action="store_true")
    parser.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args()
    manifest = build_snapshot(
        args.hars,
        args.output,
        fetch=args.fetch,
        source_maps=not args.no_source_maps,
        timeout=args.timeout,
    )
    print(json.dumps(manifest["summary"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
