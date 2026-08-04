#!/usr/bin/env python3
"""Controlled read-only auth minimization; never prints cookie or API values."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import stat
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from sber_unofficial._http import OPERATIONS_PATH, PRODUCTS_PATH, inspect_har
from sber_unofficial import (
    ApiError,
    AsyncSberClient,
    AuthenticationExpired,
    BrowserProfile,
    CookieRecord,
    MissingSession,
    SessionBundle,
    TransportError,
)
from sber_unofficial.transport import CurlAsyncTransport, ResponseLike


AUTH_NAMES = ("UFS-SESSION", "UFS-TOKEN", "SWJSESSIONID")
MAX_COOKIE_EXPORT_BYTES = 2 * 1024 * 1024


class RecordingTransport:
    def __init__(self, bundle: SessionBundle):
        self._transport = CurlAsyncTransport(bundle, max_clients=1)
        self.last_status: int | None = None

    async def post(
        self,
        url: str,
        *,
        json: Mapping[str, Any],
        accept_encoding: str,
    ) -> ResponseLike:
        self.last_status = None
        response = await self._transport.post(
            url,
            json=json,
            accept_encoding=accept_encoding,
        )
        self.last_status = response.status_code
        return response

    def cookie_jar(self):
        return self._transport.cookie_jar()

    async def aclose(self) -> None:
        await self._transport.aclose()


def _validate_private_file(path: Path, *, max_bytes: int | None = None) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError(f"{path.name} должен быть обычным приватным файлом mode 0600")
    if max_bytes is not None and info.st_size > max_bytes:
        raise ValueError(f"{path.name} неожиданно велик")


def load_bundle(har_path: Path, cookie_path: Path) -> SessionBundle:
    _validate_private_file(har_path)
    _validate_private_file(cookie_path, max_bytes=MAX_COOKIE_EXPORT_BYTES)
    payload = json.loads(cookie_path.read_text(encoding="utf-8"))
    if not isinstance(payload, list) or not 1 <= len(payload) <= 256:
        raise ValueError("Chrome cookie export должен быть непустым JSON array")

    records: list[CookieRecord] = []
    for item in payload:
        if not isinstance(item, Mapping):
            raise ValueError("некорректная запись Chrome cookie export")
        domain = item.get("domain")
        name = item.get("name")
        value = item.get("value")
        path = item.get("path", "/")
        if not all(isinstance(part, str) for part in (domain, name, value, path)):
            raise ValueError("Chrome cookie export содержит некорректные поля")
        expires = item.get("expirationDate")
        records.append(
            CookieRecord(
                name=name,
                value=value,
                domain=domain,
                path=path,
                secure=bool(item.get("secure", False)),
                http_only=bool(item.get("httpOnly", False)),
                host_only=bool(item.get("hostOnly", not domain.startswith("."))),
                expires=None if item.get("session", False) or expires is None else int(expires),
            )
        )

    inspection, _ = inspect_har(har_path)
    if not inspection.api_base or not inspection.web_base:
        raise MissingSession("HAR не содержит текущие API/web hosts")
    return SessionBundle(
        api_base=inspection.api_base,
        web_base=inspection.web_base,
        cookies=tuple(records),
        browser=BrowserProfile.from_mapping(inspection.observed_headers),
    )


def _snapshot(bundle: SessionBundle) -> dict[tuple[str, str, str], str]:
    return {(cookie.name, cookie.domain, cookie.path): cookie.value for cookie in bundle.cookies}


def _delta(before: SessionBundle, after: SessionBundle | None) -> dict[str, list[str]]:
    if after is None:
        return {"added": [], "removed": [], "rotated": []}
    old = _snapshot(before)
    new = _snapshot(after)
    return {
        "added": sorted({key[0] for key in new.keys() - old.keys()}),
        "removed": sorted({key[0] for key in old.keys() - new.keys()}),
        "rotated": sorted({key[0] for key in old.keys() & new.keys() if old[key] != new[key]}),
    }


async def run_probe(label: str, bundle: SessionBundle) -> tuple[dict[str, Any], SessionBundle | None]:
    transport = RecordingTransport(bundle)
    client = AsyncSberClient(bundle, transport=transport)
    steps: list[dict[str, Any]] = []
    outcome = "ok"
    calls = (
        ("products", lambda: client.products.get(force_update=False)),
        ("operations", lambda: client.operations.page(limit=1)),
    )
    try:
        for step_name, call in calls:
            started = time.monotonic()
            step_outcome = "ok"
            try:
                await call()
            except AuthenticationExpired:
                step_outcome = "auth_rejected"
            except ApiError:
                step_outcome = "api_error"
            except TransportError:
                step_outcome = "transport_error"
            except Exception:
                step_outcome = "internal_error"
            steps.append(
                {
                    "step": step_name,
                    "outcome": step_outcome,
                    "http_status": transport.last_status,
                    "elapsed_ms": round((time.monotonic() - started) * 1000),
                }
            )
            if step_outcome != "ok":
                outcome = step_outcome
                break
            await asyncio.sleep(0.35)
        try:
            updated = bundle.with_cookie_jar(transport.cookie_jar())
        except MissingSession:
            updated = None
    finally:
        await client.aclose()
    return {
        "label": label,
        "outcome": outcome,
        "steps": steps,
        "cookies": _delta(bundle, updated),
    }, updated


def _auth_subset(bundle: SessionBundle, names: set[str]) -> SessionBundle:
    cookies = tuple(
        cookie
        for cookie in bundle.cookies
        if cookie.name in names
        and cookie.domain == "online.sberbank.ru"
        and cookie.path == "/"
        and cookie.secure
        and not cookie.host_only
    )
    found = {cookie.name for cookie in cookies}
    if found != names:
        raise MissingSession(f"не хватает auth cookies: {', '.join(sorted(names - found))}")
    return replace(bundle, cookies=cookies)


def _merge_rotation(
    canonical: SessionBundle,
    probe_before: SessionBundle,
    probe_after: SessionBundle,
) -> SessionBundle:
    records = {(cookie.name, cookie.domain, cookie.path): cookie for cookie in canonical.cookies}
    before_keys = set(_snapshot(probe_before))
    after = {(cookie.name, cookie.domain, cookie.path): cookie for cookie in probe_after.cookies}
    for removed in before_keys - after.keys():
        records.pop(removed, None)
    records.update(after)
    return replace(canonical, cookies=tuple(records[key] for key in sorted(records)))


def _record_sends(cookie: CookieRecord, url: str) -> bool:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    domain_match = host == cookie.domain or (
        not cookie.host_only and host.endswith(f".{cookie.domain}")
    )
    request_path = parsed.path or "/"
    path_match = request_path == cookie.path or (
        request_path.startswith(cookie.path)
        and (cookie.path.endswith("/") or request_path[len(cookie.path) :].startswith("/"))
    )
    return domain_match and path_match and (not cookie.secure or parsed.scheme == "https")


async def experiment(source: SessionBundle, delay: float) -> dict[str, Any]:
    urls = (
        f"{source.api_base}{PRODUCTS_PATH}",
        f"{source.api_base}{OPERATIONS_PATH}",
    )
    report: dict[str, Any] = {
        "source_cookie_count": len(source.cookies),
        "scope_matching_cookie_names": sorted(
            {cookie.name for cookie in source.cookies if all(_record_sends(cookie, url) for url in urls)}
        ),
        "runs": [],
        "exact_three": "not_tested",
        "leave_one_out": {},
        "completed": False,
    }

    control, canonical = await run_probe("control_full", source)
    report["runs"].append(control)
    if control["outcome"] != "ok" or canonical is None:
        return report

    await asyncio.sleep(delay)
    exact_before = _auth_subset(canonical, set(AUTH_NAMES))
    exact, exact_after = await run_probe("candidate_exact_three", exact_before)
    report["runs"].append(exact)
    if exact["outcome"] == "ok" and exact_after is not None:
        canonical = _merge_rotation(canonical, exact_before, exact_after)

    await asyncio.sleep(delay)
    post_exact, post_exact_bundle = await run_probe("control_after_exact_three", canonical)
    report["runs"].append(post_exact)
    if exact["outcome"] != "ok" or post_exact["outcome"] != "ok" or post_exact_bundle is None:
        report["exact_three"] = "rejected" if exact["outcome"] == "auth_rejected" else "inconclusive"
        return report
    report["exact_three"] = "confirmed_for_this_session"
    canonical = post_exact_bundle

    for missing in AUTH_NAMES:
        await asyncio.sleep(delay)
        names = set(AUTH_NAMES) - {missing}
        variant_before = _auth_subset(canonical, names)
        variant, variant_after = await run_probe(f"without_{missing}", variant_before)
        report["runs"].append(variant)
        if variant["outcome"] == "ok" and variant_after is not None:
            canonical = _merge_rotation(canonical, variant_before, variant_after)

        await asyncio.sleep(delay)
        control_after, control_bundle = await run_probe(f"control_after_without_{missing}", canonical)
        report["runs"].append(control_after)
        if control_after["outcome"] != "ok" or control_bundle is None:
            report["leave_one_out"][missing] = "inconclusive_control_failed"
            return report
        canonical = control_bundle
        if variant["outcome"] == "auth_rejected":
            report["leave_one_out"][missing] = "required_for_this_session"
        elif variant["outcome"] == "ok":
            report["leave_one_out"][missing] = "not_required_for_this_session"
        else:
            report["leave_one_out"][missing] = "inconclusive"
            return report

    report["completed"] = True
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--har", type=Path, required=True)
    parser.add_argument("--cookies-json", type=Path, required=True)
    parser.add_argument("--api-base")
    parser.add_argument("--default-browser-profile", action="store_true")
    parser.add_argument("--delay", type=float, default=1.25)
    parser.add_argument("--confirm-read-only", action="store_true")
    args = parser.parse_args()
    if not args.confirm_read_only:
        parser.error("нужен явный --confirm-read-only")
    if not 0.5 <= args.delay <= 10:
        parser.error("--delay должен быть от 0.5 до 10 секунд")
    try:
        source = load_bundle(args.har, args.cookies_json)
        source = replace(
            source,
            api_base=args.api_base or source.api_base,
            browser=BrowserProfile() if args.default_browser_profile else source.browser,
        )
        report = asyncio.run(experiment(source, args.delay))
    except Exception as error:
        parser.exit(2, f"probe setup failed: {type(error).__name__}\n")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
