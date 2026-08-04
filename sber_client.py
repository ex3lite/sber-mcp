#!/usr/bin/env python3
"""Deprecated compatibility shim: legacy read-only sync client.

The shared HTTP primitives now live in :mod:`sber_unofficial._http` and the
offline parser in :mod:`sber_unofficial.models` / :mod:`sber_unofficial.har`.
This module is no longer shipped
in the wheel; it is kept only for the repository's own tests and any out-of-tree
scripts. Importing it now imports ``sber_unofficial`` (and therefore
curl_cffi/certifi) eagerly.
"""

from __future__ import annotations

import argparse
import json
import time as clock
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any, Mapping, Protocol

from sber_unofficial._http import (
    CANONICAL_HEADER_NAMES,
    CHANGE_PRODUCT_NAME_PATH,
    CONFIRMATION_WORKFLOW_PATH,
    HarInspection,
    ME2ME_WORKFLOW_PATH,
    MOSCOW,
    MUTATION_PATHS,
    OBSERVED_HEADER_NAMES,
    OPERATIONS_PATH,
    PRODUCTS_PATH,
    READ_PATHS,
    RESOURCE,
    SessionSeed,
    WARMUP_DEBOUNCE_SECONDS,
    WARMUP_PATH,
    _api_base_from_main_html,
    _apply_cookie,
    _browser_headers,
    _cookie,
    _default_from,
    _host_allowed,
    _impersonation_profile,
    _merge_cookies,
    _online_url,
    _private_file,
    _request_datetime,
    _request_moment,
    _session_cookies_ready,
    _set_cookie_header,
    _ufs_host_from_app_shell,
    inspect_har,
    load_netscape_cookies,
    seed_from_files,
    seed_from_har,
)
from sber_unofficial.errors import (
    ApiError,
    AuthenticationExpired,
    InsecureSessionFile,
    MissingSession,
    SberError as SberClientError,
)
from sber_unofficial.models import (
    Account,
    Card,
    Operation,
    _write_private_json,
    parse_operations,
    parse_products,
)

__all__ = [
    "Account",
    "ApiError",
    "AuthenticationExpired",
    "CANONICAL_HEADER_NAMES",
    "CHANGE_PRODUCT_NAME_PATH",
    "CONFIRMATION_WORKFLOW_PATH",
    "Card",
    "HarInspection",
    "InsecureSessionFile",
    "ME2ME_WORKFLOW_PATH",
    "MOSCOW",
    "MUTATION_PATHS",
    "MissingSession",
    "OBSERVED_HEADER_NAMES",
    "OPERATIONS_PATH",
    "Operation",
    "OperationsPage",
    "PRODUCTS_PATH",
    "READ_PATHS",
    "RESOURCE",
    "ResponseLike",
    "SberClient",
    "SberClientError",
    "SessionLike",
    "SessionSeed",
    "WARMUP_DEBOUNCE_SECONDS",
    "WARMUP_PATH",
    "_api_base_from_main_html",
    "_apply_cookie",
    "_browser_headers",
    "_cookie",
    "_default_from",
    "_host_allowed",
    "_impersonation_profile",
    "_make_session",
    "_merge_cookies",
    "_online_url",
    "_private_file",
    "_request_datetime",
    "_request_moment",
    "_session_cookies_ready",
    "_set_cookie_header",
    "_ufs_host_from_app_shell",
    "_write_private_json",
    "inspect_har",
    "load_netscape_cookies",
    "main",
    "parse_operations",
    "parse_products",
    "seed_from_files",
    "seed_from_har",
]

class ResponseLike(Protocol):
    status_code: int
    headers: Mapping[str, str]

    def json(self) -> Any: ...


class SessionLike(Protocol):
    def post(self, url: str, **kwargs: Any) -> ResponseLike: ...
    def close(self) -> None: ...

@dataclass(slots=True)
class OperationsPage:
    operations: list[Operation]
    next_offset: int | None

def _make_session(seed: SessionSeed) -> SessionLike:
    try:
        from certifi import where as certifi_where
        from curl_cffi import CurlOpt
        from curl_cffi.requests import Session
    except ModuleNotFoundError as error:
        raise SberClientError("curl_cffi не установлен; выполните uv sync") from error
    ca_bundle = certifi_where()
    return Session(
        cookies=seed.cookies,
        headers=_browser_headers(seed),
        impersonate=_impersonation_profile(seed.observed_headers),
        default_headers="user-agent" not in seed.observed_headers,
        http_version="v2",
        timeout=(5, 25),
        trust_env=False,
        allow_redirects=False,
        retry=2,
        # curl_cffi 0.15 stores trust_env but does not use it. Empty CURLOPT_PROXY
        # explicitly prevents libcurl from honoring HTTP(S)_PROXY on its own.
        curl_options={CurlOpt.PROXY: ""},
        # An explicit bundle is intentional: curl_cffi 0.15 otherwise honors
        # REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE/SSL_CERT_FILE from the environment.
        verify=ca_bundle,
    )

class SberClient:
    def __init__(self, seed: SessionSeed, session: SessionLike | None = None):
        if not _online_url(seed.api_base) or not _online_url(seed.web_base):
            raise ValueError("разрешены только HTTPS-хосты online.sberbank.ru")
        self.seed = seed
        self._session = session or _make_session(seed)
        self._last_warmup = clock.monotonic()

    @classmethod
    def from_har(cls, path: Path, cookies: Path | None = None) -> "SberClient":
        return cls(seed_from_files(path, cookies))

    def __enter__(self) -> "SberClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def close(self) -> None:
        self._session.close()

    def _post(self, base: str, path: str, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        if path not in READ_PATHS and path != WARMUP_PATH:
            raise ValueError(f"endpoint не входит в read-only allowlist: {path}")
        if path in READ_PATHS and clock.monotonic() - self._last_warmup >= WARMUP_DEBOUNCE_SECONDS:
            self.warm_up()
        response = self._session.post(
            f"{base.rstrip('/')}{path}",
            json=dict(payload),
            accept_encoding="gzip, deflate, br, zstd",
        )
        if response.status_code in (301, 302, 303, 307, 308, 401, 403):
            raise AuthenticationExpired("сессия СберБанк Онлайн истекла или отклонена")
        if path == WARMUP_PATH and response.status_code in (200, 204):
            content_type = next(
                (str(value).lower() for name, value in response.headers.items() if str(name).lower() == "content-type"),
                "",
            )
            if "text/html" in content_type:
                raise AuthenticationExpired("warmUpSession вернул страницу входа")
            return {}
        if response.status_code != 200:
            raise ApiError(f"Сбер вернул HTTP {response.status_code}")
        try:
            data = response.json()
        except Exception as error:
            raise AuthenticationExpired("вместо JSON получен ответ страницы входа") from error
        if not isinstance(data, Mapping):
            raise ApiError("ожидался JSON object")
        success = data.get("success")
        if path != WARMUP_PATH and not (success is True or success == "true"):
            code = data.get("error", {}).get("code") if isinstance(data.get("error"), Mapping) else None
            raise ApiError(f"API success=false{f', code={code}' if code else ''}")
        return data

    def warm_up(self) -> None:
        self._post(self.seed.web_base, WARMUP_PATH, {})
        self._last_warmup = clock.monotonic()

    def products(self, *, force_update: bool = False) -> tuple[list[Account], list[Card]]:
        payload = self._post(
            self.seed.api_base,
            PRODUCTS_PATH,
            {"withData": True, "forceUpdate": bool(force_update)},
        )
        return parse_products(payload)

    def operations_page(
        self,
        *,
        resource: str | None = None,
        offset: int = 0,
        limit: int = 30,
        from_: date | datetime | None = None,
        to: date | datetime | None = None,
    ) -> OperationsPage:
        if resource is not None and not RESOURCE.fullmatch(resource):
            raise ValueError(
                "resource должен иметь вид card:<id>, ct-account:<id> или account:<id>"
            )
        if offset < 0 or not 1 <= limit <= 100:
            raise ValueError("offset >= 0, limit от 1 до 100")
        if from_ and to and _request_moment(from_) > _request_moment(to, end=True):
            raise ValueError("from_ должен быть не позже to")

        if from_ is None and to is None:
            from_ = _default_from()

        body: dict[str, Any] = {
            "paginationOffset": offset,
            "paginationSize": limit + 1,
            "showHidden": False,
            "showNotTransactionBonuses": True,
            "showOpenBanking": True,
        }
        if from_:
            body["from"] = _request_datetime(from_)
        if to:
            body["to"] = _request_datetime(to, end=True)
        if resource:
            body["usedResource"] = [resource]

        payload = self._post(self.seed.api_base, OPERATIONS_PATH, body)
        operations = parse_operations(payload, [resource] if resource else [])
        if any(not operation.id for operation in operations):
            raise ApiError("операция без обязательного uohId; история не может быть собрана без потерь")
        has_next = len(operations) > limit
        return OperationsPage(
            operations=operations[:limit],
            next_offset=offset + limit if has_next else None,
        )

    def operations(
        self,
        *,
        resource: str | None = None,
        limit: int = 30,
        from_: date | datetime | None = None,
        to: date | datetime | None = None,
        max_pages: int = 100,
    ) -> list[Operation]:
        by_id: dict[str, Operation] = {}
        offset = 0
        if from_ is None and to is None:
            from_ = _default_from()
        for _ in range(max_pages):
            page = self.operations_page(
                resource=resource,
                offset=offset,
                limit=limit,
                from_=from_,
                to=to,
            )
            for operation in page.operations:
                if operation.id:
                    by_id[operation.id] = operation
            if page.next_offset is None:
                return sorted(by_id.values(), key=lambda item: item.date, reverse=True)
            offset = page.next_offset
        raise ApiError(f"достигнут защитный предел max_pages={max_pages}")


def _date_arg(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("дата должна быть YYYY-MM-DD") from error


def _inspection_dict(inspection: HarInspection) -> dict[str, Any]:
    return {
        "api_base": inspection.api_base,
        "web_base": inspection.web_base,
        "cookie_count": inspection.cookie_count,
        "has_sensitive_session": inspection.has_sensitive_session,
        "target_request_count": inspection.target_request_count,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    inspect_parser = commands.add_parser("inspect-har", help="проверить HAR, не отправляя запросов")
    inspect_parser.add_argument("har", type=Path)
    inspect_parser.add_argument("--cookies", type=Path, help="Netscape cookies.txt; значения не выводятся")

    balances = commands.add_parser("balances", help="запросить карты и счета")
    balances.add_argument("har", type=Path)
    balances.add_argument("--cookies", type=Path)
    balances.add_argument("--force-update", action="store_true")
    balances.add_argument("--output", type=Path, required=True)

    operations = commands.add_parser("operations", help="запросить историю операций")
    operations.add_argument("har", type=Path)
    operations.add_argument("--cookies", type=Path)
    operations.add_argument("--resource")
    operations.add_argument("--from", dest="from_", type=_date_arg)
    operations.add_argument("--to", type=_date_arg)
    operations.add_argument("--output", type=Path, required=True)

    args = parser.parse_args()
    if args.command == "inspect-har":
        inspection, jar = inspect_har(args.har)
        result = _inspection_dict(inspection)
        if args.cookies:
            external = load_netscape_cookies(args.cookies, require_private=False)
            _merge_cookies(jar, external)
            result["cookie_count"] = sum(1 for _ in jar)
            result["has_sensitive_session"] = _session_cookies_ready(
                jar,
                inspection.api_base,
                inspection.web_base,
            )
            result["cookie_file_private"] = _private_file(args.cookies)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return

    with SberClient.from_har(args.har, args.cookies) as client:
        client.warm_up()
        if args.command == "balances":
            accounts, cards = client.products(force_update=args.force_update)
            result: Any = {"accounts": accounts, "cards": cards}
        else:
            result = client.operations(resource=args.resource, from_=args.from_, to=args.to)
    _write_private_json(args.output, result)
    print(args.output)


if __name__ == "__main__":
    main()
