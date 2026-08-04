"""Shared low-level HTTP primitives for the SberBank Online SDK.

Cookie and HAR parsing, runtime URL discovery, browser header/impersonation
profiles, the observed endpoint allowlist and request date helpers. No network
client lives here; the transport and resource layers build on these.
"""

from __future__ import annotations

import json
import re
import stat
import time as clock
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from email.utils import parsedate_to_datetime
from http.cookiejar import Cookie, CookieJar
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Mapping, cast
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from .errors import InsecureSessionFile, MissingSession


PRODUCTS_PATH = "/main-screen/rest/v2/m1/web/section/meta"
OPERATIONS_PATH = "/uoh-bh/v1/operations/list"
OPERATION_DETAILS_PATH = "/uoh-bh/v1/operation/details"
CARD_INFO_PATH = "/ufs-carddetail/rest/card/v1/cardInfo"
PFM_AMOUNTS_PATH = "/pfpv_alf_mb/v1.00/alf/amounts"
WARMUP_PATH = "/api/warmUpSession"
CHANGE_PRODUCT_NAME_PATH = "/ufs-productdetail/rest/v1/changeProductName"
ME2ME_WORKFLOW_PATH = "/me2me/v1/workflow"
CONFIRMATION_WORKFLOW_PATH = "/bh-confirmation/v3/workflow2"

WARMUP_DEBOUNCE_SECONDS = 60
# The read-only allowlist enforced by AsyncSberClient._post.
READ_PATHS = frozenset({
    PRODUCTS_PATH, OPERATIONS_PATH, OPERATION_DETAILS_PATH, CARD_INFO_PATH, PFM_AMOUNTS_PATH,
})
MUTATION_PATHS = frozenset({
    CHANGE_PRODUCT_NAME_PATH,
    ME2ME_WORKFLOW_PATH,
    CONFIRMATION_WORKFLOW_PATH,
})
RESOURCE = re.compile(r"^(card|ct-account|account):[A-Za-z0-9_-]{1,128}$")
COOKIE_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
MOSCOW = ZoneInfo("Europe/Moscow")
OBSERVED_HEADER_NAMES = frozenset({
    "accept",
    "accept-language",
    "content-type",
    "origin",
    "priority",
    "referer",
    "user-agent",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "x-requested-with",
})
CANONICAL_HEADER_NAMES = {
    "accept": "Accept",
    "accept-language": "Accept-Language",
    "content-type": "Content-Type",
    "origin": "Origin",
    "priority": "Priority",
    "referer": "Referer",
    "user-agent": "User-Agent",
    "sec-ch-ua": "Sec-CH-UA",
    "sec-ch-ua-mobile": "Sec-CH-UA-Mobile",
    "sec-ch-ua-platform": "Sec-CH-UA-Platform",
    "sec-fetch-dest": "Sec-Fetch-Dest",
    "sec-fetch-mode": "Sec-Fetch-Mode",
    "sec-fetch-site": "Sec-Fetch-Site",
    "x-requested-with": "X-Requested-With",
}


@dataclass(slots=True)
class HarInspection:
    api_base: str | None
    web_base: str | None
    cookie_count: int
    has_sensitive_session: bool
    target_request_count: int
    observed_headers: dict[str, str] = field(repr=False)
    antifraud_deviceprint: str | None = field(default=None, repr=False)


@dataclass(slots=True)
class SessionSeed:
    api_base: str
    web_base: str
    cookies: CookieJar = field(repr=False)
    observed_headers: dict[str, str] = field(repr=False)


def _host_allowed(host: str | None) -> bool:
    host = (host or "").lower().rstrip(".")
    return host == "sberbank.ru" or host.endswith(".sberbank.ru")


def _online_url(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    return not parsed.username and not parsed.password and port in (None, 443) and parsed.scheme == "https" and (
        host == "online.sberbank.ru" or host.endswith(".online.sberbank.ru")
    )


def _headers(items: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    if not isinstance(items, list):
        return result
    for item in items:
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name", "")).lower()
        value = item.get("value")
        if name and isinstance(value, str) and "\r" not in value and "\n" not in value:
            result[name] = value
    return result


def _cookie(
    name: str,
    value: str,
    domain: str,
    path: str = "/",
    *,
    secure: bool = True,
    http_only: bool = False,
    domain_specified: bool | None = None,
    expires: int | None = None,
    origin_host: str | None = None,
) -> Cookie | None:
    normalized = domain.lstrip(".").lower().rstrip(".")
    unsafe_value = any(ord(char) < 0x20 or ord(char) == 0x7F or char == ";" for char in value)
    if not COOKIE_NAME.fullmatch(name) or unsafe_value or not _host_allowed(normalized):
        return None
    origin = (origin_host or "").lower().rstrip(".")
    if origin and origin != normalized and not origin.endswith(f".{normalized}"):
        return None
    initial_dot = domain.startswith(".")
    specified = initial_dot if domain_specified is None else domain_specified
    return Cookie(
        version=0,
        name=name,
        value=value,
        port=None,
        port_specified=False,
        domain=normalized,
        domain_specified=specified,
        domain_initial_dot=bool(specified),
        path=path or "/",
        path_specified=bool(path),
        secure=secure,
        expires=expires,
        discard=expires is None,
        comment=None,
        comment_url=None,
        # value kept as bool on purpose: _cookie_http_only reads it back as a bool.
        rest=cast(Any, {"HttpOnly": True}) if http_only else {},
        rfc2109=False,
    )


def _default_cookie_path(request_path: str) -> str:
    if not request_path.startswith("/") or request_path.count("/") <= 1:
        return "/"
    return request_path.rsplit("/", 1)[0] or "/"


def _timestamp(value: Any) -> int | None:
    if isinstance(value, (int, float)):
        return int(value)
    if not isinstance(value, str) or not value:
        return None
    try:
        return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())
    except ValueError:
        try:
            return int(parsedate_to_datetime(value).timestamp())
        except (TypeError, ValueError, OverflowError):
            return None


def _structured_cookies(
    items: Any,
    fallback_host: str,
    default_path: str = "/",
    received_at: int | None = None,
) -> list[Cookie]:
    result: list[Cookie] = []
    if not isinstance(items, list):
        return result
    for item in items:
        if not isinstance(item, Mapping):
            continue
        expires = _timestamp(item.get("expires"))
        max_age = item.get("maxAge", item.get("max-age"))
        try:
            if max_age is not None:
                expires = (received_at or int(clock.time())) + int(max_age)
        except (TypeError, ValueError):
            pass
        cookie = _cookie(
            str(item.get("name", "")),
            str(item.get("value", "")),
            str(item.get("domain") or fallback_host),
            str(item.get("path") or default_path),
            secure=bool(item.get("secure", True)),
            http_only=bool(item.get("httpOnly", False)),
            domain_specified=bool(item.get("domain")) and not bool(item.get("hostOnly", False)),
            expires=expires,
            origin_host=fallback_host,
        )
        if cookie:
            result.append(cookie)
    return result


def _cookie_header(value: str, fallback_host: str) -> list[Cookie]:
    parsed = SimpleCookie()
    try:
        parsed.load(value)
    except Exception:
        return []
    result = []
    for name, morsel in parsed.items():
        cookie = _cookie(
            name,
            morsel.value,
            fallback_host,
            domain_specified=False,
            origin_host=fallback_host,
        )
        if cookie:
            result.append(cookie)
    return result


def _set_cookie_header(
    value: str,
    fallback_host: str,
    request_path: str = "/",
    received_at: int | None = None,
) -> list[Cookie]:
    parsed = SimpleCookie()
    try:
        parsed.load(value)
    except Exception:
        return []
    result = []
    for name, morsel in parsed.items():
        expires = _timestamp(morsel["expires"])
        if morsel["max-age"]:
            try:
                expires = (received_at or int(clock.time())) + int(morsel["max-age"])
            except ValueError:
                pass
        cookie = _cookie(
            name,
            morsel.value,
            morsel["domain"] or fallback_host,
            morsel["path"] or _default_cookie_path(request_path),
            secure=bool(morsel["secure"]),
            http_only=bool(morsel["httponly"]),
            domain_specified=bool(morsel["domain"]),
            expires=expires,
            origin_host=fallback_host,
        )
        if cookie:
            result.append(cookie)
    return result


def _clear_cookie(jar: CookieJar, cookie: Cookie) -> None:
    target_domain = cookie.domain.lstrip(".").lower()
    for existing in list(jar):
        if (
            existing.name == cookie.name
            and existing.path == cookie.path
            and existing.domain.lstrip(".").lower() == target_domain
        ):
            jar.clear(existing.domain, existing.path, existing.name)


def _apply_cookie(jar: CookieJar, cookie: Cookie) -> None:
    if cookie.expires is not None and cookie.expires <= int(clock.time()):
        _clear_cookie(jar, cookie)
    else:
        jar.set_cookie(cookie)


def _private_file(path: Path) -> bool:
    mode = path.lstat().st_mode
    return stat.S_ISREG(mode) and stat.S_IMODE(mode) & 0o077 == 0


def load_netscape_cookies(path: Path, *, require_private: bool = True) -> CookieJar:
    """Load a cookies.txt export while retaining RFC domain/path/expiry metadata."""
    if not path.exists() or not path.is_file():
        raise MissingSession(f"cookie-файл не найден: {path}")
    if require_private and not _private_file(path):
        raise InsecureSessionFile(f"cookie-файл доступен другим пользователям; выполните: chmod 600 {path}")

    jar = CookieJar()
    with path.open(encoding="utf-8-sig") as file:
        for line_number, line in enumerate(file, 1):
            raw = line.rstrip("\r\n")
            if not raw:
                continue
            http_only = raw.startswith("#HttpOnly_")
            if http_only:
                raw = raw.removeprefix("#HttpOnly_")
            elif raw.lstrip().startswith("#"):
                continue
            columns = raw.split("\t", 6)
            if len(columns) != 7:
                raise MissingSession(f"cookies.txt: неверная строка {line_number}")
            domain, include_subdomains, cookie_path, secure, raw_expires, name, value = columns
            if include_subdomains.upper() not in {"TRUE", "FALSE"} or secure.upper() not in {"TRUE", "FALSE"}:
                raise MissingSession(f"cookies.txt: неверные флаги в строке {line_number}")
            if not cookie_path.startswith("/") or any(ord(char) < 0x20 or ord(char) == 0x7F for char in cookie_path):
                raise MissingSession(f"cookies.txt: неверный path в строке {line_number}")
            try:
                expires_value = int(raw_expires)
            except ValueError as error:
                raise MissingSession(f"cookies.txt: неверный expiry в строке {line_number}") from error
            cookie = _cookie(
                name,
                value,
                domain,
                cookie_path or "/",
                secure=secure.upper() == "TRUE",
                http_only=http_only,
                domain_specified=include_subdomains.upper() == "TRUE" or domain.startswith("."),
                expires=expires_value if expires_value > 0 else None,
                origin_host=domain.lstrip("."),
            )
            if cookie:
                _apply_cookie(jar, cookie)
    jar.clear_expired_cookies()
    if not any(True for _ in jar):
        raise MissingSession("cookie-файл не содержит действующих cookies СберБанк Онлайн")
    return jar


def _merge_cookies(target: CookieJar, source: CookieJar) -> None:
    for cookie in source:
        _apply_cookie(target, cookie)


def _jar_sends_cookie(jar: CookieJar, url: str) -> bool:
    """Mirror libcurl's host-only/domain/path matching without exposing values."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    request_path = parsed.path or "/"
    now = int(clock.time())
    for cookie in jar:
        domain = cookie.domain.lstrip(".").lower().rstrip(".")
        domain_matches = (
            host == domain or (cookie.domain_specified and host.endswith(f".{domain}"))
        )
        cookie_path = cookie.path or "/"
        path_matches = request_path == cookie_path or (
            request_path.startswith(cookie_path)
            and (cookie_path.endswith("/") or request_path[len(cookie_path) :].startswith("/"))
        )
        if (
            domain_matches
            and path_matches
            and (not cookie.secure or parsed.scheme == "https")
            and (cookie.expires is None or cookie.expires > now)
        ):
            return True
    return False


def _session_cookies_ready(jar: CookieJar, api_base: str | None, web_base: str | None) -> bool:
    if not api_base or not web_base:
        return False
    return all(
        _jar_sends_cookie(jar, url)
        for url in (
            f"{web_base.rstrip('/')}{WARMUP_PATH}",
            f"{api_base.rstrip('/')}{PRODUCTS_PATH}",
            f"{api_base.rstrip('/')}{OPERATIONS_PATH}",
        )
    )


def _entry_timestamp(entry: Mapping[str, Any]) -> int | None:
    return _timestamp(entry.get("startedDateTime"))


def _runtime_online_origin(text: str, key: str) -> str | None:
    occurrences = len(re.findall(rf'"{re.escape(key)}"\s*:', text))
    literals = re.findall(
        rf'"{re.escape(key)}"\s*:\s*("(?:\\.|[^"\\])*")',
        text,
    )
    if not literals or len(literals) != occurrences:
        return None
    values: set[str] = set()
    for literal in literals:
        try:
            value = json.loads(literal)
            parsed = urlsplit(value)
        except (json.JSONDecodeError, TypeError, ValueError):
            return None
        if (
            not isinstance(value, str)
            or not _online_url(value)
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            return None
        values.add(value.rstrip("/"))
    return values.pop() if len(values) == 1 else None


def _ufs_host_from_app_shell(text: str) -> str | None:
    """Extract the frontend ``ufsHost`` from the public ``/app/main`` shell."""
    return _runtime_online_origin(text, "ufsHost")


def _api_base_from_main_html(text: str) -> str | None:
    """Extract the runtime UFS root from an already fetched ``/main`` page."""
    return _runtime_online_origin(text, "ufs.block.root.url")


def _main_config_base(entry: Mapping[str, Any]) -> str | None:
    request = entry.get("request")
    response = entry.get("response")
    if not isinstance(request, Mapping) or not isinstance(response, Mapping):
        return None
    url = str(request.get("url", ""))
    parsed = urlsplit(url)
    if parsed.path != "/main" or not _online_url(url):
        return None
    content = response.get("content")
    text = content.get("text") if isinstance(content, Mapping) else None
    if not isinstance(text, str):
        return None
    return _api_base_from_main_html(text)


def inspect_har(path: Path) -> tuple[HarInspection, CookieJar]:
    with path.open(encoding="utf-8") as file:
        har = json.load(file)
    entries = har.get("log", {}).get("entries", []) if isinstance(har, Mapping) else []
    if not isinstance(entries, list):
        raise MissingSession("HAR log.entries отсутствует")

    api_bases: list[str] = []
    web_bases: list[str] = []
    observed_headers: dict[str, str] = {}
    antifraud_deviceprint: str | None = None
    target_request_count = 0
    jar = CookieJar()

    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        request = entry.get("request")
        response = entry.get("response")
        if not isinstance(request, Mapping):
            continue
        url = str(request.get("url", ""))
        if not _online_url(url):
            continue
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        received_at = _entry_timestamp(entry)
        request_headers = _headers(request.get("headers"))
        captured_antifraud = request_headers.get("rsa-antifraud-device-print")
        is_observed_mutation = (
            str(request.get("method", "")).upper() == "POST"
            and parsed.path in MUTATION_PATHS
        )
        if captured_antifraud and is_observed_mutation:
            if len(captured_antifraud) > 64 * 1024 or any(
                ord(char) < 0x20 or ord(char) == 0x7F for char in captured_antifraud
            ):
                raise MissingSession("HAR содержит некорректный antifraud deviceprint")
            antifraud_deviceprint = captured_antifraud

        if parsed.path in READ_PATHS:
            target_request_count += 1
            api_bases.append(f"{parsed.scheme}://{parsed.netloc}")
            for name, value in request_headers.items():
                if name in OBSERVED_HEADER_NAMES:
                    observed_headers[name] = value
        if parsed.path == "/main" and re.fullmatch(r"web\d+\.online\.sberbank\.ru", host):
            web_bases.append(f"{parsed.scheme}://{parsed.netloc}")
        configured = _main_config_base(entry)
        if configured:
            api_bases.append(configured)

        cookies = _structured_cookies(request.get("cookies"), host, received_at=received_at)
        if not cookies and "cookie" in request_headers:
            cookies = _cookie_header(request_headers["cookie"], host)
        for cookie in cookies:
            _apply_cookie(jar, cookie)

        if isinstance(response, Mapping):
            response_cookies = _structured_cookies(
                response.get("cookies"),
                host,
                _default_cookie_path(parsed.path),
                received_at,
            )
            for header in response.get("headers", []) if isinstance(response.get("headers"), list) else []:
                if isinstance(header, Mapping) and str(header.get("name", "")).lower() == "set-cookie":
                    response_cookies.extend(
                        _set_cookie_header(
                            str(header.get("value", "")),
                            host,
                            parsed.path,
                            received_at,
                        )
                    )
            for cookie in response_cookies:
                _apply_cookie(jar, cookie)

    api_base = api_bases[-1] if api_bases else None
    web_base = web_bases[-1] if web_bases else None
    jar.clear_expired_cookies()
    cookie_count = sum(1 for _ in jar)
    return (
        HarInspection(
            api_base=api_base,
            web_base=web_base,
            cookie_count=cookie_count,
            has_sensitive_session=_session_cookies_ready(jar, api_base, web_base),
            target_request_count=target_request_count,
            observed_headers=observed_headers,
            antifraud_deviceprint=antifraud_deviceprint,
        ),
        jar,
    )


def seed_from_files(
    path: Path,
    cookies_path: Path | None = None,
    *,
    require_private_cookies: bool = True,
) -> SessionSeed:
    inspection, jar = inspect_har(path)
    if cookies_path:
        _merge_cookies(jar, load_netscape_cookies(cookies_path, require_private=require_private_cookies))
        jar.clear_expired_cookies()
        inspection.cookie_count = sum(1 for _ in jar)
        inspection.has_sensitive_session = _session_cookies_ready(
            jar,
            inspection.api_base,
            inspection.web_base,
        )
    if not inspection.api_base:
        raise MissingSession("в HAR не найден текущий web-node API")
    if not inspection.web_base:
        raise MissingSession("в HAR не найден webN.online.sberbank.ru/main")
    if not inspection.cookie_count:
        raise MissingSession(
            "HAR экспортирован без cookies. В DevTools включите Preferences > Network > "
            "Allow to generate HAR with sensitive data и запишите вход заново"
        )
    if not inspection.has_sensitive_session:
        raise MissingSession(
            "cookies есть, но не подходят одновременно для web-node API и warmUpSession "
            "(проверьте domain/path/expiry в cookies.txt)"
        )
    return SessionSeed(
        api_base=inspection.api_base,
        web_base=inspection.web_base,
        cookies=jar,
        observed_headers=inspection.observed_headers,
    )


def seed_from_har(path: Path) -> SessionSeed:
    return seed_from_files(path)


def _browser_headers(seed: SessionSeed) -> dict[str, str]:
    fallback = {
        "Accept": "application/json, text/plain, */*",
        "Content-Type": "application/json;charset=UTF-8",
        "Origin": "https://online.sberbank.ru",
        "Referer": "https://online.sberbank.ru/",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-site",
        "Priority": "u=1, i",
        "X-Requested-With": "XMLHttpRequest",
    }
    headers = {
        CANONICAL_HEADER_NAMES[name]: value
        for name, value in seed.observed_headers.items()
        if name in CANONICAL_HEADER_NAMES
    }
    for name, value in fallback.items():
        headers.setdefault(name, value)
    return headers


def _impersonation_profile(headers: Mapping[str, str]) -> str:
    client_hints = headers.get("sec-ch-ua", "")
    user_agent = headers.get("user-agent", "")
    if "Chromium" in client_hints or "Google Chrome" in client_hints or "Chrome/" in user_agent:
        return "chrome146"
    if "iPhone" in user_agent and "Safari/" in user_agent:
        return "safari184_ios"
    if "Safari/" in user_agent:
        return "safari184"
    return "chrome146"


def _request_moment(value: date | datetime, *, end: bool = False) -> datetime:
    if isinstance(value, datetime):
        moment = value
        if moment.tzinfo is not None:
            moment = moment.astimezone(MOSCOW).replace(tzinfo=None)
    else:
        moment = datetime.combine(value, time.max.replace(microsecond=0) if end else time.min)
    return moment


def _request_datetime(value: date | datetime, *, end: bool = False) -> str:
    return _request_moment(value, end=end).strftime("%d.%m.%YT%H:%M:%S")


def _iso_moscow(value: date | datetime, *, end: bool = False) -> str:
    """ISO-8601 with the Moscow offset, e.g. 2026-08-01T00:00:00+03:00 (PFM API format)."""
    return _request_moment(value, end=end).strftime("%Y-%m-%dT%H:%M:%S") + "+03:00"


def _default_from() -> datetime:
    return datetime.now(MOSCOW).replace(tzinfo=None) - timedelta(days=120)
