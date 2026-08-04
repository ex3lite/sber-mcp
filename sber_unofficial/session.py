"""Versioned import/export contract for an authenticated browser session."""

from __future__ import annotations

import json
import math
import os
import stat
import tempfile
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from http.cookiejar import Cookie, CookieJar
from pathlib import Path
from typing import Any, Mapping

from ._http import (
    OBSERVED_HEADER_NAMES,
    SessionSeed,
    _apply_cookie,
    _cookie,
    _host_allowed,
    _online_url,
    _session_cookies_ready,
    inspect_har,
    seed_from_files,
)
from .errors import InsecureSessionFile, MissingSession


SESSION_SCHEMA = "sber-unofficial-session"
SESSION_SCHEMA_VERSION = 3
MAX_SESSION_FILE_BYTES = 2 * 1024 * 1024
MAX_COOKIES = 256
MAX_BROWSER_HEADERS = 32
APP_ORIGIN = "https://online.sberbank.ru"
AUTH_COOKIE_DOMAIN = "online.sberbank.ru"


@dataclass(frozen=True, slots=True, repr=False)
class CookieRecord:
    """One opaque cookie with all routing metadata required by an RFC cookie jar."""

    name: str
    value: str = field(repr=False)
    domain: str
    path: str = "/"
    secure: bool = True
    http_only: bool = False
    host_only: bool = True
    expires: int | None = None

    def __post_init__(self) -> None:
        if not all(isinstance(value, str) for value in (self.name, self.value, self.domain, self.path)):
            raise ValueError("cookie name/value/domain/path должны быть строками")
        if not all(type(value) is bool for value in (self.secure, self.http_only, self.host_only)):
            raise ValueError("cookie secure/http_only/host_only должны быть bool")
        canonical_domain = self.domain.lstrip(".").lower().rstrip(".")
        object.__setattr__(self, "domain", canonical_domain)
        if len(self.name) > 256 or len(self.value) > 4096 or len(canonical_domain) > 253:
            raise ValueError("cookie name/value/domain превышает допустимый размер")
        if len(self.path) > 2048:
            raise ValueError("cookie path превышает допустимый размер")
        if not self.path.startswith("/") or any(ord(char) < 0x20 or ord(char) == 0x7F for char in self.path):
            raise ValueError("cookie path должен начинаться с / и не содержать control characters")
        if self.expires is not None and type(self.expires) is not int:
            raise ValueError("cookie expires должен быть целым Unix timestamp или null")
        if self.expires is not None and self.expires <= 0:
            raise ValueError("cookie expires должен быть положительным Unix timestamp")
        if _record_to_cookie(self) is None:
            raise ValueError(f"некорректная cookie metadata: {self.name!r}")
        if self.name.startswith("__Secure-") and not self.secure:
            raise ValueError("cookie с префиксом __Secure- обязана иметь Secure")
        if self.name.startswith("__Host-") and (not self.secure or not self.host_only or self.path != "/"):
            raise ValueError("cookie с префиксом __Host- обязана быть Secure, host-only и path=/")

    def __repr__(self) -> str:
        return (
            f"CookieRecord(name={self.name!r}, value=<redacted>, "
            f"domain={self.domain!r}, path={self.path!r})"
        )


@dataclass(frozen=True, slots=True, repr=False)
class BrowserProfile:
    """Observed browser request headers; values are kept exactly as captured."""

    headers: tuple[tuple[str, str], ...] = field(default_factory=tuple, repr=False)

    def __post_init__(self) -> None:
        if len(self.headers) > MAX_BROWSER_HEADERS:
            raise ValueError("слишком много браузерных заголовков")
        normalized: list[tuple[str, str]] = []
        seen: set[str] = set()
        for raw_name, raw_value in self.headers:
            name = str(raw_name).lower()
            value = str(raw_value)
            if name not in OBSERVED_HEADER_NAMES or name in seen:
                raise ValueError(f"браузерный заголовок не разрешён: {name!r}")
            if "\r" in value or "\n" in value:
                raise ValueError(f"некорректное значение заголовка: {name!r}")
            if len(value) > 8192:
                raise ValueError(f"значение заголовка слишком велико: {name!r}")
            seen.add(name)
            normalized.append((name, value))
        object.__setattr__(self, "headers", tuple(normalized))

    @classmethod
    def from_mapping(cls, headers: Mapping[str, str]) -> "BrowserProfile":
        return cls(tuple((str(name), str(value)) for name, value in headers.items()))

    @classmethod
    def from_har(cls, path: Path, *, require_private: bool = True) -> "BrowserProfile":
        """Import only observed browser identity headers; no cookies or responses."""
        if require_private:
            _validate_private_source(path, "HAR")
        try:
            inspection, _ = inspect_har(path)
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
            raise MissingSession("HAR не удалось разобрать") from error
        return cls.from_mapping(inspection.observed_headers)

    def as_dict(self) -> dict[str, str]:
        return dict(self.headers)

    def __repr__(self) -> str:
        return f"BrowserProfile(headers={tuple(name for name, _ in self.headers)!r})"


@dataclass(frozen=True, slots=True, repr=False, kw_only=True)
class SberCredentials:
    """Observed minimum for the current web products and operations endpoints."""

    ufs_session: str = field(repr=False)
    ufs_token: str = field(repr=False)

    def __post_init__(self) -> None:
        for cookie_name, value in self._items():
            if not isinstance(value, str) or not value:
                raise ValueError(f"{cookie_name} должен быть непустой строкой")
            CookieRecord(
                name=cookie_name,
                value=value,
                domain=AUTH_COOKIE_DOMAIN,
                path="/",
                secure=True,
                http_only=True,
                host_only=False,
            )

    @classmethod
    def from_bundle(cls, bundle: "SessionBundle") -> "SberCredentials":
        """Extract only the two required cross-subdomain auth cookies."""
        if not isinstance(bundle, SessionBundle):
            raise TypeError("bundle должен быть SessionBundle")
        values: dict[str, str] = {}
        auth_names = {"UFS-SESSION", "UFS-TOKEN"}
        for cookie in bundle.cookies:
            if (
                cookie.name in auth_names
                and cookie.domain == AUTH_COOKIE_DOMAIN
                and cookie.path == "/"
                and cookie.secure
                and not cookie.host_only
            ):
                if cookie.name in values:
                    raise MissingSession(f"неоднозначная auth cookie: {cookie.name}")
                values[cookie.name] = cookie.value
        missing = sorted(auth_names - values.keys())
        if missing:
            raise MissingSession(f"не хватает auth cookies: {', '.join(missing)}")
        return cls(
            ufs_session=values["UFS-SESSION"],
            ufs_token=values["UFS-TOKEN"],
        )

    def to_bundle(
        self,
        *,
        browser: BrowserProfile | None = None,
        api_base: str = APP_ORIGIN,
        web_base: str = APP_ORIGIN,
        deviceprint: str | None = None,
        antifraud_deviceprint: str | None = None,
    ) -> "SessionBundle":
        """Build the RFC cookie metadata internally; callers pass only opaque values."""
        return SessionBundle(
            api_base=api_base,
            web_base=web_base,
            cookies=tuple(
                CookieRecord(
                    name=name,
                    value=value,
                    domain=AUTH_COOKIE_DOMAIN,
                    path="/",
                    secure=True,
                    http_only=True,
                    host_only=False,
                )
                for name, value in self._items()
            ),
            browser=browser or BrowserProfile(),
            deviceprint=deviceprint,
            antifraud_deviceprint=antifraud_deviceprint,
            captured_at=datetime.now(timezone.utc).isoformat(),
        )

    def _items(self) -> tuple[tuple[str, str], ...]:
        return (
            ("UFS-SESSION", self.ufs_session),
            ("UFS-TOKEN", self.ufs_token),
        )

    def __repr__(self) -> str:
        return "SberCredentials(ufs_session=<redacted>, ufs_token=<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class SessionBundle:
    """Portable browser/auth profile. It is a cookie bundle, not an access token."""

    api_base: str
    web_base: str
    cookies: tuple[CookieRecord, ...] = field(repr=False)
    browser: BrowserProfile = field(default_factory=BrowserProfile, repr=False)
    deviceprint: str | None = field(default=None, repr=False)
    antifraud_deviceprint: str | None = field(default=None, repr=False)
    captured_at: str | None = None
    schema_version: int = SESSION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SESSION_SCHEMA_VERSION:
            raise ValueError(f"неподдерживаемая версия SessionBundle: {self.schema_version}")
        if not isinstance(self.api_base, str) or not isinstance(self.web_base, str):
            raise ValueError("api_base и web_base должны быть строками")
        if not isinstance(self.browser, BrowserProfile):
            raise ValueError("browser должен быть BrowserProfile")
        if self.deviceprint is not None:
            _validate_deviceprint(self.deviceprint)
        if self.antifraud_deviceprint is not None:
            _validate_antifraud_deviceprint(self.antifraud_deviceprint)
        if self.captured_at is not None and not isinstance(self.captured_at, str):
            raise ValueError("captured_at должен быть строкой или null")
        if not _online_url(self.api_base) or not _online_url(self.web_base):
            raise ValueError("SessionBundle разрешает только HTTPS-хосты online.sberbank.ru")
        object.__setattr__(self, "api_base", self.api_base.rstrip("/"))
        object.__setattr__(self, "web_base", self.web_base.rstrip("/"))
        object.__setattr__(self, "cookies", tuple(self.cookies))
        if len(self.cookies) > MAX_COOKIES:
            raise MissingSession("SessionBundle содержит слишком много cookies")
        keys = [(cookie.name, cookie.domain, cookie.path) for cookie in self.cookies]
        if len(keys) != len(set(keys)):
            raise ValueError("SessionBundle содержит дублирующиеся cookie name/domain/path")

    def __repr__(self) -> str:
        return (
            f"SessionBundle(api_base={self.api_base!r}, web_base={self.web_base!r}, "
            f"cookies={len(self.cookies)}, browser={self.browser!r})"
        )

    @classmethod
    def from_seed(
        cls,
        seed: SessionSeed,
        *,
        antifraud_deviceprint: str | None = None,
    ) -> "SessionBundle":
        return cls(
            api_base=seed.api_base,
            web_base=seed.web_base,
            cookies=tuple(_cookie_to_record(cookie) for cookie in seed.cookies),
            browser=BrowserProfile.from_mapping(seed.observed_headers),
            deviceprint=None,
            antifraud_deviceprint=antifraud_deviceprint,
            captured_at=datetime.now(timezone.utc).isoformat(),
        )

    @classmethod
    def from_files(
        cls,
        har: Path,
        cookies: Path | None = None,
        *,
        require_private_har: bool = True,
        require_private_cookies: bool = True,
    ) -> "SessionBundle":
        """Import current hosts/profile from HAR and credentials from HAR/cookies.txt."""
        if require_private_har:
            _validate_private_source(har, "HAR")
        if cookies is not None and require_private_cookies:
            _validate_private_source(cookies, "cookies.txt")
        seed = seed_from_files(har, cookies, require_private_cookies=require_private_cookies)
        inspection, _ = inspect_har(har)
        return cls.from_seed(
            seed,
            antifraud_deviceprint=inspection.antifraud_deviceprint,
        )

    @classmethod
    def from_browser_cookies(
        cls,
        path: Path,
        *,
        browser: BrowserProfile | None = None,
        deviceprint: str | None = None,
        antifraud_deviceprint: str | None = None,
        require_private: bool = True,
    ) -> "SessionBundle":
        """Import a Chrome-extension JSON cookie export for remembered PIN login."""
        try:
            raw = _read_session_file(path, require_private=require_private)
            payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        except InsecureSessionFile:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
            raise MissingSession("browser cookie export не является корректным UTF-8 JSON") from error
        if not isinstance(payload, list) or not payload or len(payload) > MAX_COOKIES:
            raise MissingSession("browser cookie export должен быть непустым JSON-массивом cookies")

        allowed = {
            "name",
            "value",
            "domain",
            "path",
            "secure",
            "httpOnly",
            "hostOnly",
            "expirationDate",
            "session",
            "sameSite",
            "storeId",
        }
        required = {"name", "value", "domain", "path", "secure", "httpOnly", "hostOnly"}
        now = int(datetime.now(timezone.utc).timestamp())
        records: list[CookieRecord] = []
        try:
            for item in payload:
                if not isinstance(item, Mapping) or not required <= set(item) or not set(item) <= allowed:
                    raise TypeError("cookie fields")
                if "session" in item and type(item["session"]) is not bool:
                    raise TypeError("session")
                if "sameSite" in item and item["sameSite"] is not None and not isinstance(item["sameSite"], str):
                    raise TypeError("sameSite")
                if "storeId" in item and item["storeId"] is not None and not isinstance(item["storeId"], str):
                    raise TypeError("storeId")
                domain = _required_str(item, "domain").lstrip(".").lower().rstrip(".")
                if not _host_allowed(domain):
                    raise ValueError("cookie domain")
                expires = _browser_cookie_expiry(item)
                if expires is not None and expires <= now:
                    continue
                records.append(CookieRecord(
                    name=_required_str(item, "name"),
                    value=_required_str(item, "value"),
                    domain=domain,
                    path=_required_str(item, "path"),
                    secure=_required_bool(item, "secure"),
                    http_only=_required_bool(item, "httpOnly"),
                    host_only=_required_bool(item, "hostOnly"),
                    expires=expires,
                ))
        except (KeyError, TypeError, ValueError) as error:
            raise MissingSession("browser cookie export содержит некорректные поля") from error
        if not records:
            raise MissingSession("browser cookie export не содержит действующих cookies")
        return cls(
            api_base=APP_ORIGIN,
            web_base=APP_ORIGIN,
            cookies=tuple(records),
            browser=browser or BrowserProfile(),
            deviceprint=deviceprint,
            antifraud_deviceprint=antifraud_deviceprint,
            captured_at=datetime.now(timezone.utc).isoformat(),
        )

    def with_antifraud_from_har(
        self,
        path: Path,
        *,
        require_private: bool = True,
    ) -> "SessionBundle":
        """Attach the exact opaque window.bfd.getEncodedData() value captured by Chrome."""
        if require_private:
            _validate_private_source(path, "HAR")
        try:
            inspection, _ = inspect_har(path)
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
            raise MissingSession("HAR не удалось разобрать") from error
        if inspection.antifraud_deviceprint is None:
            raise MissingSession("HAR не содержит rsa-antifraud-device-print")
        return replace(self, antifraud_deviceprint=inspection.antifraud_deviceprint)

    @classmethod
    def load(cls, path: Path, *, require_private: bool = True) -> "SessionBundle":
        try:
            raw = _read_session_file(path, require_private=require_private)
            payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        except InsecureSessionFile:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
            raise MissingSession("SessionBundle не является корректным UTF-8 JSON") from error
        if not isinstance(payload, Mapping) or payload.get("schema") != SESSION_SCHEMA:
            raise MissingSession("неизвестная схема SessionBundle")
        try:
            version = _required_int(payload, "version")
            if version == 1:
                _exact_keys(
                    payload,
                    {"schema", "version", "api_base", "web_base", "captured_at", "browser", "cookies"},
                    "SessionBundle",
                )
                deviceprint = None
                antifraud_deviceprint = None
            elif version == 2:
                _exact_keys(
                    payload,
                    {
                        "schema",
                        "version",
                        "api_base",
                        "web_base",
                        "captured_at",
                        "browser",
                        "deviceprint",
                        "cookies",
                    },
                    "SessionBundle",
                )
                deviceprint = _nullable_str(payload, "deviceprint")
                antifraud_deviceprint = None
            elif version == SESSION_SCHEMA_VERSION:
                _exact_keys(
                    payload,
                    {
                        "schema",
                        "version",
                        "api_base",
                        "web_base",
                        "captured_at",
                        "browser",
                        "deviceprint",
                        "antifraud_deviceprint",
                        "cookies",
                    },
                    "SessionBundle",
                )
                deviceprint = _nullable_str(payload, "deviceprint")
                antifraud_deviceprint = _nullable_str(payload, "antifraud_deviceprint")
            else:
                raise ValueError("unsupported SessionBundle version")
            browser_payload = payload.get("browser", {})
            if not isinstance(browser_payload, Mapping):
                raise TypeError("browser")
            _exact_keys(browser_payload, {"headers"}, "browser")
            headers_payload = browser_payload.get("headers", []) if isinstance(browser_payload, Mapping) else []
            if not isinstance(headers_payload, list):
                raise TypeError("browser headers")
            for item in headers_payload:
                if not isinstance(item, Mapping):
                    raise TypeError("browser header")
                _exact_keys(item, {"name", "value"}, "browser header")
            headers = tuple(
                (_required_str(item, "name"), _required_str(item, "value"))
                for item in headers_payload
                if isinstance(item, Mapping)
            )
            if len(headers) != len(headers_payload):
                raise TypeError("browser headers")
            raw_cookies = payload.get("cookies")
            if not isinstance(raw_cookies, list):
                raise TypeError("cookies")
            for item in raw_cookies:
                if not isinstance(item, Mapping):
                    raise TypeError("cookie record")
                _exact_keys(
                    item,
                    {"name", "value", "domain", "path", "secure", "http_only", "host_only", "expires"},
                    "cookie record",
                )
            records = tuple(
                CookieRecord(
                    name=_required_str(item, "name"),
                    value=_required_str(item, "value"),
                    domain=_required_str(item, "domain"),
                    path=_required_str(item, "path"),
                    secure=_required_bool(item, "secure"),
                    http_only=_required_bool(item, "http_only"),
                    host_only=_required_bool(item, "host_only"),
                    expires=_nullable_int(item, "expires"),
                )
                for item in raw_cookies
                if isinstance(item, Mapping)
            )
            if len(records) != len(raw_cookies):
                raise TypeError("cookie record")
            return cls(
                api_base=_required_str(payload, "api_base"),
                web_base=_required_str(payload, "web_base"),
                cookies=records,
                browser=BrowserProfile(headers),
                deviceprint=deviceprint,
                antifraud_deviceprint=antifraud_deviceprint,
                captured_at=_nullable_str(payload, "captured_at"),
                schema_version=SESSION_SCHEMA_VERSION,
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MissingSession("SessionBundle содержит некорректные поля") from error

    def save(self, path: Path) -> None:
        """Atomically write secret state as a mode-0600 JSON file."""
        _write_session_file(path, self._secret_payload())

    def to_seed(self, *, require_ready: bool = True) -> SessionSeed:
        jar = CookieJar()
        for record in self.cookies:
            cookie = _record_to_cookie(record)
            if cookie is None:
                raise MissingSession(f"не удалось восстановить cookie: {record.name!r}")
            _apply_cookie(jar, cookie)
        jar.clear_expired_cookies()
        if require_ready and not any(True for _ in jar):
            raise MissingSession("все cookies в SessionBundle истекли")
        if require_ready and not _session_cookies_ready(jar, self.api_base, self.web_base):
            raise MissingSession("cookies SessionBundle не подходят одновременно для API и warm-up")
        return SessionSeed(self.api_base, self.web_base, jar, self.browser.as_dict())

    def with_cookie_jar(self, jar: CookieJar) -> "SessionBundle":
        """Return an updated immutable bundle after transport Set-Cookie processing."""
        previous = {(cookie.name, cookie.domain, cookie.path): cookie for cookie in self.cookies}
        records: dict[tuple[str, str, str], CookieRecord] = {}
        for cookie in jar:
            if cookie.is_expired():
                continue
            record = _cookie_to_record(cookie)
            key = (record.name, record.domain, record.path)
            old = previous.get(key)
            if old and old.http_only and not record.http_only:
                record = replace(record, http_only=True)
            records[key] = record
        return replace(
            self,
            cookies=tuple(records.values()),
            captured_at=datetime.now(timezone.utc).isoformat(),
        )

    def redacted(self) -> dict[str, Any]:
        return {
            "schema": SESSION_SCHEMA,
            "version": self.schema_version,
            "api_base": self.api_base,
            "web_base": self.web_base,
            "captured_at": self.captured_at,
            "browser_headers": [name for name, _ in self.browser.headers],
            "deviceprint": "<present>" if self.deviceprint is not None else None,
            "antifraud_deviceprint": (
                "<present>" if self.antifraud_deviceprint is not None else None
            ),
            "cookies": [
                {
                    "name": cookie.name,
                    "domain": cookie.domain,
                    "path": cookie.path,
                    "secure": cookie.secure,
                    "http_only": cookie.http_only,
                    "host_only": cookie.host_only,
                    "expires": cookie.expires,
                    "value": "<redacted>",
                }
                for cookie in self.cookies
            ],
        }

    def _secret_payload(self) -> dict[str, Any]:
        return {
            "schema": SESSION_SCHEMA,
            "version": self.schema_version,
            "api_base": self.api_base,
            "web_base": self.web_base,
            "captured_at": self.captured_at,
            "browser": {
                "headers": [{"name": name, "value": value} for name, value in self.browser.headers],
            },
            "deviceprint": self.deviceprint,
            "antifraud_deviceprint": self.antifraud_deviceprint,
            "cookies": [
                {
                    "name": cookie.name,
                    "value": cookie.value,
                    "domain": cookie.domain,
                    "path": cookie.path,
                    "secure": cookie.secure,
                    "http_only": cookie.http_only,
                    "host_only": cookie.host_only,
                    "expires": cookie.expires,
                }
                for cookie in self.cookies
            ],
        }


def _required_bool(item: Mapping[str, Any], key: str) -> bool:
    value = item.get(key)
    if type(value) is not bool:
        raise TypeError(key)
    return value


def _validate_deviceprint(value: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 64 * 1024
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
    ):
        raise ValueError("deviceprint должен быть непустой строкой без control characters")
    return value


def _validate_antifraud_deviceprint(value: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 64 * 1024
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
    ):
        raise ValueError(
            "antifraud_deviceprint должен быть непустой строкой без control characters"
        )
    return value


def _browser_cookie_expiry(item: Mapping[str, Any]) -> int | None:
    if item.get("session") is True or "expirationDate" not in item:
        return None
    value = item["expirationDate"]
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise TypeError("expirationDate")
    expires = int(value)
    if expires <= 0:
        raise ValueError("expirationDate")
    return expires


def _exact_keys(item: Mapping[str, Any], allowed: set[str], name: str) -> None:
    if set(item) != allowed:
        raise TypeError(f"{name}: набор полей не соответствует schema")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _validate_session_stat(info: os.stat_result, *, require_private: bool) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise InsecureSessionFile("SessionBundle должен быть обычным файлом, не symlink")
    if info.st_size > MAX_SESSION_FILE_BYTES:
        raise MissingSession("SessionBundle неожиданно велик")
    getuid = getattr(os, "getuid", None)
    if require_private and getuid is None:
        raise InsecureSessionFile("платформа не позволяет надёжно проверить владельца SessionBundle")
    wrong_owner = getuid is not None and info.st_uid != getuid()
    if require_private and (wrong_owner or stat.S_IMODE(info.st_mode) & 0o077):
        raise InsecureSessionFile("SessionBundle имеет чужого владельца или доступен группе/остальным; нужен mode 0600")


def _validate_private_source(path: Path, label: str) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError as error:
        raise MissingSession(f"{label} не найден: {path}") from error
    getuid = getattr(os, "getuid", None)
    if getuid is None:
        raise InsecureSessionFile(f"платформа не позволяет надёжно проверить владельца {label}")
    wrong_owner = getuid is not None and info.st_uid != getuid()
    if not stat.S_ISREG(info.st_mode) or wrong_owner or stat.S_IMODE(info.st_mode) & 0o077:
        raise InsecureSessionFile(f"{label} должен быть обычным файлом владельца с mode 0600: {path}")


def _read_session_file(path: Path, *, require_private: bool) -> bytes:
    nofollow = getattr(os, "O_NOFOLLOW", None)
    before: os.stat_result | None = None
    if nofollow is None:
        try:
            before = path.lstat()
        except FileNotFoundError as error:
            raise MissingSession(f"SessionBundle не найден: {path}") from error
        if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
            raise InsecureSessionFile("SessionBundle должен быть обычным файлом, не symlink")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | (nofollow or 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError as error:
        raise MissingSession(f"SessionBundle не найден: {path}") from error
    except OSError as error:
        raise InsecureSessionFile(f"SessionBundle нельзя безопасно открыть: {path}") from error
    try:
        opened = os.fstat(descriptor)
        if before is not None and (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise InsecureSessionFile("SessionBundle был подменён во время открытия")
        _validate_session_stat(opened, require_private=require_private)
        with os.fdopen(descriptor, "rb") as file:
            descriptor = -1
            raw = file.read(MAX_SESSION_FILE_BYTES + 1)
        if len(raw) > MAX_SESSION_FILE_BYTES:
            raise MissingSession("SessionBundle неожиданно велик")
        return raw
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _required_str(item: Mapping[str, Any], key: str) -> str:
    value = item.get(key)
    if not isinstance(value, str):
        raise TypeError(key)
    return value


def _nullable_str(item: Mapping[str, Any], key: str) -> str | None:
    value = item.get(key)
    if value is not None and not isinstance(value, str):
        raise TypeError(key)
    return value


def _required_int(item: Mapping[str, Any], key: str) -> int:
    value = item.get(key)
    if type(value) is not int:
        raise TypeError(key)
    return value


def _nullable_int(item: Mapping[str, Any], key: str) -> int | None:
    if key not in item:
        raise TypeError(key)
    value = item[key]
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("expires")
    return value


def _write_session_file(path: Path, payload: Mapping[str, Any]) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    replaced = False
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            descriptor = -1
            json.dump(payload, file, ensure_ascii=False, indent=2)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
            _validate_session_stat(os.fstat(file.fileno()), require_private=True)
        os.replace(temporary, path)
        replaced = True
        _validate_session_stat(path.lstat(), require_private=True)
    except BaseException:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            if replaced:
                path.unlink()
            else:
                os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def _cookie_to_record(cookie: Cookie) -> CookieRecord:
    return CookieRecord(
        name=cookie.name,
        # http.cookiejar.Cookie.value is str | None; a valueless cookie (e.g. "TS01")
        # must not crash session rotation and mask a succeeded mutation.
        value=cookie.value or "",
        domain=cookie.domain,
        path=cookie.path or "/",
        secure=bool(cookie.secure),
        http_only=_cookie_http_only(cookie),
        host_only=not cookie.domain_specified,
        expires=cookie.expires,
    )


def _cookie_http_only(cookie: Cookie) -> bool:
    """Accept stdlib and curl_cffi spellings without treating string 'False' as true."""
    for key in ("HttpOnly", "http_only"):
        value = cookie.get_nonstandard_attr(key, None)
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.lower() == "true"
    return False


def _record_to_cookie(record: CookieRecord) -> Cookie | None:
    return _cookie(
        record.name,
        record.value,
        record.domain,
        record.path,
        secure=record.secure,
        http_only=record.http_only,
        domain_specified=not record.host_only,
        expires=record.expires,
        origin_host=record.domain,
    )


__all__ = ["BrowserProfile", "CookieRecord", "SberCredentials", "SessionBundle"]
