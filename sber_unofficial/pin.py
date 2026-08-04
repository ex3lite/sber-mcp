"""Remembered-browser PIN login reproduced from the current ESA web client."""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import re
import secrets
import time
from dataclasses import dataclass, replace
from hashlib import sha1, sha512
from hmac import compare_digest
from pathlib import Path
from typing import Any, Mapping, Self
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

from ._http import _api_base_from_main_html, _online_url, _ufs_host_from_app_shell

from .errors import (
    MissingSession,
    PinAuthError,
    PinCaptchaRequired,
    PinOtpRequired,
)
from .session import APP_ORIGIN, BrowserProfile, SberCredentials, SessionBundle
from .transport import AsyncTransport, CurlAsyncTransport, ResponseLike


AUTH_PAGE = f"{APP_ORIGIN}/CSAFront/index.do"
PIN_BEGIN = "/api/v1/pin/begin"
PIN_LOGON = "/api/v1/pin/logon"
PIN_CONFIRM = "/api/v1/pin/otp/confirm"
PIN_RETRY = "/api/v1/pin/otp/retry"
PRIMARY_AUTH = "/authMainJson.do"
PIN_CREATE = "/api/v1/pin/create"
AUTH_FINISH = "/api/v1/auth"
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_HEX = re.compile(r"[0-9A-Fa-f]+\Z")
_IDENTIFIER = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_CONFIG_ASSIGNMENT = re.compile(r"\bwindow\s*\.\s*config\s*=")


@dataclass(frozen=True, slots=True, repr=False)
class _PinRuntime:
    base_url: str
    process_id: str
    pin_length: int
    n_hex: str
    g_hex: str
    seamless_web: bool
    redirect_post: bool


class PinSrp:
    """Exact SHA-512 SRP flavor used by the PIN branch of the ESA bundle."""

    __slots__ = ("n", "g", "pad_length", "a", "A", "_expected_m2")

    def __init__(self, n_hex: str, g_hex: str, *, private_a_hex: str | None = None):
        self.n = _hex_int("N", n_hex)
        self.g = _hex_int("g", g_hex)
        if self.n <= 3 or not 1 < self.g < self.n:
            raise ValueError("некорректная SRP-группа")
        self.pad_length = (self.n.bit_length() + 7) // 8
        if private_a_hex is None:
            byte_length = self.pad_length // 8
            if byte_length == 0:
                raise ValueError("SRP-группа слишком мала")
            self.a = 0
            while self.a == 0:
                self.a = int.from_bytes(secrets.token_bytes(byte_length), "big")
        else:
            self.a = _hex_int("a", private_a_hex)
            if self.a == 0:
                raise ValueError("SRP private a не может быть нулём")
        self.A = pow(self.g, self.a, self.n)
        if self.A == 0:
            raise ValueError("некорректное SRP public A")
        self._expected_m2: bytes | None = None

    @property
    def public_a_hex(self) -> str:
        return format(self.A, "x")

    def process_challenge(self, pin: str, *, salt_hex: str, server_b_hex: str) -> str:
        if not isinstance(pin, str) or not pin:
            raise ValueError("PIN должен быть непустой строкой")
        salt = _hex_int("salt", salt_hex)
        server_b = _hex_int("B", server_b_hex)
        if not 0 < server_b < self.n:
            raise ValueError("некорректное серверное SRP B")

        k = _hash_int(self._pad(self.n), self._pad(self.g))
        x = _hash_int(_int_bytes(salt), pin.encode("utf-8"))
        u = _hash_int(self._pad(self.A), self._pad(server_b))
        if u == 0:
            raise ValueError("некорректный SRP scrambling parameter")
        shared = pow(
            server_b - k * pow(self.g, x, self.n),
            self.a + u * x,
            self.n,
        )
        if shared == 0:
            raise ValueError("некорректный SRP shared secret")
        session_hash = _hash(self._pad(shared))
        h_n = _hash(_int_bytes(self.n))
        h_g = _hash(_int_bytes(self.g))
        m1 = _hash(
            bytes(left ^ right for left, right in zip(h_n, h_g, strict=True)),
            _int_bytes(salt),
            self._pad(self.A),
            self._pad(server_b),
            session_hash,
        )
        m1_int = int.from_bytes(m1, "big")
        self._expected_m2 = _hash(self._pad(self.A), _int_bytes(m1_int), session_hash)
        return format(m1_int, "x")

    def verify_server_proof(self, proof_hex: str) -> bool:
        if self._expected_m2 is None:
            raise RuntimeError("SRP challenge ещё не обработан")
        try:
            proof = _hex_int("server proof", proof_hex)
            if proof.bit_length() > 512:
                return False
            supplied = proof.to_bytes(64, "big")
        except (ValueError, OverflowError):
            return False
        return compare_digest(self._expected_m2, supplied)

    def _pad(self, value: int) -> bytes:
        raw = _int_bytes(value)
        return raw if len(raw) >= self.pad_length else raw.rjust(self.pad_length, b"\0")


class AsyncPinAuth:
    """Issue a post-login SessionBundle from remembered-browser cookies and a PIN."""

    def __init__(
        self,
        bundle: SessionBundle,
        *,
        transport: AsyncTransport | None = None,
        deviceprint: str | None = None,
        is_pwa: bool = False,
    ):
        if not isinstance(bundle, SessionBundle):
            raise TypeError("bundle должен быть SessionBundle")
        if type(is_pwa) is not bool:
            raise TypeError("is_pwa должен быть bool")
        bundle.to_seed(require_ready=False)
        resolved_deviceprint = deviceprint if deviceprint is not None else bundle.deviceprint
        if resolved_deviceprint is None:
            raise MissingSession("auth profile не содержит deviceprint")
        self._deviceprint = _validate_deviceprint(resolved_deviceprint)
        self.bundle = replace(bundle, deviceprint=self._deviceprint)
        self._transport = transport or CurlAsyncTransport(self.bundle, require_ready=False)
        self._is_pwa = is_pwa
        self._csrf_token: str | None = None
        self._config: _PinRuntime | None = None
        self._srp: PinSrp | None = None
        self._otp_pending = False
        self._authenticated = False
        self._closed = False
        self._lock = asyncio.Lock()

    @classmethod
    def from_browser_cookies(
        cls,
        path: Path,
        *,
        browser: BrowserProfile | None = None,
        require_private: bool = True,
        deviceprint: str | None = None,
        antifraud_deviceprint: str | None = None,
        is_pwa: bool = False,
    ) -> "AsyncPinAuth":
        return cls(
            SessionBundle.from_browser_cookies(
                path,
                browser=browser,
                deviceprint=deviceprint,
                antifraud_deviceprint=antifraud_deviceprint,
                require_private=require_private,
            ),
            deviceprint=deviceprint,
            is_pwa=is_pwa,
        )

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if not self._closed:
            await self._transport.aclose()
            self._closed = True

    async def login(
        self,
        pin: str,
        *,
        captcha_code: str | None = None,
        audio_captcha_code: str | None = None,
    ) -> SessionBundle:
        """Authenticate once. Expected captcha/OTP stages are raised as typed challenges."""
        async with self._lock:
            self._ensure_open()
            if self._authenticated:
                return self.bundle
            if self._otp_pending:
                raise PinAuthError(
                    "Сначала завершите уже начатое SMS-подтверждение",
                    code="otp_already_pending",
                )
            if captcha_code is not None and audio_captcha_code is not None:
                raise ValueError("captcha_code и audio_captcha_code взаимоисключающие")
            # Captcha and wrong-PIN retries stay in the same frontend auth
            # process and reuse its mounted SrpClient/private ephemeral.
            config = self._config or await self._load_config()
            _validate_pin(pin, config.pin_length)
            srp: PinSrp | None = None
            try:
                srp = self._srp or PinSrp(config.n_hex, config.g_hex)
                self._srp = srp
                begin_body: dict[str, Any] = {"srp_A": srp.public_a_hex}
                if captcha_code is not None:
                    begin_body["captchaCode"] = _validate_short_code(captcha_code, "captcha_code")
                if audio_captcha_code is not None:
                    begin_body["audioCaptchaCode"] = _validate_short_code(
                        audio_captcha_code,
                        "audio_captcha_code",
                    )
                begin = await self._post(config, PIN_BEGIN, self._with_context(begin_body))
                server_b = _required_hex(begin, "srp_B")
                salt = _required_hex(begin, "srp_s")
                try:
                    m1 = srp.process_challenge(pin, salt_hex=salt, server_b_hex=server_b)
                except ValueError as error:
                    error.__traceback__ = None
                    raise PinAuthError(
                        "Сервер прислал некорректный SRP challenge",
                        code="invalid_srp_challenge",
                    ) from None
                logon = await self._post(
                    config,
                    PIN_LOGON,
                    self._with_context({"srp_M": m1}),
                )
                proof = logon.get("srp_R")
                if not isinstance(proof, str) or not srp.verify_server_proof(proof):
                    raise PinAuthError(
                        "Сервер не подтвердил SRP-доказательство",
                        code="invalid_server_proof",
                    )
                confirm_info = logon.get("confirmInfo")
                if confirm_info is not None:
                    if not isinstance(confirm_info, Mapping):
                        raise PinAuthError(
                            "Сервер прислал некорректный SMS challenge",
                            code="invalid_otp_challenge",
                        )
                    self._otp_pending = True
                    self._srp = None
                    raise _otp_required(confirm_info)
                redirect = logon.get("redirect")
                if not isinstance(redirect, str) or not redirect:
                    raise PinAuthError(
                        "В успешном PIN-ответе нет redirect",
                        code="missing_redirect",
                    )
                return await self._finish_redirect(config, redirect)
            finally:
                pin = ""
                srp = None

    async def confirm_otp(self, code: str) -> SessionBundle:
        async with self._lock:
            self._ensure_open()
            config = self._require_otp()
            body = self._with_context(
                {"confirmPassword": _validate_short_code(code, "SMS-код")},
            )
            response = await self._post(config, PIN_CONFIRM, body)
            redirect = response.get("redirect")
            if not isinstance(redirect, str) or not redirect:
                raise PinAuthError(
                    "В успешном SMS-ответе нет redirect",
                    code="missing_redirect",
                )
            return await self._finish_redirect(config, redirect)

    async def retry_otp(self) -> PinOtpRequired:
        """Request a new SMS code and return its updated lifetime/attempt metadata."""
        async with self._lock:
            self._ensure_open()
            config = self._require_otp()
            body: dict[str, Any] = {"isPwa": True} if self._is_pwa else {}
            response = await self._post(config, PIN_RETRY, body)
            confirm_info = response.get("confirmInfo")
            if not isinstance(confirm_info, Mapping):
                raise PinAuthError(
                    "Сервер не вернул новый SMS challenge",
                    code="invalid_otp_challenge",
                )
            return _otp_required(confirm_info)

    async def fetch_captcha(self, url: str) -> bytes:
        """Fetch a captcha URL returned by PinCaptchaRequired with the same cookie jar."""
        async with self._lock:
            self._ensure_open()
            if self._config is None:
                raise PinAuthError("PIN bootstrap ещё не выполнен", code="config_not_loaded")
            target = _safe_online_url(url, base=self._config.base_url + "/")
            auth_path = urlsplit(self._config.base_url).path.rstrip("/") + "/"
            if not urlsplit(target).path.startswith(auth_path):
                raise PinAuthError("Captcha URL вышел за auth base", code="unsafe_captcha_url")
            is_audio = "audio" in urlsplit(target).path.lower()
            response = await self._transport.get(
                target,
                accept_encoding="gzip, deflate, br, zstd",
                headers=_asset_headers(target, audio=is_audio),
            )
            if response.status_code != 200:
                raise PinAuthError(
                    f"Captcha не загружена: HTTP {response.status_code}",
                    code="captcha_fetch_failed",
                    status_code=response.status_code,
                )
            content = response.content
            if not isinstance(content, bytes) or not content or len(content) > 10 * 1024 * 1024:
                raise PinAuthError("Сервер вернул некорректную captcha", code="invalid_captcha_body")
            return content

    def export_session(self) -> SessionBundle:
        """Snapshot remembered-browser/auth cookies after any Set-Cookie rotation."""
        self._ensure_open()
        return self.bundle.with_cookie_jar(self._transport.cookie_jar())

    async def _load_config(self) -> _PinRuntime:
        response = await self._transport.get(
            AUTH_PAGE,
            accept_encoding="gzip, deflate, br, zstd",
            headers=_document_headers(),
        )
        if response.status_code != 200:
            raise PinAuthError(
                f"PIN bootstrap вернул HTTP {response.status_code}",
                code="bootstrap_failed",
                status_code=response.status_code,
            )
        try:
            config = _parse_pin_config(response.text)
        except (TypeError, ValueError) as error:
            raise PinAuthError(
                "Страница входа не содержит безопасный PIN config",
                code="invalid_frontend_config",
            ) from error
        self._config = config
        return config

    async def _post(
        self,
        config: _PinRuntime,
        path: str,
        body: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        response = await self._transport.post(
            _endpoint(config.base_url, path),
            json=body,
            accept_encoding="gzip, deflate, br, zstd",
            headers=self._pin_headers(config),
        )
        self._update_csrf(response)
        payload = _json_object(response)
        if not 200 <= response.status_code < 300:
            error = payload.get("error")
            code = error.get("code") if isinstance(error, Mapping) else None
            if code == "invalid_request" or (path == PIN_BEGIN and code == "service_unavailable"):
                # The frontend reloads the page and creates a fresh process.
                self._config = None
                self._srp = None
                self._csrf_token = None
                self._otp_pending = False
            _raise_pin_error(payload, response.status_code, config.base_url)
        return payload

    def _pin_headers(self, config: _PinRuntime) -> dict[str, str | None]:
        endpoint = _endpoint(config.base_url, PIN_BEGIN)
        headers: dict[str, str | None] = {
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "Origin": APP_ORIGIN,
            "Referer": AUTH_PAGE,
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": _fetch_site(APP_ORIGIN, endpoint),
            "X-Requested-With": None,
            "Process-Id": config.process_id,
            "Rq-Uid": _rq_uid(),
            "X-TS-AJAX-Request": "true",
        }
        if self._csrf_token:
            headers["X-CSRF-Token"] = self._csrf_token
        if _fetch_site(APP_ORIGIN, endpoint) == "same-origin":
            xsrf = _readable_cookie(self._transport, "XSRF-TOKEN", endpoint)
            if xsrf:
                headers["X-XSRF-TOKEN"] = unquote(xsrf)
        return headers

    def _update_csrf(self, response: ResponseLike) -> None:
        value = _header(response.headers, "x-csrf-token")
        if value:
            if len(value) > 8192 or "\r" in value or "\n" in value:
                raise PinAuthError("Сервер вернул некорректный CSRF token", code="invalid_csrf")
            self._csrf_token = value

    async def _finish_redirect(self, config: _PinRuntime, redirect: str) -> SessionBundle:
        current = _safe_online_url(redirect, base=APP_ORIGIN + "/")
        response: ResponseLike | None = None
        post_redirect = config.redirect_post
        for _ in range(10):
            if post_redirect:
                response = await self._transport.post(
                    current,
                    json=None,
                    accept_encoding="gzip, deflate, br, zstd",
                    headers=_seamless_headers(
                        current,
                        redirect=True,
                        seamless=config.seamless_web,
                    ),
                )
            else:
                response = await self._transport.get(
                    current,
                    accept_encoding="gzip, deflate, br, zstd",
                    headers=_document_headers(referer=AUTH_PAGE, target=current),
                )
            if response.status_code in _REDIRECT_STATUSES:
                location = _header(response.headers, "location")
                if not location:
                    raise PinAuthError("Redirect не содержит Location", code="invalid_redirect")
                current = _safe_online_url(location, base=current)
                post_redirect = post_redirect and response.status_code in {307, 308}
                continue
            if response.status_code != 200:
                raise PinAuthError(
                    f"Финальная навигация вернула HTTP {response.status_code}",
                    code="redirect_failed",
                    status_code=response.status_code,
                )
            break
        else:
            raise PinAuthError("Слишком длинная цепочка redirect", code="redirect_loop")

        response_url = _header(response.headers, "x-response-url") if response is not None else None
        effective_url = _safe_online_url(response_url, base=current) if response_url else current
        api_base = _api_base_from_main_html(response.text) if response is not None else None
        if api_base is not None:
            parsed = urlsplit(effective_url)
            web_base = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
        else:
            if current != f"{APP_ORIGIN}/app/main":
                current = f"{APP_ORIGIN}/app/main"
                response = await self._transport.get(
                    current,
                    accept_encoding="gzip, deflate, br, zstd",
                    headers=_document_headers(referer=AUTH_PAGE, target=current),
                )
                if response.status_code != 200:
                    raise PinAuthError(
                        f"Проверка /app/main вернула HTTP {response.status_code}",
                        code="redirect_failed",
                        status_code=response.status_code,
                    )
            resolved_host = _ufs_host_from_app_shell(response.text) if response is not None else None
            if resolved_host is None:
                raise PinAuthError(
                    "После redirect /app/main не выдал UFS host",
                    code="missing_ufs_host",
                )
            web_base = resolved_host

            main_url = f"{web_base}/main"
            main_response = await self._transport.get(
                main_url,
                accept_encoding="gzip, deflate, br, zstd",
                headers=_document_headers(referer=current, target=main_url),
            )
            if main_response.status_code != 200:
                raise PinAuthError(
                    f"UFS bootstrap вернул HTTP {main_response.status_code}",
                    code="ufs_bootstrap_failed",
                    status_code=main_response.status_code,
                )
            api_base = _api_base_from_main_html(main_response.text)
            if api_base is None:
                raise PinAuthError(
                    "UFS bootstrap не выдал API host",
                    code="missing_ufs_api_host",
                )

        if config.seamless_web:
            ready_url = f"{web_base}/api/front/ready"
            ready_response = await self._transport.get(
                ready_url,
                accept_encoding="gzip, deflate, br, zstd",
                headers=_seamless_headers(ready_url, redirect=False),
            )
            if ready_response.status_code != 200:
                raise PinAuthError(
                    f"UFS ready-check вернул HTTP {ready_response.status_code}",
                    code="ufs_ready_failed",
                    status_code=ready_response.status_code,
                )

        snapshot = replace(self.bundle, api_base=api_base, web_base=web_base).with_cookie_jar(
            self._transport.cookie_jar()
        )
        try:
            SberCredentials.from_bundle(snapshot)
        except MissingSession as error:
            raise PinAuthError(
                "После redirect сервер не выдал UFS-сессию",
                code="missing_ufs_session",
            ) from error
        self.bundle = snapshot
        self._otp_pending = False
        self._srp = None
        self._authenticated = True
        return snapshot

    def _with_context(self, body: Mapping[str, Any]) -> dict[str, Any]:
        result = dict(body)
        if self._deviceprint is not None:
            result["deviceprint"] = self._deviceprint
        if self._is_pwa:
            result["isPwa"] = True
        return result

    def _require_otp(self) -> _PinRuntime:
        if not self._otp_pending or self._config is None:
            raise PinAuthError("Активного SMS challenge нет", code="otp_not_pending")
        return self._config

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("PIN auth client уже закрыт")


class AsyncPrimaryAuth(AsyncPinAuth):
    """Cold-browser login/password SRP, SMS confirmation and PIN enrollment."""

    def __init__(self, bundle: SessionBundle, **kwargs: Any):
        super().__init__(bundle, **kwargs)
        self._primary_srp: PinSrp | None = None
        self._primary_token: str | None = None
        self._primary_otp_pending = False
        self._pin_public_key: str | None = None

    @classmethod
    def new(
        cls,
        *,
        deviceprint: str,
        browser: BrowserProfile | None = None,
        antifraud_deviceprint: str | None = None,
        transport: AsyncTransport | None = None,
        is_pwa: bool = False,
    ) -> "AsyncPrimaryAuth":
        """Start with an empty cookie jar; the bootstrap response creates it."""
        bundle = SessionBundle(
            api_base=APP_ORIGIN,
            web_base=APP_ORIGIN,
            cookies=(),
            browser=browser or BrowserProfile(),
            deviceprint=_validate_deviceprint(deviceprint),
            antifraud_deviceprint=antifraud_deviceprint,
        )
        return cls(bundle, transport=transport, is_pwa=is_pwa)

    async def login(  # type: ignore[override]  # cold-login flow deliberately reuses the PIN base
        self,
        login: str,
        password: str,
        *,
        store_login: bool = True,
        public_key_credential_available: bool = False,
        captcha_code: str | None = None,
        audio_captcha_code: str | None = None,
    ) -> SessionBundle | None:
        """Run login SRP. Returns a session only for a direct redirect."""
        async with self._lock:
            self._ensure_open()
            if self._authenticated:
                return self.bundle
            if self._primary_otp_pending:
                raise PinAuthError(
                    "Сначала завершите уже начатое SMS-подтверждение",
                    code="otp_already_pending",
                )
            if type(store_login) is not bool or type(public_key_credential_available) is not bool:
                raise TypeError("store_login и public_key_credential_available должны быть bool")
            if captcha_code is not None and audio_captcha_code is not None:
                raise ValueError("captcha_code и audio_captcha_code взаимоисключающие")
            login = _validate_credential(login, "login", 256)
            password = _validate_credential(password, "password", 1024)
            config = self._config or await self._load_primary_config()
            srp = PinSrp(config.n_hex, config.g_hex)
            try:
                begin_body = {
                    **self._primary_context(),
                    "operation": "button.begin",
                    "login": login,
                    "pageInputType": "INDEX",
                    "storeLogin": _form_bool(store_login),
                    "srp_A": srp.public_a_hex,
                    "publicKeyCredentialAvailable": _form_bool(
                        public_key_credential_available
                    ),
                }
                if self._primary_token is not None:
                    begin_body["token"] = self._primary_token
                if captcha_code is not None:
                    begin_body["captchaCode"] = _validate_short_code(
                        captcha_code,
                        "captcha_code",
                    )
                if audio_captcha_code is not None:
                    begin_body["audioCaptchaCode"] = _validate_short_code(
                        audio_captcha_code,
                        "audio_captcha_code",
                    )
                begin = await self._post_primary_form(
                    config,
                    begin_body,
                )
                challenge = _required_object(begin, "srpInfo")
                token = _required_auth_token(begin)
                try:
                    m1 = srp.process_challenge(
                        password,
                        salt_hex=_required_hex(challenge, "srp_s"),
                        server_b_hex=_required_hex(challenge, "srp_B"),
                    )
                except ValueError as error:
                    error.__traceback__ = None
                    raise PinAuthError(
                        "Сервер прислал некорректный login SRP challenge",
                        code="invalid_srp_challenge",
                    ) from None
                proof = await self._post_primary_form(
                    config,
                    {
                        **self._primary_context(),
                        "org.apache.struts.taglib.html.TOKEN": token,
                        "operation": "button.next",
                        "login": login,
                        "pageInputType": "INDEX",
                        "storeLogin": _form_bool(store_login),
                        "srp_M": m1,
                        "token": token,
                    },
                )
                _verify_primary_proof(srp, proof)
                self._primary_srp = srp
                return await self._consume_primary_response(config, proof)
            finally:
                password = ""
                del srp

    async def confirm_otp(self, code: str) -> SessionBundle | None:  # type: ignore[override]
        async with self._lock:
            self._ensure_open()
            config, token, srp = self._require_primary_otp()
            response = await self._post_primary_form(
                config,
                {
                    **self._primary_context(),
                    "org.apache.struts.taglib.html.TOKEN": token,
                    "operation": "button.next",
                    "confirmPassword": _validate_short_code(code, "SMS-код"),
                    "pageInputType": "INDEX",
                    "token": token,
                },
            )
            _verify_optional_primary_proof(srp, response)
            result = await self._consume_primary_response(config, response)
            self._primary_otp_pending = False
            return result

    async def retry_otp(self) -> PinOtpRequired:
        async with self._lock:
            self._ensure_open()
            config, token, _ = self._require_primary_otp()
            response = await self._post_primary_form(
                config,
                {
                    **self._primary_context(),
                    "org.apache.struts.taglib.html.TOKEN": token,
                    "operation": "button.getNewPass",
                    "pageInputType": "INDEX",
                    "token": token,
                },
            )
            self._primary_token = _optional_auth_token(response) or token
            if response.get("state") == "ATTEMPTS_EXHAUSTED" or _form_true(
                response.get("smsRequestAttemptsExhausted")
            ):
                raise PinAuthError(
                    "Лимит запросов нового SMS-кода исчерпан",
                    code="attempts_limit_reached",
                )
            return PinOtpRequired(
                lifetime=_coerce_nonnegative_int(response.get("timeout")),
                remaining_attempts=None,
            )

    async def create_pin(self, pin: str) -> SessionBundle:
        """Encrypt the new PIN exactly as forge RSA-OAEP and finish UFS login."""
        async with self._lock:
            self._ensure_open()
            if self._authenticated:
                return self.bundle
            config = self._config
            public_key = self._pin_public_key
            if config is None or public_key is None:
                raise PinAuthError(
                    "Сервер ещё не разрешил создание PIN",
                    code="pin_create_not_ready",
                )
            _validate_pin(pin, config.pin_length)
            try:
                try:
                    encrypted_pin = _rsa_oaep_encrypt(public_key, pin)
                except ValueError as error:
                    error.__traceback__ = None
                    raise PinAuthError(
                        "Сервер прислал некорректный RSA public key",
                        code="invalid_pin_public_key",
                    ) from None
                await self._post(
                    config,
                    PIN_CREATE,
                    self._with_context({"pin": encrypted_pin}),
                )
                # PIN accepted server-side: drop the key now so a retry can't reuse a
                # spent key. On any earlier failure the key is kept, so create_pin stays
                # retryable instead of dead-ending on pin_create_not_ready.
                self._pin_public_key = None
                return await self._finish_primary_auth(config)
            finally:
                pin = ""

    async def _load_primary_config(self) -> _PinRuntime:
        response = await self._transport.get(
            AUTH_PAGE,
            accept_encoding="gzip, deflate, br, zstd",
            headers=_document_headers(),
        )
        if response.status_code != 200:
            raise PinAuthError(
                f"Auth bootstrap вернул HTTP {response.status_code}",
                code="bootstrap_failed",
                status_code=response.status_code,
            )
        try:
            config = _parse_primary_config(response.text)
        except (TypeError, ValueError) as error:
            raise PinAuthError(
                "Страница входа не содержит безопасный primary auth config",
                code="invalid_frontend_config",
            ) from error
        self._config = config
        return config

    async def _post_primary_form(
        self,
        config: _PinRuntime,
        body: Mapping[str, str],
    ) -> Mapping[str, Any]:
        response = await self._transport.post_form(
            _endpoint(config.base_url, PRIMARY_AUTH),
            data=body,
            accept_encoding="gzip, deflate, br, zstd",
            headers=_primary_headers(config),
        )
        self._update_csrf(response)
        payload = _json_object(response)
        token = _optional_auth_token(payload)
        if token is not None:
            self._primary_token = token
        error = payload.get("error")
        # Captcha can arrive on an HTTP 200 with an error body, so detect it before the
        # status gate — otherwise it degrades to a generic PinAuthError the CLI cannot
        # turn into a captcha prompt.
        if isinstance(error, Mapping) and _form_true(error.get("captcha")):
            invalid = error.get("field") in {"captchaCode", "audioCaptchaCode"}
            captcha = {
                "imageUrl": "captcha.png",
                "audioUrl": "audiocaptcha",
            }
            raise PinCaptchaRequired(
                "Captcha введена неверно" if invalid else "Сбер запросил captcha",
                code="invalid_captcha" if invalid else "need_captcha",
                status_code=response.status_code,
                image_url=_captcha_url(captcha, "imageUrl", config.base_url),
                audio_url=_captcha_url(captcha, "audioUrl", config.base_url),
            )
        if not 200 <= response.status_code < 300:
            server_code = error.get("code") if isinstance(error, Mapping) else None
            code = str(server_code) if server_code is not None else "primary_auth_failed"
            raise PinAuthError(
                f"Primary auth отклонён: {code}",
                code=code,
                status_code=response.status_code,
            )
        known_state = payload.get("state") in {
            "NEED_CONFIRM",
            "NOT_REQUIRED",
            "WRONG_PASS",
            "ATTEMPTS_EXHAUSTED",
        }
        if (
            not known_state
            and isinstance(error, Mapping)
            and error.get("code") not in (None, 200, "200")
        ):
            code = str(error.get("code") or "primary_auth_failed")
            raise PinAuthError(
                f"Primary auth отклонён: {code}",
                code=code,
                status_code=response.status_code,
            )
        return payload

    async def _consume_primary_response(
        self,
        config: _PinRuntime,
        payload: Mapping[str, Any],
    ) -> SessionBundle | None:
        token = _optional_auth_token(payload)
        if token is not None:
            self._primary_token = token
        state = payload.get("state")
        if state == "NEED_CONFIRM":
            if self._primary_token is None:
                raise PinAuthError("SMS challenge не содержит token", code="invalid_otp_challenge")
            self._primary_otp_pending = True
            raise PinOtpRequired(
                lifetime=_coerce_nonnegative_int(payload.get("timeout")),
                remaining_attempts=None,
            )
        if state == "WRONG_PASS":
            raise PinAuthError("SMS-код неверен", code="wrong_code")
        # smsRequestAttemptsExhausted means "no more resends" and rides along on
        # NOT_REQUIRED/WRONG_PASS success payloads; only the explicit state is terminal.
        if state == "ATTEMPTS_EXHAUSTED":
            self._primary_otp_pending = False
            raise PinAuthError("Лимит SMS-попыток исчерпан", code="attempts_limit_reached")

        pin_info = payload.get("pinInfo")
        if isinstance(pin_info, Mapping):
            if _form_true(pin_info.get("webPinSkip")):
                return await self._finish_primary_auth(config)
            public_key = pin_info.get("publicKey")
            if isinstance(public_key, str) and public_key:
                self._pin_public_key = public_key
                return None
        redirect = payload.get("redirect")
        if isinstance(redirect, str) and redirect:
            return await self._finish_redirect(config, redirect)
        if payload.get("webAuthnInfo") is not None:
            raise PinAuthError(
                "Сервер требует неподдерживаемый обязательный WebAuthn шаг",
                code="webauthn_required",
            )
        raise PinAuthError(
            "Primary auth не вернул pinInfo или redirect",
            code="invalid_primary_auth_state",
        )

    async def _finish_primary_auth(self, config: _PinRuntime) -> SessionBundle:
        response = await self._post(config, AUTH_FINISH, self._with_context({}))
        redirect = response.get("redirect")
        if not isinstance(redirect, str) or not redirect:
            raise PinAuthError(
                "В финальном auth-ответе нет redirect",
                code="missing_redirect",
            )
        return await self._finish_redirect(config, redirect)

    def _primary_context(self) -> dict[str, str]:
        return {
            "deviceprint": self._deviceprint,
            "jsEvents": "",
            "domElements": "",
        }

    def _require_primary_otp(self) -> tuple[_PinRuntime, str, PinSrp]:
        if (
            not self._primary_otp_pending
            or self._config is None
            or self._primary_token is None
            or self._primary_srp is None
        ):
            raise PinAuthError("Активного primary SMS challenge нет", code="otp_not_pending")
        return self._config, self._primary_token, self._primary_srp


def _parse_primary_config(html: str) -> _PinRuntime:
    config = _frontend_config_properties(html)
    if _literal_string(config, "authTypeByCookie") != "start":
        raise ValueError("browser is not in primary auth mode")
    srp = _object_properties(config.get("srpConfig", ""))
    if _literal_bool(srp, "enabled") is not True:
        raise ValueError("primary SRP is disabled")
    pin = _object_properties(config.get("pinConfig", ""))
    if _literal_bool(pin, "enabled") is not True or _literal_bool(pin, "hasPin") is not False:
        raise ValueError("new PIN enrollment is unavailable")
    validation = _object_properties(config.get("validation", ""))
    pin_validation = _object_properties(validation.get("pin", ""))
    pin_length = _literal_int(pin_validation, "length")
    if not 4 <= pin_length <= 12:
        raise ValueError("invalid PIN length")
    n_hex = _literal_string(srp, "N")
    g_hex = _literal_string(srp, "g")
    n = _hex_int("N", n_hex)
    g = _hex_int("g", g_hex)
    if not 2048 <= n.bit_length() <= 8192 or not 1 < g < n:
        raise ValueError("unsafe SRP group")
    return _PinRuntime(
        _normalize_auth_base(_literal_string(config, "baseApiUrl")),
        _validated_process_id(config),
        pin_length,
        n_hex,
        g_hex,
        _optional_literal_bool(config, "isSeamlessWeb"),
        _optional_literal_bool(config, "isUfsRedirectMethodPostEnabled"),
    )


def _parse_pin_config(html: str) -> _PinRuntime:
    config = _frontend_config_properties(html)
    pin_source = config.get("pinConfig")
    if pin_source is None:
        raise ValueError("pinConfig is absent")
    pin = _object_properties(pin_source)

    base_url = _normalize_auth_base(_literal_string(config, "baseApiUrl"))
    process_id = _validated_process_id(config)
    if _literal_string(config, "authTypeByCookie") != "pin":
        raise ValueError("remembered browser is not in PIN auth mode")
    if _literal_bool(pin, "enabled") is not True or _literal_bool(pin, "hasPin") is not True:
        raise ValueError("PIN is not enabled for this remembered browser")
    pin_length = _literal_int(pin, "length")
    if not 4 <= pin_length <= 12:
        raise ValueError("invalid PIN length")
    n_hex = _literal_string(pin, "srp_N")
    g_hex = _literal_string(pin, "srp_g")
    n = _hex_int("N", n_hex)
    g = _hex_int("g", g_hex)
    if not 2048 <= n.bit_length() <= 8192 or not 1 < g < n:
        raise ValueError("unsafe SRP group")
    return _PinRuntime(
        base_url,
        process_id,
        pin_length,
        n_hex,
        g_hex,
        _optional_literal_bool(config, "isSeamlessWeb"),
        _optional_literal_bool(config, "isUfsRedirectMethodPostEnabled"),
    )


def _frontend_config_properties(html: str) -> dict[str, str]:
    if not isinstance(html, str) or not html or len(html) > 4 * 1024 * 1024:
        raise ValueError("invalid auth HTML")
    assignments = list(_CONFIG_ASSIGNMENT.finditer(html))
    if len(assignments) != 1:
        raise ValueError("window.config assignment must be unique")
    start = _skip_space_comments(html, assignments[0].end())
    if start >= len(html) or html[start] != "{":
        raise ValueError("window.config must be an object literal")
    config_source, _ = _balanced_object(html, start)
    return _object_properties(config_source)


def _validated_process_id(config: Mapping[str, str]) -> str:
    process_id = _literal_string(config, "processId")
    if not process_id or len(process_id) > 512 or _has_controls(process_id):
        raise ValueError("invalid processId")
    return process_id


def _balanced_object(source: str, start: int) -> tuple[str, int]:
    depth = 0
    index = start
    while index < len(source):
        char = source[index]
        if char in "\"'`":
            index = _skip_string(source, index)
            continue
        if char == "/" and index + 1 < len(source) and source[index + 1] in "/*":
            index = _skip_comment(source, index)
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[start:index + 1], index + 1
            if depth < 0:
                break
        index += 1
    raise ValueError("unterminated object literal")


def _object_properties(source: str) -> dict[str, str]:
    if not isinstance(source, str):
        raise TypeError("object source")
    index = _skip_space_comments(source, 0)
    if index >= len(source) or source[index] != "{":
        raise ValueError("expected object literal")
    index += 1
    result: dict[str, str] = {}
    while True:
        index = _skip_space_comments(source, index)
        if index >= len(source):
            raise ValueError("unterminated object")
        if source[index] == "}":
            if _skip_space_comments(source, index + 1) != len(source):
                raise ValueError("trailing object data")
            return result
        key, index = _property_key(source, index)
        index = _skip_space_comments(source, index)
        if index >= len(source) or source[index] != ":":
            raise ValueError("object key without colon")
        index = _skip_space_comments(source, index + 1)
        value_start = index
        index = _property_value_end(source, index)
        value = source[value_start:index].strip()
        if not value or key in result:
            raise ValueError("empty or duplicate object property")
        result[key] = value
        index = _skip_space_comments(source, index)
        if index >= len(source):
            raise ValueError("unterminated object")
        if source[index] == ",":
            index += 1
            continue
        if source[index] != "}":
            raise ValueError("invalid object delimiter")


def _property_key(source: str, index: int) -> tuple[str, int]:
    if source[index] == '"':
        end = _skip_string(source, index)
        try:
            key = json.loads(source[index:end])
        except json.JSONDecodeError as error:
            raise ValueError("invalid quoted key") from error
        if not isinstance(key, str):
            raise ValueError("object key must be a string")
        return key, end
    match = _IDENTIFIER.match(source, index)
    if match is None:
        raise ValueError("invalid object key")
    return match.group(0), match.end()


def _property_value_end(source: str, index: int) -> int:
    stack: list[str] = []
    pairs = {"{": "}", "[": "]", "(": ")"}
    while index < len(source):
        char = source[index]
        if char in "\"'`":
            index = _skip_string(source, index)
            continue
        if char == "/" and index + 1 < len(source) and source[index + 1] in "/*":
            index = _skip_comment(source, index)
            continue
        if char in pairs:
            stack.append(pairs[char])
        elif char in "}])":
            if stack:
                if char != stack.pop():
                    raise ValueError("mismatched value delimiter")
            elif char == "}":
                return index
            else:
                raise ValueError("unexpected value delimiter")
        elif char == "," and not stack:
            return index
        index += 1
    raise ValueError("unterminated property value")


def _skip_space_comments(source: str, index: int) -> int:
    while index < len(source):
        if source[index].isspace():
            index += 1
        elif source[index] == "/" and index + 1 < len(source) and source[index + 1] in "/*":
            index = _skip_comment(source, index)
        else:
            break
    return index


def _skip_string(source: str, index: int) -> int:
    quote = source[index]
    index += 1
    while index < len(source):
        if source[index] == "\\":
            index += 2
        elif source[index] == quote:
            return index + 1
        else:
            index += 1
    raise ValueError("unterminated string")


def _skip_comment(source: str, index: int) -> int:
    if source[index:index + 2] == "//":
        end = source.find("\n", index + 2)
        return len(source) if end < 0 else end + 1
    if source[index:index + 2] == "/*":
        end = source.find("*/", index + 2)
        if end < 0:
            raise ValueError("unterminated comment")
        return end + 2
    return index


def _literal_string(properties: Mapping[str, str], key: str) -> str:
    raw = properties.get(key)
    if raw is None or not raw.startswith('"'):
        raise ValueError(f"{key} must be a JSON string literal")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid {key}") from error
    if not isinstance(value, str):
        raise ValueError(f"invalid {key}")
    return value


def _literal_bool(properties: Mapping[str, str], key: str) -> bool:
    raw = properties.get(key)
    if raw == "true":
        return True
    if raw == "false":
        return False
    raise ValueError(f"invalid {key}")


def _optional_literal_bool(properties: Mapping[str, str], key: str) -> bool:
    return False if key not in properties else _literal_bool(properties, key)


def _literal_int(properties: Mapping[str, str], key: str) -> int:
    raw = properties.get(key)
    if raw is None or re.fullmatch(r"-?(?:0|[1-9][0-9]*)", raw) is None:
        raise ValueError(f"invalid {key}")
    return int(raw)


def _normalize_auth_base(value: str) -> str:
    if not value or value != value.strip() or _has_controls(value) or "\\" in value:
        raise ValueError("invalid auth base")
    if _online_url(value):
        parsed = urlsplit(value)
        if parsed.query or parsed.fragment:
            raise ValueError("auth base cannot contain query or fragment")
        return value.rstrip("/")
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
        raise ValueError("invalid relative auth base")
    pieces = [piece for piece in parsed.path.split("/") if piece]
    if not pieces or any(piece in {".", ".."} for piece in pieces):
        raise ValueError("invalid relative auth base")
    result = f"{APP_ORIGIN}/{'/'.join(pieces)}"
    if not _online_url(result):
        raise ValueError("invalid auth base host")
    return result


def _endpoint(base: str, path: str) -> str:
    result = f"{base.rstrip('/')}/{path.lstrip('/')}"
    if not _online_url(result):
        raise PinAuthError("Endpoint вышел за online.sberbank.ru", code="unsafe_endpoint")
    return result


def _safe_online_url(value: str, *, base: str) -> str:
    if not isinstance(value, str) or not value or _has_controls(value) or "\\" in value:
        raise PinAuthError("Сервер вернул небезопасный URL", code="unsafe_redirect")
    result = urljoin(base, value)
    if not _online_url(result):
        raise PinAuthError("Сервер вернул внешний URL", code="unsafe_redirect")
    parsed = urlsplit(result)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))


def _document_headers(
    *,
    referer: str | None = None,
    target: str = AUTH_PAGE,
) -> dict[str, str | None]:
    return {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Content-Type": None,
        "Origin": None,
        "Referer": referer,
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": _fetch_site(referer, target) if referer else "none",
        "Sec-Fetch-User": "?1",
        "Upgrade-Insecure-Requests": "1",
        "X-Requested-With": None,
    }


def _primary_headers(config: _PinRuntime) -> dict[str, str | None]:
    target = _endpoint(config.base_url, PRIMARY_AUTH)
    return {
        "Accept": "application/json, text/plain, */*",
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": APP_ORIGIN,
        "Referer": AUTH_PAGE,
        "Page-Id": "",
        "Process-Id": config.process_id,
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": _fetch_site(APP_ORIGIN, target),
        "X-TS-AJAX-Request": "true",
        "X-Requested-With": None,
    }


def _seamless_headers(
    target: str,
    *,
    redirect: bool,
    seamless: bool = True,
) -> dict[str, str | None]:
    return {
        "Accept": "*/*" if redirect else "application/json, text/plain, */*",
        "Content-Type": "application/json; charset=utf-8" if redirect else None,
        "Origin": APP_ORIGIN,
        "Referer": APP_ORIGIN + "/",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": _fetch_site(APP_ORIGIN, target),
        "X-Seamless-Web": "true" if redirect and seamless else None,
        "X-Requested-With": None,
    }


def _asset_headers(target: str, *, audio: bool) -> dict[str, str | None]:
    return {
        "Accept": (
            "audio/webm,audio/ogg,audio/wav,audio/*;q=0.9,*/*;q=0.8"
            if audio
            else "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8"
        ),
        "Content-Type": None,
        "Origin": None,
        "Referer": AUTH_PAGE,
        "Sec-Fetch-Dest": "audio" if audio else "image",
        "Sec-Fetch-Mode": "no-cors",
        "Sec-Fetch-Site": _fetch_site(AUTH_PAGE, target),
        "X-Requested-With": None,
    }


def _json_object(response: ResponseLike) -> Mapping[str, Any]:
    try:
        payload = response.json()
    except Exception as error:
        raise PinAuthError(
            f"PIN endpoint вернул некорректный JSON (HTTP {response.status_code})",
            code="invalid_json",
            status_code=response.status_code,
        ) from error
    if not isinstance(payload, Mapping):
        raise PinAuthError(
            "PIN endpoint должен вернуть JSON object",
            code="invalid_json",
            status_code=response.status_code,
        )
    return payload


def _required_object(payload: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = payload.get(key)
    if not isinstance(value, Mapping):
        raise PinAuthError(f"Auth endpoint не вернул {key}", code="invalid_primary_auth_state")
    return value


def _optional_auth_token(payload: Mapping[str, Any]) -> str | None:
    value = payload.get("token")
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > 8192 or _has_controls(value):
        raise PinAuthError("Сервер вернул некорректный auth token", code="invalid_auth_token")
    return value


def _required_auth_token(payload: Mapping[str, Any]) -> str:
    token = _optional_auth_token(payload)
    if token is None:
        raise PinAuthError("Auth challenge не содержит token", code="missing_auth_token")
    return token


def _verify_primary_proof(srp: PinSrp, payload: Mapping[str, Any]) -> None:
    proof = _required_object(payload, "srpInfo").get("srp_R")
    if not isinstance(proof, str) or not srp.verify_server_proof(proof):
        raise PinAuthError(
            "Сервер не подтвердил login SRP-доказательство",
            code="invalid_server_proof",
        )


def _verify_optional_primary_proof(srp: PinSrp, payload: Mapping[str, Any]) -> None:
    info = payload.get("srpInfo")
    if not isinstance(info, Mapping) or "srp_R" not in info:
        return
    _verify_primary_proof(srp, payload)


def _form_bool(value: bool) -> str:
    return "true" if value else "false"


def _form_true(value: Any) -> bool:
    return value is True or value == "true"


def _coerce_nonnegative_int(value: Any) -> int | None:
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return int(value)
    return None


def _raise_pin_error(payload: Mapping[str, Any], status: int, auth_base: str) -> None:
    error = payload.get("error")
    code = error.get("code") if isinstance(error, Mapping) else None
    if not isinstance(code, str) or not code:
        code = "unknown_pin_error"
    pin_info = payload.get("pinInfo")
    confirm_info = payload.get("confirmInfo")
    details = pin_info if isinstance(pin_info, Mapping) else confirm_info
    remaining = _optional_nonnegative_int(details, "remainingAttempts")
    reset_cookies = bool(details.get("resetCookies")) if isinstance(details, Mapping) else False
    if code in {"need_captcha", "invalid_captcha"}:
        captcha = payload.get("captcha")
        image = _captcha_url(captcha, "imageUrl", auth_base)
        audio = _captcha_url(captcha, "audioUrl", auth_base)
        raise PinCaptchaRequired(
            "Сбер запросил captcha" if code == "need_captcha" else "Captcha введена неверно",
            code=code,
            status_code=status,
            image_url=image,
            audio_url=audio,
        )
    messages = {
        "wrong_pin": "PIN отклонён сервером",
        "pin_blocked": "PIN заблокирован",
        "pin_disabled": "Вход по PIN отключён",
        "pin_unavailable": "Вход по PIN недоступен",
        "wrong_code": "SMS-код неверен",
        "expired_code": "SMS-код истёк",
        "attempts_limit_reached": "Лимит попыток исчерпан",
        "too_early": "Новый SMS-код запрошен слишком рано",
        "user_is_blocked": "Профиль пользователя заблокирован",
        "user_channel_blocked": "Канал пользователя заблокирован",
        "temporarily_unavailable": "Сервис временно недоступен",
    }
    raise PinAuthError(
        messages.get(code, f"PIN-вход отклонён: {code}"),
        code=code,
        status_code=status,
        remaining_attempts=remaining,
        reset_cookies=reset_cookies,
    )


def _captcha_url(payload: Any, key: str, auth_base: str) -> str | None:
    if not isinstance(payload, Mapping) or not isinstance(payload.get(key), str):
        return None
    try:
        raw = payload[key]
        target = raw if _online_url(raw) else f"{auth_base.rstrip('/')}/{raw.lstrip('/')}"
        target = _safe_online_url(target, base=auth_base + "/")
        separator = "&" if "?" in target else "?"
        return f"{target}{separator}noc={time.time_ns() // 1_000_000}"
    except PinAuthError:
        return None


def _otp_required(confirm_info: Mapping[str, Any]) -> PinOtpRequired:
    return PinOtpRequired(
        lifetime=_optional_nonnegative_int(confirm_info, "lifetime"),
        remaining_attempts=_optional_nonnegative_int(confirm_info, "remainingAttempts"),
    )


def _optional_nonnegative_int(payload: Mapping[str, Any] | None, key: str) -> int | None:
    if not isinstance(payload, Mapping) or key not in payload:
        return None
    value = payload[key]
    return value if type(value) is int and value >= 0 else None


def _required_hex(payload: Mapping[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or _HEX.fullmatch(value) is None:
        raise PinAuthError(
            f"PIN endpoint не вернул корректный {key}",
            code="invalid_srp_challenge",
        )
    return value


def _validate_pin(pin: str, length: int) -> None:
    if (
        not isinstance(pin, str)
        or len(pin) != length
        or not pin.isascii()
        or not pin.isdigit()
    ):
        raise ValueError(f"PIN должен состоять ровно из {length} ASCII-цифр")


def _validate_deviceprint(value: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 64 * 1024 or _has_controls(value):
        raise ValueError("deviceprint должен быть непустой строкой без control characters")
    return value


def _validate_short_code(value: str, name: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 32 or _has_controls(value):
        raise ValueError(f"{name} должен быть строкой длиной от 1 до 32 символов")
    return value


def _validate_credential(value: str, name: str, max_length: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > max_length
        or _has_controls(value)
    ):
        raise ValueError(f"{name} должен быть непустой строкой безопасной длины")
    return value


def _rsa_oaep_encrypt(public_key_body: str, value: str, *, seed: bytes | None = None) -> str:
    """node-forge RSA-OAEP defaults: SHA-1, MGF1/SHA-1 and an empty label."""
    modulus, exponent = _rsa_public_numbers(public_key_body)
    width = (modulus.bit_length() + 7) // 8
    message = value.encode("utf-8")
    digest_size = sha1().digest_size
    if len(message) > width - 2 * digest_size - 2:
        raise ValueError("значение слишком длинное для RSA-OAEP ключа")
    if seed is None:
        seed = secrets.token_bytes(digest_size)
    if not isinstance(seed, bytes) or len(seed) != digest_size:
        raise ValueError("RSA-OAEP seed должен иметь длину SHA-1")
    data_block = (
        sha1(b"").digest()
        + b"\0" * (width - len(message) - 2 * digest_size - 2)
        + b"\x01"
        + message
    )
    masked_data = _xor_bytes(data_block, _mgf1(seed, width - digest_size - 1))
    masked_seed = _xor_bytes(seed, _mgf1(masked_data, digest_size))
    encoded = b"\0" + masked_seed + masked_data
    encrypted = pow(int.from_bytes(encoded, "big"), exponent, modulus).to_bytes(width, "big")
    return base64.b64encode(encrypted).decode("ascii")


def _mgf1(seed: bytes, length: int) -> bytes:
    result = bytearray()
    for counter in range((length + sha1().digest_size - 1) // sha1().digest_size):
        result.extend(sha1(seed + counter.to_bytes(4, "big")).digest())
    return bytes(result[:length])


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError("RSA-OAEP mask length mismatch")
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def _rsa_public_numbers(public_key_body: str) -> tuple[int, int]:
    if not isinstance(public_key_body, str) or not public_key_body:
        raise ValueError("RSA public key отсутствует")
    try:
        der = base64.b64decode("".join(public_key_body.split()), validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("RSA public key не является Base64 DER") from error
    outer, end = _der_value(der, 0, 0x30)
    if end != len(der) or not outer:
        raise ValueError("некорректный RSA public key DER")
    if outer[0] == 0x30:  # SubjectPublicKeyInfo
        algorithm, offset = _der_value(outer, 0, 0x30)
        if b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" not in algorithm:
            raise ValueError("public key algorithm is not rsaEncryption")
        bit_string, offset = _der_value(outer, offset, 0x03)
        if offset != len(outer) or not bit_string or bit_string[0] != 0:
            raise ValueError("некорректный RSA SubjectPublicKeyInfo")
        rsa, rsa_end = _der_value(bit_string, 1, 0x30)
        if rsa_end != len(bit_string):
            raise ValueError("лишние данные RSA public key")
    else:  # PKCS#1 RSAPublicKey
        rsa = outer
    modulus_raw, offset = _der_value(rsa, 0, 0x02)
    exponent_raw, offset = _der_value(rsa, offset, 0x02)
    if offset != len(rsa):
        raise ValueError("лишние данные RSA public key")
    modulus = _positive_der_integer(modulus_raw)
    exponent = _positive_der_integer(exponent_raw)
    if modulus.bit_length() < 2048 or exponent < 3 or exponent % 2 == 0:
        raise ValueError("небезопасный RSA public key")
    return modulus, exponent


def _der_value(data: bytes, offset: int, expected_tag: int) -> tuple[bytes, int]:
    if offset >= len(data) or data[offset] != expected_tag:
        raise ValueError("неожиданный ASN.1 tag")
    offset += 1
    if offset >= len(data):
        raise ValueError("обрезанная ASN.1 length")
    first = data[offset]
    offset += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("некорректная ASN.1 length")
        length_bytes = data[offset:offset + count]
        if length_bytes[0] == 0:
            raise ValueError("non-minimal ASN.1 length")
        length = int.from_bytes(length_bytes, "big")
        offset += count
        if length < 128:
            raise ValueError("non-minimal ASN.1 length")
    else:
        length = first
    end = offset + length
    if end > len(data):
        raise ValueError("обрезанное ASN.1 value")
    return data[offset:end], end


def _positive_der_integer(value: bytes) -> int:
    if not value or value[0] & 0x80:
        raise ValueError("ASN.1 INTEGER должен быть положительным")
    if len(value) > 1 and value[0] == 0 and not value[1] & 0x80:
        raise ValueError("non-minimal ASN.1 INTEGER")
    result = int.from_bytes(value, "big")
    if result <= 0:
        raise ValueError("ASN.1 INTEGER должен быть положительным")
    return result


def _readable_cookie(transport: AsyncTransport, name: str, url: str) -> str | None:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    result: str | None = None
    for cookie in transport.cookie_jar():
        domain = cookie.domain.lstrip(".").lower()
        domain_matches = host == domain or (cookie.domain_specified and host.endswith("." + domain))
        cookie_path = cookie.path or "/"
        path_matches = path == cookie_path or (
            path.startswith(cookie_path)
            and (cookie_path.endswith("/") or path[len(cookie_path):].startswith("/"))
        )
        if cookie.name == name and domain_matches and path_matches and not _cookie_http_only(cookie):
            result = cookie.value
    return result


def _cookie_http_only(cookie: Any) -> bool:
    for key in ("HttpOnly", "http_only"):
        value = cookie.get_nonstandard_attr(key, None)
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.lower() == "true"
    return False


def _header(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for raw_name, value in headers.items():
        if str(raw_name).lower() == target and isinstance(value, str):
            return value
    return None


def _rq_uid() -> str:
    raw = secrets.token_hex(16)
    return f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:]}"


def _fetch_site(source: str, target: str) -> str:
    source_url = urlsplit(source)
    target_url = urlsplit(target)
    source_origin = (source_url.scheme, source_url.hostname, source_url.port or 443)
    target_origin = (target_url.scheme, target_url.hostname, target_url.port or 443)
    return "same-origin" if source_origin == target_origin else "same-site"


def _hex_int(name: str, value: str) -> int:
    if not isinstance(value, str) or _HEX.fullmatch(value) is None:
        raise ValueError(f"{name} должен быть непустым hexadecimal")
    return int(value, 16)


def _int_bytes(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative SRP integer")
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def _hash(*parts: bytes) -> bytes:
    digest = sha512()
    for part in parts:
        digest.update(part)
    return digest.digest()


def _hash_int(*parts: bytes) -> int:
    return int.from_bytes(_hash(*parts), "big")


def _has_controls(value: str) -> bool:
    return any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)


__all__ = ["AsyncPinAuth", "AsyncPrimaryAuth", "PinSrp"]
