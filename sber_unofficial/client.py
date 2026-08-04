"""High-level async client for observed SberBank Online web workflows."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlencode

from ._http import (
    MUTATION_PATHS,
    READ_PATHS,
    WARMUP_DEBOUNCE_SECONDS,
    WARMUP_PATH,
    _api_base_from_main_html,
    _ufs_host_from_app_shell,
)

from .errors import (
    ApiError,
    ApiRejected,
    AuthenticationExpired,
    MissingSession,
    MutationUncertain,
    TransportError,
)
from .entities import BankPortfolio
from .pin import AsyncPinAuth
from .resources import (
    AccountsAPI,
    AnalyticsAPI,
    CardsAPI,
    OperationsAPI,
    ProductsAPI,
    SessionAPI,
    TransfersAPI,
)
from .session import (
    APP_ORIGIN,
    BrowserProfile,
    SberCredentials,
    SessionBundle,
)
from .transport import AsyncTransport, CurlAsyncTransport, ResponseLike


class AsyncSberClient:
    """Browserless client owning one async transport and its rotating cookie jar."""

    def __init__(
        self,
        bundle: SessionBundle,
        *,
        transport: AsyncTransport | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        bundle.to_seed()
        self.bundle = bundle
        self._transport = transport or CurlAsyncTransport(bundle)
        self._api_base = None if bundle.api_base == APP_ORIGIN else bundle.api_base
        self._api_base_lock = asyncio.Lock()
        self._monotonic = monotonic
        self._last_warmup: float | None = None
        self._warmup_lock = asyncio.Lock()
        self._closed = False
        self._close_complete = False
        self._retired_transports: list[AsyncTransport] = []
        self._session_path: Path | None = None
        self._save_credentials_only = False
        self._pin_provider: str | Callable[[], str] | None = None
        self._profile_request_lock = asyncio.Lock()
        self._mutation_lock = asyncio.Lock()
        self._reauth_epoch = 0
        self.products = ProductsAPI(self)
        self.operations = OperationsAPI(self)
        self.accounts = AccountsAPI(self)
        self.cards = CardsAPI(self)
        self.transfers = TransfersAPI(self)
        self.analytics = AnalyticsAPI(self)
        self.session = SessionAPI(self)

    @classmethod
    def from_files(
        cls,
        har: Path,
        cookies: Path | None = None,
        *,
        require_private_har: bool = True,
        require_private_cookies: bool = True,
    ) -> "AsyncSberClient":
        return cls(
            SessionBundle.from_files(
                har,
                cookies,
                require_private_har=require_private_har,
                require_private_cookies=require_private_cookies,
            )
        )

    @classmethod
    def from_session_file(cls, path: Path, *, require_private: bool = True) -> "AsyncSberClient":
        bundle = SessionBundle.load(path, require_private=require_private)
        client = cls(bundle)
        client._session_path = Path(path)
        client._save_credentials_only = (
            len(bundle.cookies) == 2
            and {cookie.name for cookie in bundle.cookies} == {"UFS-SESSION", "UFS-TOKEN"}
        )
        return client

    @classmethod
    async def from_pin_profile(
        cls,
        path: Path,
        *,
        pin: str | Callable[[], str],
        require_private: bool = True,
    ) -> "AsyncSberClient":
        """Open a complete browser profile and renew its UFS session with PIN when needed."""
        profile_path = Path(path)
        bundle = SessionBundle.load(profile_path, require_private=require_private)
        if bundle.deviceprint is None:
            raise MissingSession("PIN profile не содержит deviceprint")
        try:
            client = cls(bundle)
        except MissingSession:
            bundle = await _pin_login(bundle, pin)
            bundle.save(profile_path)
            client = cls(bundle)
        client._session_path = profile_path
        client._save_credentials_only = False
        client._pin_provider = pin
        return client

    @classmethod
    def from_credentials(
        cls,
        credentials: SberCredentials,
        *,
        session_path: Path | None = None,
        browser: BrowserProfile | None = None,
        antifraud_deviceprint: str | None = None,
        api_base: str | None = None,
        web_base: str | None = None,
    ) -> "AsyncSberClient":
        """Create a browserless client; discover runtime hosts unless explicitly overridden."""
        if not isinstance(credentials, SberCredentials):
            raise TypeError("credentials должен быть SberCredentials")
        if (api_base is None) != (web_base is None):
            raise ValueError("api_base и web_base должны задаваться вместе")
        bundle = credentials.to_bundle(
            browser=browser,
            antifraud_deviceprint=antifraud_deviceprint,
            api_base=api_base if api_base is not None else APP_ORIGIN,
            web_base=web_base if web_base is not None else APP_ORIGIN,
        )
        client = cls(bundle)
        if session_path is not None:
            client._session_path = Path(session_path)
            client._save_credentials_only = True
        return client

    async def __aenter__(self) -> "AsyncSberClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        # Take both locks (mutation before profile, matching _mutate's order) so
        # __aexit__ cannot tear down the transport between the POSTs of an in-flight
        # transfer — even for non-PIN clients, whose _mutation_sequence skips the
        # profile lock.
        async with self._mutation_lock, self._profile_request_lock:
            await self._close_owned_transports()

    async def _close_owned_transports(self) -> None:
        if self._close_complete:
            return
        self._closed = True
        self._pin_provider = None
        failures: list[Exception] = []
        for transport in (self._transport, *self._retired_transports):
            try:
                await transport.aclose()
            except Exception as error:
                failures.append(error)
        if failures:
            raise failures[0]
        self._retired_transports.clear()
        self._close_complete = True

    async def warm_up(self, *, force: bool = True) -> None:
        if self._pin_provider is None:
            await self._ensure_warm_up(force=force)
            return
        arrival_epoch = self._reauth_epoch
        async with self._profile_request_lock:
            try:
                await self._ensure_warm_up(force=force)
            except AuthenticationExpired:
                if arrival_epoch != self._reauth_epoch:
                    raise
                try:
                    await self._reauthenticate_profile()
                    await self._ensure_warm_up(force=force)
                finally:
                    self._reauth_epoch += 1

    async def portfolio(self, *, force_update: bool = False) -> BankPortfolio:
        """Return client-bound cards and accounts from one consistent snapshot."""
        return BankPortfolio(
            await self.products.get(force_update=force_update),
            # concrete resource APIs structurally satisfy entities._Client; mypy's
            # protocol-attribute invariance is over-strict on the exact class match.
            self,  # type: ignore[arg-type]
        )

    async def _ensure_warm_up(self, *, force: bool = False) -> None:
        if not force and not self._warmup_due():
            return
        async with self._warmup_lock:
            if not force and not self._warmup_due():
                return
            await self._resolve_api_base()
            await self._request(self.bundle.web_base, WARMUP_PATH, {})
            self._save_rotated_session()
            self._last_warmup = self._monotonic()

    def _warmup_due(self) -> bool:
        return self._last_warmup is None or (
            self._monotonic() - self._last_warmup >= WARMUP_DEBOUNCE_SECONDS
        )

    async def _post(self, path: str, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        if path not in READ_PATHS:
            raise ValueError(f"endpoint не входит в read-only allowlist: {path}")
        if self._pin_provider is None:
            return await self._post_once(path, payload)
        arrival_epoch = self._reauth_epoch
        # Keep profile requests behind one lock: after the first 401 only one
        # coroutine renews the PIN session and all waiters reuse it.
        async with self._profile_request_lock:
            try:
                response = await self._post_once(path, payload)
            except AuthenticationExpired:
                if arrival_epoch != self._reauth_epoch:
                    raise
                try:
                    await self._reauthenticate_profile()
                    response = await self._post_once(path, payload)
                finally:
                    self._reauth_epoch += 1
            return response

    async def _post_once(
        self,
        path: str,
        payload: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        response = await self._request(await self._resolve_api_base(), path, payload)
        self._save_rotated_session()
        return response

    async def _mutate(
        self,
        path: str,
        payload: Mapping[str, Any],
        *,
        query: Mapping[str, str],
        page_id: str,
        workflow: bool = False,
    ) -> Mapping[str, Any]:
        """Send one mutation attempt; unlike _post(), never reauthenticate and replay it."""
        if path not in MUTATION_PATHS:
            raise ValueError(f"endpoint не входит в mutation allowlist: {path}")
        if not isinstance(page_id, str) or not page_id.startswith("/") or any(
            ord(char) < 0x20 or ord(char) == 0x7F for char in page_id
        ):
            raise ValueError("page_id должен быть безопасным относительным путём")
        async with self._mutation_lock:
            if self._pin_provider is None:
                return await self._mutate_once(path, payload, query, page_id, workflow)
            async with self._profile_request_lock:
                return await self._mutate_once(path, payload, query, page_id, workflow)

    @asynccontextmanager
    async def _mutation_sequence(self) -> AsyncIterator[None]:
        """Keep a multi-POST mutation atomic against other writes and PIN reauth."""
        async with self._mutation_lock:
            if self._pin_provider is None:
                yield
            else:
                async with self._profile_request_lock:
                    yield

    async def _mutate_in_sequence(
        self,
        path: str,
        payload: Mapping[str, Any],
        *,
        query: Mapping[str, str],
        page_id: str,
        workflow: bool = False,
    ) -> Mapping[str, Any]:
        """Mutation primitive for callers already inside _mutation_sequence()."""
        if path not in MUTATION_PATHS:
            raise ValueError(f"endpoint не входит в mutation allowlist: {path}")
        return await self._mutate_once(path, payload, query, page_id, workflow)

    async def _mutate_once(
        self,
        path: str,
        payload: Mapping[str, Any],
        query: Mapping[str, str],
        page_id: str,
        workflow: bool,
    ) -> Mapping[str, Any]:
        deviceprint = self.bundle.antifraud_deviceprint
        if deviceprint is None:
            raise MissingSession(
                "для мутаций нужен SessionBundle с antifraud_deviceprint из "
                "window.bfd.getEncodedData()"
            )
        headers = {
            "RSA-Antifraud-Device-Print": deviceprint,
            "RSA-Antifraud-Page-Id": page_id,
        }
        if workflow:
            headers["X-Workflow-Options"] = "3.0"
        base = await self._resolve_api_base()
        try:
            response = await self._request(
                base,
                path,
                payload,
                query=query,
                headers=headers,
            )
        except asyncio.CancelledError as error:
            raise MutationUncertain(
                "mutation была отменена после начала отправки; результат неизвестен"
            ) from error
        try:
            self._save_rotated_session()
        except Exception as error:
            raise MutationUncertain(
                "mutation была принята сервером, но обновлённую сессию не удалось сохранить"
            ) from error
        return response

    async def _reauthenticate_profile(self) -> None:
        if self._pin_provider is None or self._session_path is None:
            raise AuthenticationExpired("для автоматического входа не настроен PIN profile")
        refreshed = await _pin_login(self.export_session(), self._pin_provider)
        replacement = CurlAsyncTransport(refreshed)
        try:
            refreshed.save(self._session_path)
        except BaseException:
            await replacement.aclose()
            raise
        previous = self._transport
        self.bundle = refreshed
        self._transport = replacement
        self._api_base = None if refreshed.api_base == APP_ORIGIN else refreshed.api_base
        self._last_warmup = None
        self._retired_transports.append(previous)
        try:
            await previous.aclose()
        except Exception:
            # The authenticated replacement is already committed. Retry the
            # retired transport cleanup from aclose(), not the banking request.
            pass
        else:
            self._retired_transports.remove(previous)

    def _save_rotated_session(self) -> None:
        if self._session_path is None:
            return
        bundle = self.export_session()
        if self._save_credentials_only:
            bundle = SberCredentials.from_bundle(bundle).to_bundle(
                browser=bundle.browser,
                api_base=bundle.api_base,
                web_base=bundle.web_base,
                deviceprint=bundle.deviceprint,
                antifraud_deviceprint=bundle.antifraud_deviceprint,
            )
        bundle.save(self._session_path)
        self.bundle = bundle

    async def _resolve_api_base(self) -> str:
        if self._api_base is not None:
            return self._api_base
        async with self._api_base_lock:
            if self._api_base is not None:
                return self._api_base
            shell = await self._get_html(f"{APP_ORIGIN}/app/main")
            web_base = _ufs_host_from_app_shell(shell)
            if web_base is None:
                raise ApiError("в /app/main не найден корректный ufsHost")
            main = await self._get_html(f"{web_base}/main")
            api_base = _api_base_from_main_html(main)
            if api_base is None:
                raise ApiError("в /main не найден корректный ufs.block.root.url")
            self.bundle = replace(self.bundle, api_base=api_base, web_base=web_base)
            self._api_base = api_base
            return api_base

    async def _get_html(self, url: str) -> str:
        if self._closed:
            raise TransportError("client уже закрыт")
        response = await self._transport.get(
            url,
            accept_encoding="gzip, deflate, br, zstd",
        )
        if response.status_code in (301, 302, 303, 307, 308, 401, 403):
            raise AuthenticationExpired("сессия СберБанк Онлайн истекла или отклонена")
        if response.status_code != 200:
            raise ApiError(f"Сбер вернул HTTP {response.status_code} при discovery")
        if not isinstance(response.text, str):
            raise ApiError("Сбер вернул некорректный HTML при discovery")
        return response.text

    async def _request(
        self,
        base: str,
        path: str,
        payload: Mapping[str, Any],
        *,
        query: Mapping[str, str] | None = None,
        headers: Mapping[str, str | None] | None = None,
    ) -> Mapping[str, Any]:
        if self._closed:
            raise TransportError("client уже закрыт")
        if path not in READ_PATHS | MUTATION_PATHS | {WARMUP_PATH}:
            raise ValueError(f"endpoint не входит в allowlist: {path}")
        url = f"{base.rstrip('/')}{path}"
        if query:
            url = f"{url}?{urlencode(query)}"
        kwargs: dict[str, Any] = {
            "json": payload,
            "accept_encoding": "gzip, deflate, br, zstd",
        }
        if headers is not None:
            kwargs["headers"] = headers
        response = await self._transport.post(url, **kwargs)
        return _decode_response(response, path)

    def export_session(self) -> SessionBundle:
        """Snapshot cookies after every Set-Cookie already applied by the transport."""
        return self.bundle.with_cookie_jar(self._transport.cookie_jar())

    def export_credentials(self) -> SberCredentials:
        """Return rotated auth values in memory without serializing a cookie jar."""
        return SberCredentials.from_bundle(self.export_session())


def _decode_response(response: ResponseLike, path: str) -> Mapping[str, Any]:
    if response.status_code in (301, 302, 303, 307, 308, 401, 403):
        raise AuthenticationExpired("сессия СберБанк Онлайн истекла или отклонена")
    content_type = next(
        (
            str(value).lower()
            for name, value in response.headers.items()
            if str(name).lower() == "content-type"
        ),
        "",
    )
    if path == WARMUP_PATH and response.status_code in (200, 204):
        if "text/html" in content_type:
            raise AuthenticationExpired("вместо API-ответа получена страница входа")
        return {}
    if response.status_code != 200:
        raise ApiError(f"Сбер вернул HTTP {response.status_code}")
    if "text/html" in content_type:
        raise AuthenticationExpired("вместо API-ответа получена страница входа")
    try:
        data = response.json()
    except Exception as exc:
        raise ApiError("Сбер вернул некорректный JSON") from exc
    if not isinstance(data, Mapping):
        raise ApiError("ожидался JSON object")
    success = data.get("success")
    if not (success is True or success == "true"):
        error = data.get("error")
        details = error if isinstance(error, Mapping) else {}
        code = _bounded_error_field(details, "code", 128)
        raise ApiRejected(
            f"API success=false{f', code={code}' if code else ''}",
            code=code,
            title=_bounded_error_field(details, "title", 4096),
            text=_bounded_error_field(details, "text", 4096),
            uuid=_bounded_error_field(details, "uuid", 256),
            system=_bounded_error_field(details, "system", 256),
        )
    return data


def _bounded_error_field(error: Mapping[str, Any], name: str, limit: int) -> str | None:
    value = error.get(name)
    if (
        not isinstance(value, str)
        or not value
        or len(value) > limit
        or any((ord(char) < 0x20 and char not in "\t\n") or ord(char) == 0x7F for char in value)
    ):
        return None
    return value


async def _pin_login(
    bundle: SessionBundle,
    provider: str | Callable[[], str],
) -> SessionBundle:
    pin = provider() if callable(provider) else provider
    if not isinstance(pin, str) or not pin:
        raise ValueError("PIN provider должен вернуть непустую строку")
    try:
        async with AsyncPinAuth(bundle) as auth:
            return await auth.login(pin)
    finally:
        pin = ""


__all__ = ["AsyncSberClient"]
