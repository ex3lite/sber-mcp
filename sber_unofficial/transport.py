"""Async HTTP transport with browser TLS/HTTP2 impersonation."""

from __future__ import annotations

from http.cookiejar import CookieJar
from typing import Any, Mapping, Protocol, cast

import certifi
from curl_cffi import CurlOpt
from curl_cffi.requests import AsyncSession
from curl_cffi.requests.exceptions import RequestException

from ._http import _browser_headers, _impersonation_profile

from .errors import TransportError
from .session import SessionBundle


class ResponseLike(Protocol):
    status_code: int
    headers: Mapping[str, str]
    text: str
    content: bytes

    def json(self) -> Any: ...


class AsyncTransport(Protocol):
    async def get(
        self,
        url: str,
        *,
        accept_encoding: str,
        headers: Mapping[str, str | None] | None = None,
    ) -> ResponseLike: ...

    async def post(
        self,
        url: str,
        *,
        json: Mapping[str, Any] | None,
        accept_encoding: str,
        headers: Mapping[str, str | None] | None = None,
    ) -> ResponseLike: ...

    async def post_form(
        self,
        url: str,
        *,
        data: Mapping[str, str],
        accept_encoding: str,
        headers: Mapping[str, str | None] | None = None,
    ) -> ResponseLike: ...

    def cookie_jar(self) -> CookieJar: ...

    async def aclose(self) -> None: ...


class CurlAsyncTransport:
    """Production transport. One instance must stay on one asyncio event loop."""

    def __init__(
        self,
        bundle: SessionBundle,
        *,
        max_clients: int = 10,
        retry: int = 0,
        require_ready: bool = True,
    ):
        if not 1 <= max_clients <= 100:
            raise ValueError("max_clients должен быть от 1 до 100")
        if type(retry) is not int or retry != 0:
            raise ValueError("retry должен быть 0: mutation POST нельзя повторять")
        seed = bundle.to_seed(require_ready=require_ready)
        ca_bundle = certifi.where()
        self._session: "AsyncSession[Any]" = AsyncSession(
            cookies=seed.cookies,
            headers=_browser_headers(seed),
            # curl_cffi types impersonate as a fixed Literal; the profile is computed.
            impersonate=cast(Any, _impersonation_profile(seed.observed_headers)),
            default_headers="user-agent" not in seed.observed_headers,
            http_version="v2",
            timeout=(5, 25),
            trust_env=False,
            allow_redirects=False,
            # This transport also carries write requests. Automatic POST retry
            # must not be configurable because the observed APIs have no
            # idempotency key or recovery endpoint.
            retry=retry,
            # curl_cffi accepts a CA-bundle path at runtime; its stub types verify as bool.
            verify=cast(Any, ca_bundle),
            max_clients=max_clients,
            # curl_cffi 0.15 stores trust_env but does not consult it. An empty
            # CURLOPT_PROXY explicitly prevents libcurl reading *_PROXY itself.
            curl_options={CurlOpt.PROXY: ""},
        )
        self._closed = False

    async def get(
        self,
        url: str,
        *,
        accept_encoding: str,
        headers: Mapping[str, str | None] | None = None,
    ) -> ResponseLike:
        if self._closed:
            raise RuntimeError("transport уже закрыт")
        try:
            request_headers: dict[str, str | None] = {
                "Accept": "*/*",
                "Content-Type": "application/json; charset=utf-8",
                "X-Requested-With": None,
            }
            request_headers.update(headers or {})
            return await self._session.get(
                url,
                headers=request_headers,
                accept_encoding=accept_encoding,
            )
        except RequestException as error:
            raise TransportError("HTTP-запрос не выполнен") from error

    async def post(
        self,
        url: str,
        *,
        json: Mapping[str, Any] | None,
        accept_encoding: str,
        headers: Mapping[str, str | None] | None = None,
    ) -> ResponseLike:
        if self._closed:
            raise RuntimeError("transport уже закрыт")
        try:
            if json is None:
                return await self._session.post(
                    url,
                    headers=dict(headers or {}),
                    accept_encoding=accept_encoding,
                )
            return await self._session.post(
                url,
                json=dict(json),
                headers=dict(headers or {}),
                accept_encoding=accept_encoding,
            )
        except RequestException as error:
            raise TransportError("HTTP-запрос не выполнен") from error

    async def post_form(
        self,
        url: str,
        *,
        data: Mapping[str, str],
        accept_encoding: str,
        headers: Mapping[str, str | None] | None = None,
    ) -> ResponseLike:
        if self._closed:
            raise RuntimeError("transport уже закрыт")
        try:
            return await self._session.post(
                url,
                data=dict(data),
                headers=dict(headers or {}),
                accept_encoding=accept_encoding,
            )
        except RequestException as error:
            raise TransportError("HTTP-запрос не выполнен") from error

    def cookie_jar(self) -> CookieJar:
        return self._session.cookies.jar

    async def aclose(self) -> None:
        if not self._closed:
            await self._session.close()
            self._closed = True


__all__ = ["AsyncTransport", "CurlAsyncTransport", "ResponseLike"]
