from __future__ import annotations

import asyncio
from http.cookiejar import CookieJar

import pytest
import sber_unofficial.client as client_module

from sber_client import PRODUCTS_PATH
from sber_unofficial import (
    AsyncSberClient,
    AuthenticationExpired,
    CookieRecord,
    MissingSession,
    SessionBundle,
)


_PIN = "13579"
_DEVICEPRINT = "version=1.7.3&edge-fixture=true"
_EXPIRY = 4_102_444_800


class _Response:
    def __init__(self, payload: object, status_code: int):
        self._payload = payload
        self.status_code = status_code
        self.headers = {"content-type": "application/json"}
        self.text = ""
        self.content = b""

    def json(self) -> object:
        return self._payload


def _profile(*, fresh: bool = False, deviceprint: str | None = _DEVICEPRINT) -> SessionBundle:
    suffix = "fresh" if fresh else "stale"
    return SessionBundle(
        api_base=f"https://web-node-{suffix}.online.sberbank.ru",
        web_base=f"https://web-{suffix}.online.sberbank.ru",
        cookies=(
            CookieRecord(
                name="remembered",
                value="remembered-browser",
                domain="online.sberbank.ru",
                path="/CSAFront",
                secure=True,
                http_only=True,
                host_only=True,
                expires=_EXPIRY,
            ),
            CookieRecord(
                name="UFS-SESSION",
                value=f"session-{suffix}",
                domain="online.sberbank.ru",
                secure=True,
                http_only=True,
                host_only=False,
                expires=_EXPIRY,
            ),
            CookieRecord(
                name="UFS-TOKEN",
                value=f"token-{suffix}",
                domain="online.sberbank.ru",
                secure=True,
                http_only=True,
                host_only=False,
                expires=_EXPIRY,
            ),
        ),
        deviceprint=deviceprint,
    )


def _products_payload() -> dict[str, object]:
    return {
        "success": True,
        "body": {
            "sections": {
                "technicalSection": {
                    "sectionProductData": {
                        "ctaccounts": {"data": []},
                        "cardsInWallet": {"data": []},
                    }
                }
            }
        },
    }


class _Harness:
    def __init__(
        self,
        monkeypatch,
        *,
        always_unauthorized: bool = False,
        unauthorized_indices: set[int] | None = None,
        pause_post_index: int | None = None,
        pause_close_index: int | None = None,
        pause_login: bool = False,
        fail_old_close: bool = False,
    ):
        self.always_unauthorized = always_unauthorized
        self.unauthorized_indices = set(unauthorized_indices or ())
        self.pause_post_index = pause_post_index
        self.pause_close_index = pause_close_index
        self.pause_login = pause_login
        self.fail_old_close = fail_old_close
        self.transports: list[object] = []
        self.pin_logins = 0
        self.login_started = asyncio.Event()
        self.release_login = asyncio.Event()
        self.retry_started = asyncio.Event()
        self.release_retry = asyncio.Event()
        self.close_started = asyncio.Event()
        self.release_close = asyncio.Event()
        harness = self

        class FakeTransport:
            def __init__(self, bundle: SessionBundle):
                self.index = len(harness.transports)
                self.jar = bundle.to_seed(require_ready=False).cookies
                self.closed = False
                self.post_calls = 0
                self.close_calls = 0
                harness.transports.append(self)

            async def get(self, url, *, accept_encoding, headers=None):
                raise AssertionError(f"unexpected GET: {url}")

            async def post(self, url, *, json, accept_encoding, headers=None):
                assert url.endswith(PRODUCTS_PATH)
                self.post_calls += 1
                if self.index == harness.pause_post_index and self.post_calls == 1:
                    harness.retry_started.set()
                    await harness.release_retry.wait()
                await asyncio.sleep(0)
                if (
                    harness.always_unauthorized
                    or self.index == 0
                    or self.index in harness.unauthorized_indices
                ):
                    return _Response({}, 401)
                return _Response(_products_payload(), 200)

            def cookie_jar(self) -> CookieJar:
                return self.jar

            async def aclose(self) -> None:
                self.close_calls += 1
                if self.index == harness.pause_close_index and self.close_calls == 1:
                    harness.close_started.set()
                    await harness.release_close.wait()
                self.closed = True
                if harness.fail_old_close and self.index == 0 and self.close_calls == 1:
                    raise RuntimeError("fixture close failure")

        def transport_factory(bundle: SessionBundle, *args, **kwargs):
            return FakeTransport(bundle)

        class FakePinAuth:
            def __init__(self, bundle: SessionBundle, **kwargs):
                assert bundle.deviceprint == _DEVICEPRINT
                self.bundle = bundle

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return None

            async def login(self, pin: str, **kwargs) -> SessionBundle:
                assert pin == _PIN
                harness.pin_logins += 1
                if harness.pause_login:
                    harness.login_started.set()
                    await harness.release_login.wait()
                self.bundle = _profile(fresh=True)
                return self.bundle

        monkeypatch.setattr(client_module, "CurlAsyncTransport", transport_factory)
        monkeypatch.setattr(client_module, "AsyncPinAuth", FakePinAuth)


def test_pin_profile_rejects_missing_deviceprint_before_first_request(tmp_path, monkeypatch):
    path = tmp_path / "profile.json"
    _profile(deviceprint=None).save(path)
    harness = _Harness(monkeypatch)

    async def scenario() -> None:
        client = None
        try:
            with pytest.raises(MissingSession, match="deviceprint"):
                client = await AsyncSberClient.from_pin_profile(path, pin=_PIN)
        finally:
            if client is not None:
                await client.aclose()

        assert harness.pin_logins == 0

    asyncio.run(scenario())


def test_concurrent_persistent_401_does_not_repeat_pin_for_each_waiter(tmp_path, monkeypatch):
    path = tmp_path / "profile.json"
    _profile().save(path)
    harness = _Harness(monkeypatch, always_unauthorized=True)

    async def scenario() -> None:
        client = await AsyncSberClient.from_pin_profile(path, pin=_PIN)
        try:
            results = await asyncio.gather(
                client.products.get(),
                client.products.get(),
                return_exceptions=True,
            )
        finally:
            await client.aclose()

        assert all(isinstance(result, AuthenticationExpired) for result in results)
        assert harness.pin_logins == 1
        assert len(harness.transports) == 2

    asyncio.run(scenario())


def test_waiter_arriving_after_swap_does_not_start_a_second_pin_login(tmp_path, monkeypatch):
    path = tmp_path / "profile.json"
    _profile().save(path)
    harness = _Harness(
        monkeypatch,
        unauthorized_indices={1},
        pause_post_index=1,
    )

    async def scenario() -> None:
        client = await AsyncSberClient.from_pin_profile(path, pin=_PIN)
        first = asyncio.create_task(client.products.get())
        await harness.retry_started.wait()

        second = asyncio.create_task(client.products.get())
        await asyncio.sleep(0)
        harness.release_retry.set()
        try:
            results = await asyncio.gather(first, second, return_exceptions=True)
        finally:
            await client.aclose()

        assert all(isinstance(result, AuthenticationExpired) for result in results)
        assert harness.pin_logins == 1
        assert len(harness.transports) == 2

    asyncio.run(scenario())


def test_close_racing_pin_login_does_not_leak_replacement_transport(tmp_path, monkeypatch):
    path = tmp_path / "profile.json"
    _profile().save(path)
    harness = _Harness(monkeypatch, pause_login=True)

    async def scenario() -> None:
        client = await AsyncSberClient.from_pin_profile(path, pin=_PIN)
        request = asyncio.create_task(client.products.get())
        await harness.login_started.wait()

        close = asyncio.create_task(client.aclose())
        await asyncio.sleep(0)
        harness.release_login.set()
        await asyncio.gather(request, close, return_exceptions=True)
        await client.aclose()

        assert harness.transports
        assert all(transport.closed for transport in harness.transports)

    asyncio.run(scenario())


def test_concurrent_close_closes_each_owned_transport_once(tmp_path, monkeypatch):
    path = tmp_path / "profile.json"
    _profile().save(path)
    harness = _Harness(monkeypatch, pause_close_index=0)

    async def scenario() -> None:
        client = await AsyncSberClient.from_pin_profile(path, pin=_PIN)
        first = asyncio.create_task(client.aclose())
        await harness.close_started.wait()

        second = asyncio.create_task(client.aclose())
        await asyncio.sleep(0)
        harness.release_close.set()
        await asyncio.gather(first, second)

        assert len(harness.transports) == 1
        assert harness.transports[0].closed
        assert harness.transports[0].close_calls == 1

    asyncio.run(scenario())


def test_old_transport_close_failure_does_not_cancel_business_retry(tmp_path, monkeypatch):
    path = tmp_path / "profile.json"
    _profile().save(path)
    harness = _Harness(monkeypatch, fail_old_close=True)

    async def scenario() -> None:
        client = await AsyncSberClient.from_pin_profile(path, pin=_PIN)
        try:
            products = await client.products.get()
        finally:
            await client.aclose()

        assert products.accounts == ()
        assert products.cards == ()
        assert len(harness.transports) == 2
        assert harness.transports[1].post_calls == 1

    asyncio.run(scenario())


def test_provider_error_keeps_profile_usable_for_a_later_retry(tmp_path, monkeypatch):
    path = tmp_path / "profile.json"
    _profile().save(path)
    original = path.read_bytes()
    harness = _Harness(monkeypatch)
    provider_calls = 0

    class ProviderError(Exception):
        pass

    def provider() -> str:
        nonlocal provider_calls
        provider_calls += 1
        if provider_calls == 1:
            raise ProviderError("fixture provider failure")
        return _PIN

    async def scenario() -> None:
        client = await AsyncSberClient.from_pin_profile(path, pin=provider)
        try:
            with pytest.raises(ProviderError, match="provider failure"):
                await client.products.get()
            assert path.read_bytes() == original
            assert len(harness.transports) == 1
            assert not harness.transports[0].closed

            products = await client.products.get()
            assert products.accounts == ()
            assert products.cards == ()
        finally:
            await client.aclose()

        assert provider_calls == 2
        assert harness.pin_logins == 1

    asyncio.run(scenario())


def test_later_request_can_refresh_a_generation_rejected_by_the_retry(tmp_path, monkeypatch):
    path = tmp_path / "profile.json"
    _profile().save(path)
    harness = _Harness(monkeypatch, unauthorized_indices={1})

    async def scenario() -> None:
        client = await AsyncSberClient.from_pin_profile(path, pin=_PIN)
        try:
            with pytest.raises(AuthenticationExpired):
                await client.products.get()

            products = await client.products.get()
            assert products.accounts == ()
            assert products.cards == ()
        finally:
            await client.aclose()

        assert harness.pin_logins == 2
        assert len(harness.transports) == 3

    asyncio.run(scenario())


def test_close_releases_the_pin_provider_reference(tmp_path, monkeypatch):
    path = tmp_path / "profile.json"
    _profile().save(path)
    _Harness(monkeypatch)

    async def scenario() -> None:
        client = await AsyncSberClient.from_pin_profile(path, pin=_PIN)
        await client.aclose()

        assert client._pin_provider is None

    asyncio.run(scenario())
