from __future__ import annotations

import asyncio
import hmac
import stat
from http.cookiejar import CookieJar

import sber_unofficial.client as client_module

from sber_client import PRODUCTS_PATH
from sber_unofficial import AsyncSberClient, BrowserProfile, CookieRecord, SessionBundle


_PIN = "13579"
_DEVICEPRINT = "version=1.7.3&fixture=true"
_COOKIE_EXPIRY = 4_102_444_800


class _Response:
    def __init__(self, payload: object, status_code: int = 200):
        self._payload = payload
        self.status_code = status_code
        self.headers = {"content-type": "application/json"}
        self.text = ""
        self.content = b""

    def json(self) -> object:
        return self._payload


def _cookie(
    name: str,
    value: str,
    *,
    path: str = "/",
    host_only: bool = False,
) -> CookieRecord:
    return CookieRecord(
        name=name,
        value=value,
        domain="online.sberbank.ru",
        path=path,
        secure=True,
        http_only=True,
        host_only=host_only,
        expires=_COOKIE_EXPIRY,
    )


def _profile(*, rotated: bool = False) -> SessionBundle:
    suffix = "new" if rotated else "old"
    return SessionBundle(
        api_base=f"https://web-node-{suffix}.online.sberbank.ru",
        web_base=f"https://web-{suffix}.online.sberbank.ru",
        cookies=(
            _cookie("remembered", "remembered-browser", path="/CSAFront", host_only=True),
            _cookie("UFS-SESSION", f"ufs-session-{suffix}"),
            _cookie("UFS-TOKEN", f"ufs-token-{suffix}"),
        ),
        browser=BrowserProfile((("user-agent", "Profile reauth fixture"),)),
        deviceprint=_DEVICEPRINT,
    )


def _products_response() -> dict[str, object]:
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


def _install_fakes(monkeypatch):
    transports: list[object] = []
    pin_logins: list[object] = []

    class FakeTransport:
        def __init__(self, bundle: SessionBundle):
            self.index = len(transports)
            self.jar = bundle.to_seed(require_ready=False).cookies
            self.closed = False
            self.close_calls = 0
            self.post_calls = 0
            transports.append(self)

        async def get(self, url, *, accept_encoding, headers=None):
            raise AssertionError(f"unexpected GET: {url}")

        async def post(self, url, *, json, accept_encoding, headers=None):
            assert url.endswith(PRODUCTS_PATH)
            self.post_calls += 1
            await asyncio.sleep(0)
            if self.index == 0:
                return _Response({}, status_code=401)
            return _Response(_products_response())

        def cookie_jar(self) -> CookieJar:
            return self.jar

        async def aclose(self) -> None:
            self.close_calls += 1
            self.closed = True

    def transport_factory(bundle: SessionBundle, *args, **kwargs):
        return FakeTransport(bundle)

    class FakePinAuth:
        def __init__(
            self,
            bundle: SessionBundle,
            *,
            transport=None,
            deviceprint: str | None = None,
            is_pwa: bool = False,
        ):
            assert bundle.deviceprint == _DEVICEPRINT
            assert (
                deviceprint if deviceprint is not None else bundle.deviceprint
            ) == _DEVICEPRINT
            self.bundle = bundle
            self.closed = False

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            await self.aclose()

        async def aclose(self) -> None:
            self.closed = True

        async def login(self, pin: str, **kwargs) -> SessionBundle:
            assert isinstance(pin, str) and hmac.compare_digest(pin, _PIN)
            pin_logins.append(object())
            await asyncio.sleep(0)
            self.bundle = _profile(rotated=True)
            return self.bundle

        def export_session(self) -> SessionBundle:
            return self.bundle

    monkeypatch.setattr(client_module, "CurlAsyncTransport", transport_factory)
    monkeypatch.setattr(client_module, "AsyncPinAuth", FakePinAuth, raising=False)
    return transports, pin_logins


def test_profile_401_reauthenticates_once_retries_and_atomically_saves(tmp_path, monkeypatch):
    path = tmp_path / "profile.json"
    _profile().save(path)
    transports, pin_logins = _install_fakes(monkeypatch)
    provider_calls = 0

    def pin_provider() -> str:
        nonlocal provider_calls
        provider_calls += 1
        return _PIN

    async def scenario() -> None:
        client = await AsyncSberClient.from_pin_profile(path, pin=pin_provider)
        assert pin_logins == []

        async with client:
            products = await client.products.get()

            assert products.accounts == ()
            assert products.cards == ()
            assert provider_calls == 1
            assert len(pin_logins) == 1
            assert len(transports) == 2
            assert transports[0].closed
            assert transports[0].close_calls == 1
            assert transports[0].post_calls == 1
            assert not transports[1].closed
            assert transports[1].post_calls == 1

            saved = SessionBundle.load(path)
            saved_names = {cookie.name for cookie in saved.cookies}
            assert saved_names == {"remembered", "UFS-SESSION", "UFS-TOKEN"}
            assert saved.deviceprint == _DEVICEPRINT
            assert any(
                cookie.name == "remembered" and cookie.path == "/CSAFront"
                for cookie in saved.cookies
            )
            assert all(
                cookie.value.endswith("-new")
                for cookie in saved.cookies
                if cookie.name in {"UFS-SESSION", "UFS-TOKEN"}
            )
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
            assert not list(tmp_path.glob(f".{path.name}.*.tmp"))

        assert all(transport.closed for transport in transports)
        assert all(transport.close_calls == 1 for transport in transports)

    asyncio.run(scenario())


def test_concurrent_expiry_uses_a_single_pin_login(tmp_path, monkeypatch):
    path = tmp_path / "profile.json"
    _profile().save(path)
    transports, pin_logins = _install_fakes(monkeypatch)

    async def scenario() -> None:
        client = await AsyncSberClient.from_pin_profile(path, pin=_PIN)
        async with client:
            first, second = await asyncio.gather(
                client.products.get(),
                client.products.get(),
            )

            assert first.accounts == second.accounts == ()
            assert first.cards == second.cards == ()
            assert len(pin_logins) == 1
            assert len(transports) == 2
            assert transports[0].closed
            assert not transports[1].closed

        assert all(transport.closed for transport in transports)

    asyncio.run(scenario())
