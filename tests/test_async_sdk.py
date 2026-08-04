from __future__ import annotations

import asyncio
import json
import stat
from http.cookiejar import Cookie, CookieJar

import certifi
import pytest
import sber_unofficial.session as session_module
from curl_cffi import CurlOpt
from curl_cffi.requests.cookies import CurlMorsel

from sber_client import OPERATIONS_PATH, PRODUCTS_PATH, WARMUP_PATH
from sber_unofficial import (
    ApiError,
    AsyncSberClient,
    AuthenticationExpired,
    BrowserProfile,
    CookieRecord,
    CurlAsyncTransport,
    InsecureSessionFile,
    MissingSession,
    SberCredentials,
    SessionBundle,
    TransportError,
)
from sber_unofficial.client import _decode_response
from sber_unofficial.session import APP_ORIGIN, _cookie_to_record


class FakeResponse:
    def __init__(self, payload, status_code=200, content_type="application/json", text=""):
        self.payload = payload
        self.status_code = status_code
        self.headers = {"content-type": content_type}
        self.text = text

    def json(self):
        return self.payload


class FakeTransport:
    def __init__(self, bundle: SessionBundle, operations_pages=None):
        self.jar = bundle.to_seed().cookies
        self.calls = []
        self.closed = False
        self.operations_pages = list(operations_pages or [])

    async def post(self, url, *, json, accept_encoding):
        self.calls.append((url, dict(json), accept_encoding))
        await asyncio.sleep(0)
        if url.endswith(WARMUP_PATH):
            return FakeResponse({}, 204)
        if url.endswith(PRODUCTS_PATH):
            return FakeResponse({
                "success": True,
                "body": {"sections": {"technicalSection": {"sectionProductData": {
                    "ctaccounts": {"data": []},
                    "cardsInWallet": {"data": []},
                }}}},
            })
        if url.endswith(OPERATIONS_PATH):
            return FakeResponse(self.operations_pages.pop(0))
        raise AssertionError(url)

    def cookie_jar(self) -> CookieJar:
        return self.jar

    async def aclose(self):
        self.closed = True


def bundle() -> SessionBundle:
    return SessionBundle(
        api_base="https://web-node2.online.sberbank.ru",
        web_base="https://web2.online.sberbank.ru",
        cookies=(CookieRecord(
            name="UFS-TOKEN",
            value="super-secret-value",
            domain=".online.sberbank.ru",
            secure=True,
            http_only=True,
            host_only=False,
            expires=4102444800,
        ),),
        browser=BrowserProfile((
            ("user-agent", "Observed UA"),
            ("sec-ch-ua", '"Chromium";v="149"'),
        )),
    )


def credentials() -> SberCredentials:
    return SberCredentials(
        ufs_session="ufs-session-secret",
        ufs_token="ufs-token-secret",
    )


def test_credentials_build_exact_auth_cookie_set_and_roundtrip():
    auth = credentials()
    state = auth.to_bundle(browser=BrowserProfile((("user-agent", "Observed UA"),)))

    assert "secret" not in repr(auth)
    assert {cookie.name for cookie in state.cookies} == {
        "UFS-SESSION",
        "UFS-TOKEN",
    }
    assert all(
        cookie.domain == "online.sberbank.ru"
        and cookie.path == "/"
        and cookie.secure
        and cookie.http_only
        and not cookie.host_only
        for cookie in state.cookies
    )
    assert SberCredentials.from_bundle(state) == auth
    assert state.to_seed().observed_headers["user-agent"] == "Observed UA"


def test_credentials_reject_incomplete_or_unsafe_values():
    with pytest.raises(ValueError, match="UFS-TOKEN"):
        SberCredentials(ufs_session="session", ufs_token="")
    with pytest.raises(ValueError, match="metadata"):
        SberCredentials(
            ufs_session="session",
            ufs_token="token;injected",
        )
    with pytest.raises(MissingSession, match="не хватает auth cookies"):
        SberCredentials.from_bundle(bundle())


def test_client_can_be_created_from_credentials_without_cookie_file():
    async def scenario():
        client = AsyncSberClient.from_credentials(
            credentials(),
            antifraud_deviceprint="version%3Dfixture",
        )
        try:
            assert SberCredentials.from_bundle(client.bundle) == credentials()
            assert client.bundle.antifraud_deviceprint == "version%3Dfixture"
        finally:
            await client.aclose()

    asyncio.run(scenario())

    with pytest.raises(ValueError, match="должны задаваться вместе"):
        AsyncSberClient.from_credentials(
            credentials(),
            api_base="https://web-node2.online.sberbank.ru",
        )


def test_credentials_client_autosaves_rotation_when_session_path_is_set(tmp_path, monkeypatch):
    path = tmp_path / "session.json"

    class RotatingTransport(FakeTransport):
        async def post(self, url, *, json, accept_encoding):
            rotated = SberCredentials(
                ufs_session="session-rotated",
                ufs_token="token-rotated",
            ).to_bundle()
            for cookie in rotated.to_seed().cookies:
                self.jar.set_cookie(cookie)
            return await super().post(url, json=json, accept_encoding=accept_encoding)

    monkeypatch.setattr("sber_unofficial.client.CurlAsyncTransport", RotatingTransport)

    async def scenario():
        async with AsyncSberClient.from_credentials(
            credentials(),
            session_path=path,
            api_base="https://web-node2.online.sberbank.ru",
            web_base="https://web2.online.sberbank.ru",
        ) as client:
            await client.products.get()

    asyncio.run(scenario())
    saved = SessionBundle.load(path)
    assert len(saved.cookies) == 2
    assert SberCredentials.from_bundle(saved) == SberCredentials(
        ufs_session="session-rotated",
        ufs_token="token-rotated",
    )


def test_session_bundle_roundtrip_is_private_and_redacted(tmp_path):
    original = bundle()
    path = tmp_path / "session.json"
    original.save(path)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "super-secret-value" not in repr(original)
    assert "super-secret-value" not in json.dumps(original.redacted())
    restored = SessionBundle.load(path)
    assert restored.cookies == original.cookies
    assert restored.browser == original.browser
    assert restored.to_seed().observed_headers["user-agent"] == "Observed UA"


def test_session_file_autosaves_rotated_minimal_credentials_only_after_success(tmp_path, monkeypatch):
    path = tmp_path / "session.json"
    state = credentials().to_bundle(
        api_base="https://web-node2.online.sberbank.ru",
        web_base="https://web2.online.sberbank.ru",
        deviceprint="version=fixture",
        antifraud_deviceprint="version%3Dfixture",
    )
    state.save(path)

    class RotatingTransport(FakeTransport):
        mode = "success"

        def rotate(self, suffix):
            rotated = SberCredentials(
                ufs_session=f"session-{suffix}",
                ufs_token=f"token-{suffix}",
            ).to_bundle(api_base=state.api_base, web_base=state.web_base)
            for cookie in rotated.to_seed().cookies:
                self.jar.set_cookie(cookie)

        async def post(self, url, *, json, accept_encoding):
            self.rotate(self.mode)
            if self.mode == "auth-error":
                return FakeResponse({}, 401)
            if self.mode == "transport-error":
                raise TransportError("network")
            return await super().post(url, json=json, accept_encoding=accept_encoding)

    created = []

    def transport_factory(loaded):
        transport = RotatingTransport(loaded)
        created.append(transport)
        return transport

    monkeypatch.setattr("sber_unofficial.client.CurlAsyncTransport", transport_factory)

    async def scenario():
        async with AsyncSberClient.from_session_file(path) as client:
            await client.products.get()
            saved = SessionBundle.load(path)
            assert len(saved.cookies) == 2
            assert SberCredentials.from_bundle(saved) == SberCredentials(
                ufs_session="session-success",
                ufs_token="token-success",
            )
            assert saved.deviceprint == "version=fixture"
            assert saved.antifraud_deviceprint == "version%3Dfixture"

            before_errors = path.read_bytes()
            created[0].mode = "auth-error"
            with pytest.raises(AuthenticationExpired):
                await client.products.get()
            assert path.read_bytes() == before_errors

            created[0].mode = "transport-error"
            with pytest.raises(TransportError):
                await client.products.get()
            assert path.read_bytes() == before_errors

    asyncio.run(scenario())


def test_insecure_session_bundle_is_rejected(tmp_path):
    path = tmp_path / "session.json"
    bundle().save(path)
    path.chmod(0o644)
    with pytest.raises(InsecureSessionFile):
        SessionBundle.load(path)


def test_session_bundle_rejects_symlink_and_duplicate_json_keys(tmp_path):
    target = tmp_path / "target.json"
    bundle().save(target)
    link = tmp_path / "session.json"
    link.symlink_to(target)
    with pytest.raises(InsecureSessionFile):
        SessionBundle.load(link)

    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"schema":"sber-unofficial-session","schema":"x"}', encoding="utf-8")
    duplicate.chmod(0o600)
    with pytest.raises(MissingSession, match="корректным UTF-8 JSON"):
        SessionBundle.load(duplicate)


def test_session_bundle_schema_requires_host_only_and_exact_header_fields(tmp_path):
    path = tmp_path / "session.json"
    bundle().save(path)
    payload = json.loads(path.read_text())
    del payload["cookies"][0]["host_only"]
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(MissingSession, match="некорректные поля"):
        SessionBundle.load(path)

    payload = bundle()._secret_payload()
    payload["browser"]["headers"][0]["extra"] = True
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(MissingSession, match="некорректные поля"):
        SessionBundle.load(path)


def test_failed_pre_replace_validation_leaves_no_secret_file(tmp_path, monkeypatch):
    path = tmp_path / "session.json"

    def reject(*_args, **_kwargs):
        raise InsecureSessionFile("unsafe filesystem")

    monkeypatch.setattr(session_module, "_validate_session_stat", reject)
    with pytest.raises(InsecureSessionFile):
        bundle().save(path)
    assert not path.exists()


def test_failed_post_replace_validation_removes_secret_file(tmp_path, monkeypatch):
    path = tmp_path / "session.json"
    original_validate = session_module._validate_session_stat
    calls = 0

    def reject_after_replace(info, *, require_private):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise InsecureSessionFile("unsafe destination")
        original_validate(info, require_private=require_private)

    monkeypatch.setattr(session_module, "_validate_session_stat", reject_after_replace)
    with pytest.raises(InsecureSessionFile):
        bundle().save(path)
    assert calls == 2 and not path.exists()


def test_nofollow_fallback_rejects_symlink(tmp_path, monkeypatch):
    target = tmp_path / "target.json"
    bundle().save(target)
    link = tmp_path / "session.json"
    link.symlink_to(target)
    monkeypatch.delattr(session_module.os, "O_NOFOLLOW", raising=False)
    with pytest.raises(InsecureSessionFile):
        SessionBundle.load(link)


def test_private_load_fails_closed_without_owner_check(tmp_path, monkeypatch):
    path = tmp_path / "session.json"
    bundle().save(path)
    monkeypatch.delattr(session_module.os, "getuid", raising=False)
    with pytest.raises(InsecureSessionFile, match="владельца"):
        SessionBundle.load(path)


def test_cookie_prefix_and_identity_validation():
    with pytest.raises(ValueError, match="__Host-"):
        CookieRecord("__Host-SID", "secret", "online.sberbank.ru", host_only=False)
    repeated = CookieRecord("SID", "one", ".online.sberbank.ru")
    with pytest.raises(ValueError, match="дублирующиеся"):
        SessionBundle(
            "https://web-node2.online.sberbank.ru",
            "https://web2.online.sberbank.ru",
            (repeated, CookieRecord("SID", "two", ".online.sberbank.ru")),
        )


@pytest.mark.parametrize("raw, expected", [("True", True), ("False", False)])
def test_curl_rotated_cookie_preserves_http_only_boolean(raw, expected):
    cookie = Cookie(
        0, "SID", "secret", None, False, "online.sberbank.ru", True, False,
        "/", True, True, None, True, None, None, {"http_only": raw}, False,
    )
    assert _cookie_to_record(cookie).http_only is expected


def test_full_curl_roundtrip_keeps_existing_http_only_metadata():
    original = bundle()
    source = next(iter(original.to_seed().cookies))
    curl_cookie = CurlMorsel.from_cookiejar_cookie(source).to_cookiejar_cookie()
    jar = CookieJar()
    jar.set_cookie(curl_cookie)
    updated = original.with_cookie_jar(jar)
    assert updated.cookies[0].http_only is True


def test_cookie_rotation_coalesces_equivalent_dotted_domains():
    jar = CookieJar()
    for domain, value in (
        ("online.sberbank.ru", "old"),
        (".online.sberbank.ru", "new"),
    ):
        jar.set_cookie(Cookie(
            0, "UFS-TOKEN", value, None, False, domain, True, domain.startswith("."),
            "/", True, True, None, True, None, None, {}, False,
        ))

    updated = bundle().with_cookie_jar(jar)
    assert len(updated.cookies) == 1
    assert updated.cookies[0].value == "new"
    assert updated.cookies[0].http_only is True


def test_concurrent_business_calls_do_not_depend_on_legacy_warmup():
    async def scenario():
        state = bundle()
        transport = FakeTransport(state)
        client = AsyncSberClient(state, transport=transport)
        async with client:
            first, second = await asyncio.gather(client.products.get(), client.products.get())
            assert first.accounts == second.accounts == ()
        assert transport.closed
        assert sum(url.endswith(WARMUP_PATH) for url, _, _ in transport.calls) == 0
        assert sum(url.endswith(PRODUCTS_PATH) for url, _, _ in transport.calls) == 2

    asyncio.run(scenario())


def test_concurrent_products_share_frontend_api_discovery(monkeypatch):
    class DiscoveryTransport(FakeTransport):
        def __init__(self, state):
            super().__init__(state)
            self.get_calls = []

        async def get(self, url, *, accept_encoding):
            self.get_calls.append((url, accept_encoding))
            await asyncio.sleep(0)
            if url == f"{APP_ORIGIN}/app/main":
                return FakeResponse(
                    {},
                    content_type="text/html",
                    text='startup({"ufsHost":"https://web2.online.sberbank.ru"})',
                )
            if url == "https://web2.online.sberbank.ru/main":
                return FakeResponse(
                    {},
                    content_type="text/html",
                    text=(
                        '{"ufs.block.root.url":"https://web-standin2.online.sberbank.ru",'
                        '"ufs.block.root.url":"https://web-standin2.online.sberbank.ru"}'
                    ),
                )
            raise AssertionError(url)

    created = []

    def transport_factory(state):
        transport = DiscoveryTransport(state)
        created.append(transport)
        return transport

    monkeypatch.setattr("sber_unofficial.client.CurlAsyncTransport", transport_factory)

    async def scenario():
        client = AsyncSberClient.from_credentials(credentials())
        async with client:
            first, second = await asyncio.gather(client.products.get(), client.products.get())
            assert first.accounts == second.accounts == ()
            assert client.bundle.web_base == "https://web2.online.sberbank.ru"
            assert client.bundle.api_base == "https://web-standin2.online.sberbank.ru"

    asyncio.run(scenario())
    transport = created[0]
    assert [url for url, _ in transport.get_calls] == [
        f"{APP_ORIGIN}/app/main",
        "https://web2.online.sberbank.ru/main",
    ]
    assert sum(url.startswith("https://web-standin2.online.sberbank.ru") for url, _, _ in transport.calls) == 2
    assert not any(url.endswith(WARMUP_PATH) for url, _, _ in transport.calls)
    assert transport.closed


def test_successful_warmup_persists_discovery_and_rotated_credentials(tmp_path, monkeypatch):
    path = tmp_path / "session.json"
    credentials().to_bundle().save(path)
    rotated = SberCredentials(
        ufs_session="session-new",
        ufs_token="token-new",
    )

    class DiscoveryTransport(FakeTransport):
        async def get(self, url, *, accept_encoding):
            for cookie in rotated.to_bundle().to_seed().cookies:
                self.jar.set_cookie(cookie)
            if url == f"{APP_ORIGIN}/app/main":
                return FakeResponse(
                    {},
                    content_type="text/html",
                    text='startup({"ufsHost":"https://web2.online.sberbank.ru"})',
                )
            if url == "https://web2.online.sberbank.ru/main":
                return FakeResponse(
                    {},
                    content_type="text/html",
                    text='{"ufs.block.root.url":"https://web-node2.online.sberbank.ru"}',
                )
            raise AssertionError(url)

    monkeypatch.setattr("sber_unofficial.client.CurlAsyncTransport", DiscoveryTransport)

    async def scenario():
        async with AsyncSberClient.from_session_file(path) as client:
            await client.warm_up()

    asyncio.run(scenario())
    saved = SessionBundle.load(path)
    assert saved.web_base == "https://web2.online.sberbank.ru"
    assert saved.api_base == "https://web-node2.online.sberbank.ru"
    assert len(saved.cookies) == 2
    assert SberCredentials.from_bundle(saved) == rotated


def test_async_operations_n_plus_one_pagination_is_sequential():
    async def scenario():
        state = bundle()
        pages = [
            {"success": True, "body": {"operations": [
                {"uohId": "1", "date": "01.07.2026T10:00:00", "state": {}},
                {"uohId": "sentinel", "date": "01.07.2026T09:00:00", "state": {}},
            ]}},
            {"success": True, "body": {"operations": [
                {"uohId": "2", "date": "02.07.2026T10:00:00", "state": {}},
            ]}},
        ]
        transport = FakeTransport(state, pages)
        async with AsyncSberClient(state, transport=transport) as client:
            result = await client.operations.list(limit=1)
        assert [operation.id for operation in result] == ["2", "1"]
        bodies = [body for url, body, _ in transport.calls if url.endswith(OPERATIONS_PATH)]
        assert [body["paginationOffset"] for body in bodies] == [0, 1]
        assert bodies[0]["from"] == bodies[1]["from"]

    asyncio.run(scenario())


def test_redirect_is_authentication_expired():
    class RedirectTransport(FakeTransport):
        async def post(self, url, *, json, accept_encoding):
            if url.endswith(WARMUP_PATH):
                return FakeResponse({}, 302, "text/html")
            return await super().post(url, json=json, accept_encoding=accept_encoding)

    async def scenario():
        state = bundle()
        client = AsyncSberClient(state, transport=RedirectTransport(state))
        with pytest.raises(AuthenticationExpired):
            await client.warm_up()
        await client.aclose()

    asyncio.run(scenario())


def test_response_errors_are_not_misclassified_as_expired_auth():
    with pytest.raises(ApiError, match="HTTP 502"):
        _decode_response(FakeResponse({}, 502, "text/html"), PRODUCTS_PATH)

    class BrokenJson(FakeResponse):
        def json(self):
            raise ValueError("broken")

    with pytest.raises(ApiError, match="некорректный JSON"):
        _decode_response(BrokenJson({}, 200), PRODUCTS_PATH)
    with pytest.raises(ApiError, match="success=false"):
        _decode_response(FakeResponse({"success": 1}), PRODUCTS_PATH)


def test_operation_without_uoh_id_fails_closed():
    async def scenario():
        state = bundle()
        page = {"success": True, "body": {"operations": [{"date": "01.07.2026T10:00:00", "state": {}}]}}
        client = AsyncSberClient(state, transport=FakeTransport(state, [page]))
        with pytest.raises(ApiError, match="uohId"):
            await client.operations.page()
        await client.aclose()

    asyncio.run(scenario())


def test_failed_close_can_be_retried():
    class FlakyCloseTransport(FakeTransport):
        def __init__(self, state):
            super().__init__(state)
            self.close_calls = 0

        async def aclose(self):
            self.close_calls += 1
            if self.close_calls == 1:
                raise RuntimeError("cancelled cleanup")
            self.closed = True

    async def scenario():
        state = bundle()
        transport = FlakyCloseTransport(state)
        client = AsyncSberClient(state, transport=transport)
        with pytest.raises(RuntimeError, match="cleanup"):
            await client.aclose()
        await client.aclose()
        assert transport.closed and transport.close_calls == 2

    asyncio.run(scenario())


def test_curl_transport_pins_ca_and_disables_environment_proxy():
    with pytest.raises(ValueError, match="retry должен быть 0"):
        CurlAsyncTransport(bundle(), retry=1)

    async def scenario():
        transport = CurlAsyncTransport(bundle())
        try:
            assert transport._session.verify == certifi.where()
            assert transport._session.trust_env is False
            assert transport._session.retry.count == 0
            assert transport._session.curl_options[CurlOpt.PROXY] == ""
        finally:
            await transport.aclose()

    asyncio.run(scenario())
