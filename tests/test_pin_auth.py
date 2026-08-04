from __future__ import annotations

import asyncio
import hashlib
import json
import re
from http.cookiejar import CookieJar

import pytest

from sber_unofficial import (
    AsyncPinAuth,
    BrowserProfile,
    CookieRecord,
    InsecureSessionFile,
    PinAuthError,
    PinCaptchaRequired,
    PinOtpRequired,
    PinSrp,
    SberCredentials,
    SessionBundle,
)
from sber_unofficial.pin import (
    AUTH_PAGE,
    PIN_BEGIN,
    PIN_CONFIRM,
    PIN_LOGON,
    PIN_RETRY,
    _parse_pin_config,
)
from sber_unofficial.session import APP_ORIGIN, _record_to_cookie


N_HEX = "f" * 512
FIXTURE_PIN = "13579"
FIXTURE_DEVICEPRINT = "version=1.7.3&fixture=true"
SEAMLESS_REDIRECT = (
    "https://web2.online.sberbank.ru/auth/web?"
    f"AuthToken={'a' * 32}&LogUid={'b' * 32}"
)


class FakeResponse:
    def __init__(self, payload, *, status=200, headers=None, text="", content=b""):
        self.payload = payload
        self.status_code = status
        self.headers = headers or {"content-type": "application/json"}
        self.text = text
        self.content = content

    def json(self):
        return self.payload


def _auth_html(*, base_api_url="CSAFront", duplicate_base=False, auth_type="pin") -> str:
    duplicate = f', baseApiUrl: "{base_api_url}"' if duplicate_base else ""
    return f"""
        <script>
        window.config = {{
          baseApiUrl: "{base_api_url}"{duplicate},
          processId: "process-fixture",
          authTypeByCookie: "{auth_type}",
          isSeamlessWeb: true,
          isUfsRedirectMethodPostEnabled: true,
          ignored: {{text: "comma, brace }} and // are data"}},
          pinConfig: {{
            enabled: true,
            hasPin: true,
            length: 5,
            srp_N: "{N_HEX}",
            srp_g: "2",
          }},
        }};
        </script>
    """


def _preauth_bundle() -> SessionBundle:
    return SessionBundle(
        api_base=APP_ORIGIN,
        web_base=APP_ORIGIN,
        cookies=(
            CookieRecord(
                "remembered",
                "opaque-fixture",
                "online.sberbank.ru",
                path="/CSAFront",
                http_only=True,
                expires=4102444800,
            ),
            CookieRecord(
                "XSRF-TOKEN",
                "xsrf%20fixture",
                "online.sberbank.ru",
                path="/CSAFront",
                http_only=False,
                expires=4102444800,
            ),
            CookieRecord(
                "UFS-SESSION",
                "stale-session-fixture",
                "online.sberbank.ru",
                http_only=True,
                host_only=False,
                expires=4102444800,
            ),
            CookieRecord(
                "UFS-TOKEN",
                "stale-token-fixture",
                "online.sberbank.ru",
                http_only=True,
                host_only=False,
                expires=4102444800,
            ),
        ),
        browser=BrowserProfile((("user-agent", "Fixture Chrome"),)),
    )


class PinFlowTransport:
    def __init__(self, state: SessionBundle, *, otp=False, captcha=False):
        self.jar = state.to_seed(require_ready=False).cookies
        self.otp = otp
        self.captcha = captcha
        self.calls = []
        self.rq_uids = []
        self.begin_as = []
        self.expected_m1 = None
        self.server_m2 = None
        self.closed = False

    async def get(self, url, *, accept_encoding, headers=None):
        self.calls.append(("GET", url, None, dict(headers or {})))
        if url == AUTH_PAGE:
            return FakeResponse({}, text=_auth_html(), headers={"content-type": "text/html"})
        if url.startswith(f"{APP_ORIGIN}/CSAFront/captcha.png?noc="):
            return FakeResponse({}, content=b"fixture-image", headers={"content-type": "image/png"})
        if url == f"{APP_ORIGIN}/finish":
            self._add_ufs_cookies()
            return FakeResponse({}, status=302, headers={"Location": "/app/main"})
        if url == f"{APP_ORIGIN}/app/main":
            return FakeResponse(
                {},
                text='startup({"ufsHost":"https://web2.online.sberbank.ru"})',
                headers={"content-type": "text/html"},
            )
        if url == "https://web2.online.sberbank.ru/main":
            return FakeResponse(
                {},
                text='{"ufs.block.root.url":"https://web-node2.online.sberbank.ru"}',
                headers={"content-type": "text/html"},
            )
        if url == "https://web2.online.sberbank.ru/api/front/ready":
            assert headers["Accept"] == "application/json, text/plain, */*"
            assert headers["Origin"] == APP_ORIGIN
            return FakeResponse({"message": "Done"})
        raise AssertionError(url)

    async def post(self, url, *, json, accept_encoding, headers=None):
        headers = dict(headers or {})
        self.calls.append(("POST", url, None if json is None else dict(json), headers))
        if url == SEAMLESS_REDIRECT:
            assert json is None
            assert headers["Accept"] == "*/*"
            assert headers["Content-Type"] == "application/json; charset=utf-8"
            assert headers["Origin"] == APP_ORIGIN
            assert headers["X-Seamless-Web"] == "true"
            self._add_ufs_cookies()
            return FakeResponse(
                {},
                text='{"ufs.block.root.url":"https://web-node2.online.sberbank.ru"}',
                headers={
                    "content-type": "text/html",
                    "X-Response-URL": "https://web2.online.sberbank.ru/main",
                },
            )

        assert json is not None
        assert headers["Process-Id"] == "process-fixture"
        assert headers["X-Requested-With"] is None
        assert headers["X-XSRF-TOKEN"] == "xsrf fixture"
        assert headers["X-TS-AJAX-Request"] == "true"
        assert re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", headers["Rq-Uid"])
        self.rq_uids.append(headers["Rq-Uid"])

        if url.endswith(PIN_BEGIN):
            assert "srp_A" in json and "deviceprint" in json
            assert json["deviceprint"] == FIXTURE_DEVICEPRINT
            self.begin_as.append(json["srp_A"])
            if len(self.begin_as) > 1:
                assert headers["X-CSRF-Token"] == "csrf-after-error"
            if self.captcha:
                self.captcha = False
                return FakeResponse(
                    {
                        "error": {"code": "need_captcha"},
                        "captcha": {"imageUrl": "/captcha.png"},
                    },
                    status=400,
                    headers={"X-CSRF-Token": "csrf-after-error"},
                )
            challenge = _server_challenge(int(json["srp_A"], 16), FIXTURE_PIN)
            self.expected_m1 = challenge[2]
            self.server_m2 = challenge[3]
            return FakeResponse(
                {"srp_B": challenge[0], "srp_s": challenge[1]},
                headers={"X-CSRF-TOKEN": "csrf-rotated"},
            )
        if url.endswith(PIN_LOGON):
            assert headers["X-CSRF-Token"] == "csrf-rotated"
            assert json["srp_M"] == self.expected_m1
            assert json["deviceprint"] == FIXTURE_DEVICEPRINT
            payload = {"srp_R": self.server_m2}
            if self.otp:
                payload["confirmInfo"] = {"lifetime": 120, "remainingAttempts": 3}
            else:
                payload["redirect"] = SEAMLESS_REDIRECT
            return FakeResponse(payload)
        if url.endswith(PIN_RETRY):
            assert json == {}
            return FakeResponse({"confirmInfo": {"lifetime": 90, "remainingAttempts": 3}})
        if url.endswith(PIN_CONFIRM):
            assert json["confirmPassword"] == "123456"
            assert json["deviceprint"] == FIXTURE_DEVICEPRINT
            return FakeResponse({"redirect": SEAMLESS_REDIRECT})
        raise AssertionError(url)

    def cookie_jar(self) -> CookieJar:
        return self.jar

    async def aclose(self):
        self.closed = True

    def _add_ufs_cookies(self):
        for name in ("UFS-SESSION", "UFS-TOKEN"):
            cookie = _record_to_cookie(CookieRecord(
                name,
                f"{name.lower()}-fixture",
                "online.sberbank.ru",
                http_only=True,
                host_only=False,
                expires=4102444800,
            ))
            assert cookie is not None
            self.jar.set_cookie(cookie)


def test_srp_matches_extracted_frontend_vector():
    srp = PinSrp("f" * 62 + "43", "2", private_a_hex="1122334455667788")
    assert srp.public_a_hex == "8765227cda4b12387ec1e84f11c6aa8082172358d5fab8bb5dbd738aab39347f"
    m1 = srp.process_challenge(
        FIXTURE_PIN,
        salt_hex="deadbeefcafebabe",
        server_b_hex="2f1338c99116b736cba5984a87fb932ccdae361395e11ebd2992cb145da5d90a",
    )
    assert m1 == (
        "77195883ffd3be2e3d92c26de691b997f1bf79877b59a5f9436233358ed301287"
        "dd861149a1b4a4d3e3f1f26855bde278603be950cc33abfe1f74eaf96e50909"
    )
    m2 = (
        "42e99188f785607eee90fc6c64d41193f07874a72dc7801fdc4802cd9a74c422"
        "b3ff25cc34e058c21af9ee7effd7b943d3ddd5af3f379c4b7b0d6a3ebcb8724b"
    )
    assert srp.verify_server_proof("000" + m2)
    assert not srp.verify_server_proof(format(int(m2, 16) ^ 1, "x"))


def test_frontend_config_parser_is_dynamic_and_fails_closed():
    config = _parse_pin_config(_auth_html())
    assert config.base_url == f"{APP_ORIGIN}/CSAFront"
    assert config.process_id == "process-fixture"
    assert config.pin_length == 5
    assert config.seamless_web is True
    assert config.redirect_post is True

    with pytest.raises(ValueError, match="duplicate"):
        _parse_pin_config(_auth_html(duplicate_base=True))
    with pytest.raises(ValueError, match="auth base"):
        _parse_pin_config(_auth_html(base_api_url="https://example.org/CSAFront"))
    with pytest.raises(ValueError, match="PIN auth mode"):
        _parse_pin_config(_auth_html(auth_type="password"))


def test_browser_cookie_import_requires_private_file(tmp_path):
    path = tmp_path / "cookies.json"
    path.write_text(json.dumps([{
        "domain": "online.sberbank.ru",
        "hostOnly": True,
        "httpOnly": True,
        "name": "remembered",
        "path": "/CSAFront",
        "secure": True,
        "session": False,
        "expirationDate": 4102444800.5,
        "sameSite": "unspecified",
        "storeId": "0",
        "value": "secret-cookie-fixture",
    }]), encoding="utf-8")
    path.chmod(0o644)
    with pytest.raises(InsecureSessionFile):
        SessionBundle.from_browser_cookies(path)

    path.chmod(0o600)
    bundle = SessionBundle.from_browser_cookies(path)
    assert len(bundle.cookies) == 1
    assert "secret-cookie-fixture" not in repr(bundle)
    assert bundle.to_seed(require_ready=False).cookies


def test_full_pin_login_rotates_csrf_follows_redirect_and_returns_ufs_session():
    async def scenario():
        state = _preauth_bundle()
        transport = PinFlowTransport(state)
        async with AsyncPinAuth(
            state,
            transport=transport,
            deviceprint=FIXTURE_DEVICEPRINT,
        ) as auth:
            result = await auth.login(FIXTURE_PIN)
            assert SberCredentials.from_bundle(result).ufs_token == "ufs-token-fixture"
            assert result.api_base == "https://web-node2.online.sberbank.ru"
            assert result.web_base == "https://web2.online.sberbank.ru"
            assert await auth.login(FIXTURE_PIN) is result
        assert transport.closed
        assert len(transport.rq_uids) == len(set(transport.rq_uids)) == 2
        assert [call[1] for call in transport.calls if call[0] == "GET"] == [
            AUTH_PAGE,
            "https://web2.online.sberbank.ru/api/front/ready",
        ]
        redirect_call = next(call for call in transport.calls if call[1] == SEAMLESS_REDIRECT)
        assert redirect_call[0] == "POST" and redirect_call[2] is None

    asyncio.run(scenario())


def test_pin_otp_retry_and_confirm_keep_one_auth_process():
    async def scenario():
        state = _preauth_bundle()
        transport = PinFlowTransport(state, otp=True)
        async with AsyncPinAuth(
            state,
            transport=transport,
            deviceprint=FIXTURE_DEVICEPRINT,
        ) as auth:
            with pytest.raises(PinOtpRequired) as required:
                await auth.login(FIXTURE_PIN)
            assert required.value.lifetime == 120
            updated = await auth.retry_otp()
            assert updated.lifetime == 90
            result = await auth.confirm_otp("123456")
            assert SberCredentials.from_bundle(result).ufs_session == "ufs-session-fixture"
        retry_body = next(call[2] for call in transport.calls if call[1].endswith(PIN_RETRY))
        assert retry_body == {}
        assert len(transport.rq_uids) == len(set(transport.rq_uids)) == 4

    asyncio.run(scenario())


def test_captcha_challenge_can_be_fetched_without_resending_pin():
    async def scenario():
        state = _preauth_bundle()
        transport = PinFlowTransport(state, captcha=True)
        async with AsyncPinAuth(
            state,
            transport=transport,
            deviceprint=FIXTURE_DEVICEPRINT,
        ) as auth:
            with pytest.raises(PinCaptchaRequired) as required:
                await auth.login(FIXTURE_PIN)
            assert required.value.code == "need_captcha"
            assert await auth.fetch_captcha(required.value.image_url) == b"fixture-image"
            assert auth._csrf_token == "csrf-after-error"
            result = await auth.login(FIXTURE_PIN, captcha_code="ABCD")
            assert SberCredentials.from_bundle(result).ufs_token == "ufs-token-fixture"
        assert len(transport.begin_as) == 2
        assert len(set(transport.begin_as)) == 1
        assert sum(call[1] == AUTH_PAGE for call in transport.calls) == 1

    asyncio.run(scenario())


def test_wrong_pin_error_never_contains_submitted_pin():
    error = PinAuthError("PIN отклонён", code="wrong_pin", remaining_attempts=2)
    assert FIXTURE_PIN not in repr(error)
    assert error.remaining_attempts == 2


def _server_challenge(client_a: int, pin: str) -> tuple[str, str, str, str]:
    n = int(N_HEX, 16)
    g = 2
    salt = int("deadbeefcafebabe", 16)
    private_b = int("aabbccddeeff0011", 16)
    width = (n.bit_length() + 7) // 8

    def integer_bytes(value: int) -> bytes:
        return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")

    def pad(value: int) -> bytes:
        return integer_bytes(value).rjust(width, b"\0")

    def digest(*parts: bytes) -> bytes:
        result = hashlib.sha512()
        for part in parts:
            result.update(part)
        return result.digest()

    def digest_int(*parts: bytes) -> int:
        return int.from_bytes(digest(*parts), "big")

    k = digest_int(pad(n), pad(g))
    x = digest_int(integer_bytes(salt), pin.encode())
    verifier = pow(g, x, n)
    server_b = (k * verifier + pow(g, private_b, n)) % n
    u = digest_int(pad(client_a), pad(server_b))
    shared = pow((client_a * pow(verifier, u, n)) % n, private_b, n)
    session_hash = digest(pad(shared))
    h_n = digest(integer_bytes(n))
    h_g = digest(integer_bytes(g))
    m1 = digest(
        bytes(left ^ right for left, right in zip(h_n, h_g, strict=True)),
        integer_bytes(salt),
        pad(client_a),
        pad(server_b),
        session_hash,
    )
    m1_int = int.from_bytes(m1, "big")
    m2 = digest(pad(client_a), integer_bytes(m1_int), session_hash)
    return format(server_b, "x"), format(salt, "x"), format(m1_int, "x"), format(int.from_bytes(m2, "big"), "x")
