from __future__ import annotations

import asyncio
import base64
import re
from http.cookiejar import CookieJar

import pytest

from sber_unofficial import (
    AsyncPrimaryAuth,
    BrowserProfile,
    CookieRecord,
    PinAuthError,
    PinCaptchaRequired,
    PinOtpRequired,
    SberCredentials,
)
from sber_unofficial.pin import AUTH_PAGE
from sber_unofficial.session import APP_ORIGIN, _record_to_cookie


N_HEX = "f" * 512
FIXTURE_DEVICEPRINT = "version=fixture&screen=synthetic"
FIXTURE_LOGIN = "fixture-login"
FIXTURE_PASSWORD = "fixture-password"
FIXTURE_OTP = "000000"
FIXTURE_PIN = "13579"
AUTH_ENDPOINT = f"{APP_ORIGIN}/CSAFront/authMainJson.do"
PIN_CREATE_ENDPOINT = f"{APP_ORIGIN}/CSAFront/api/v1/pin/create"
AUTH_FINISH_ENDPOINT = f"{APP_ORIGIN}/CSAFront/api/v1/auth"
SEAMLESS_REDIRECT = (
    "https://web2.online.sberbank.ru/auth/web?"
    "AuthToken=synthetic-auth-token&LogUid=synthetic-log-uid"
)
READY_ENDPOINT = "https://web2.online.sberbank.ru/api/front/ready"


class FakeResponse:
    def __init__(self, payload, *, status=200, headers=None, text=""):
        self._payload = payload
        self.status_code = status
        self.headers = headers or {"content-type": "application/json"}
        self.text = text
        self.content = text.encode()

    def json(self):
        return self._payload


class DeterministicSrp:
    public_a_hex = "a1b2c3d4"
    verified_proofs: list[str] = []

    def __init__(self, n_hex: str, g_hex: str):
        assert n_hex == N_HEX
        assert g_hex == "2"

    def process_challenge(self, password: str, *, salt_hex: str, server_b_hex: str) -> str:
        assert password == FIXTURE_PASSWORD
        assert salt_hex == "cafe"
        assert server_b_hex == "beef"
        return "feedface"

    def verify_server_proof(self, proof_hex: str) -> bool:
        self.verified_proofs.append(proof_hex)
        return proof_hex == "decafbad"


def _auth_html() -> str:
    return f"""
        <script>
        window.config = {{
          baseApiUrl: "CSAFront",
          processId: "process-fixture",
          authTypeByCookie: "start",
          useStoredLogin: false,
          isStoredLoginEnabled: true,
          isSeamlessWeb: true,
          isUfsRedirectMethodPostEnabled: true,
          srpConfig: {{enabled: true, N: "{N_HEX}", g: "2"}},
          pinConfig: {{enabled: true, hasPin: false}},
          validation: {{pin: {{length: 5}}}},
        }};
        </script>
    """


PRIMARY_HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Content-Type": "application/x-www-form-urlencoded",
    "Origin": APP_ORIGIN,
    "Referer": AUTH_PAGE,
    "Page-Id": "",
    "Process-Id": "process-fixture",
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-origin",
    "X-TS-AJAX-Request": "true",
    "X-Requested-With": None,
}


class PrimaryFlowTransport:
    def __init__(
        self,
        *,
        wrong_otp_once: bool = False,
        retry_exhausted: bool = False,
        retry_exhausted_flag: bool = False,
        web_pin_skip: bool = False,
        captcha_once: bool = False,
        malformed_srp: bool = False,
    ):
        self.jar = CookieJar()
        self.calls: list[tuple[str, str]] = []
        self.form_bodies: list[dict[str, str]] = []
        self.rq_uids: list[str] = []
        self.closed = False
        self.wrong_otp_once = wrong_otp_once
        self.retry_exhausted = retry_exhausted
        self.retry_exhausted_flag = retry_exhausted_flag
        self.web_pin_skip = web_pin_skip
        self.captcha_once = captcha_once
        self.malformed_srp = malformed_srp
        self.wrong_otp_returned = False
        self.pin_created = False

    async def get(self, url, *, accept_encoding, headers=None):
        assert accept_encoding == "gzip, deflate, br, zstd"
        headers = dict(headers or {})
        self.calls.append(("GET", url))
        if url == AUTH_PAGE:
            assert headers == {
                "Accept": (
                    "text/html,application/xhtml+xml,application/xml;q=0.9,"
                    "image/avif,image/webp,*/*;q=0.8"
                ),
                "Content-Type": None,
                "Origin": None,
                "Referer": None,
                "Sec-Fetch-Dest": "document",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Site": "none",
                "Sec-Fetch-User": "?1",
                "Upgrade-Insecure-Requests": "1",
                "X-Requested-With": None,
            }
            return FakeResponse({}, text=_auth_html(), headers={"content-type": "text/html"})
        if url == READY_ENDPOINT:
            assert headers == {
                "Accept": "application/json, text/plain, */*",
                "Content-Type": None,
                "Origin": APP_ORIGIN,
                "Referer": f"{APP_ORIGIN}/",
                "Sec-Fetch-Dest": "empty",
                "Sec-Fetch-Mode": "cors",
                "Sec-Fetch-Site": "same-site",
                "X-Seamless-Web": None,
                "X-Requested-With": None,
            }
            return FakeResponse({"message": "ready-fixture"})
        raise AssertionError(f"unexpected GET {url}")

    async def post_form(self, url, *, data, accept_encoding, headers=None):
        assert url == AUTH_ENDPOINT
        assert accept_encoding == "gzip, deflate, br, zstd"
        assert dict(headers or {}) == PRIMARY_HEADERS
        body = dict(data)
        self.calls.append(("POST_FORM", url))
        self.form_bodies.append(body)

        if body["operation"] == "button.getNewPass":
            assert body["token"] == "token-stage-two-fixture"
            assert body["org.apache.struts.taglib.html.TOKEN"] == body["token"]
            return FakeResponse({
                "state": "ATTEMPTS_EXHAUSTED" if self.retry_exhausted else "NEED_CONFIRM",
                "timeout": 0 if self.retry_exhausted else 120,
                "token": "token-stage-three-fixture",
                "smsRequestAttemptsExhausted": (
                    "true" if self.retry_exhausted_flag else "false"
                ),
            })

        if body["operation"] == "button.begin":
            expected = {
                "deviceprint": FIXTURE_DEVICEPRINT,
                "jsEvents": "",
                "domElements": "",
                "operation": "button.begin",
                "login": FIXTURE_LOGIN,
                "pageInputType": "INDEX",
                "storeLogin": "true",
                "srp_A": body["srp_A"] if self.malformed_srp else "a1b2c3d4",
                "publicKeyCredentialAvailable": "true",
            }
            if "captchaCode" in body:
                expected.update({
                    "captchaCode": "ABCD",
                    "token": "token-captcha-fixture",
                })
            assert body == expected
            if self.captcha_once:
                self.captcha_once = False
                return FakeResponse(
                    {
                        "token": "token-captcha-fixture",
                        "error": {"code": 400, "captcha": True},
                    },
                    status=400,
                )
            return FakeResponse({
                "error": {"code": 200},
                "fields": {
                    "pageInputType": "INDEX",
                    "storeLogin": "true",
                    "isUseAuthConfirm": "true",
                },
                "token": "token-stage-one-fixture",
                "srpInfo": {
                    "srp_s": "cafe",
                    "srp_B": "0" if self.malformed_srp else "beef",
                },
            })

        if "srp_M" in body:
            assert body == {
                "deviceprint": FIXTURE_DEVICEPRINT,
                "jsEvents": "",
                "domElements": "",
                "org.apache.struts.taglib.html.TOKEN": "token-stage-one-fixture",
                "operation": "button.next",
                "login": FIXTURE_LOGIN,
                "pageInputType": "INDEX",
                "storeLogin": "true",
                "srp_M": "feedface",
                "token": "token-stage-one-fixture",
            }
            return FakeResponse({
                "state": "NEED_CONFIRM",
                "timeout": 120,
                "smsRequestAttemptsExhausted": "false",
                "blockingTimeout": 0,
                "token": "token-stage-two-fixture",
                "srpInfo": {"srp_R": "decafbad"},
            })

        if "confirmPassword" in body:
            wrong = self.wrong_otp_once and not self.wrong_otp_returned
            expected_otp = "111111" if wrong else FIXTURE_OTP
            assert body == {
                "deviceprint": FIXTURE_DEVICEPRINT,
                "jsEvents": "",
                "domElements": "",
                "org.apache.struts.taglib.html.TOKEN": "token-stage-two-fixture",
                "operation": "button.next",
                "confirmPassword": expected_otp,
                "pageInputType": "INDEX",
                "token": "token-stage-two-fixture",
            }
            if wrong:
                self.wrong_otp_returned = True
                return FakeResponse({
                    "state": "WRONG_PASS",
                    "smsRequestAttemptsExhausted": "false",
                    "token": "token-stage-two-fixture",
                    "error": {"code": 507},
                })
            return FakeResponse(
                {
                    "state": "NOT_REQUIRED",
                    "timeout": 0,
                    "smsRequestAttemptsExhausted": "false",
                    "srpInfo": {"srp_R": "decafbad"},
                    "pinInfo": (
                        {"webPinSkip": True}
                        if self.web_pin_skip
                        else {"publicKey": "synthetic-public-key"}
                    ),
                },
                headers={"X-CSRF-Token": "csrf-stage-one-fixture"},
            )
        raise AssertionError("unexpected extra primary auth form")

    async def post(self, url, *, json, accept_encoding, headers=None):
        assert accept_encoding == "gzip, deflate, br, zstd"
        headers = dict(headers or {})
        self.calls.append(("POST", url))
        if url == SEAMLESS_REDIRECT:
            assert json is None
            assert headers == {
                "Accept": "*/*",
                "Content-Type": "application/json; charset=utf-8",
                "Origin": APP_ORIGIN,
                "Referer": f"{APP_ORIGIN}/",
                "Sec-Fetch-Dest": "empty",
                "Sec-Fetch-Mode": "cors",
                "Sec-Fetch-Site": "same-site",
                "X-Seamless-Web": "true",
                "X-Requested-With": None,
            }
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
        rq_uid = headers.pop("Rq-Uid")
        assert re.fullmatch(
            r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", rq_uid
        )
        self.rq_uids.append(rq_uid)
        expected_csrf = (
            "csrf-stage-two-fixture"
            if url == AUTH_FINISH_ENDPOINT and self.pin_created
            else "csrf-stage-one-fixture"
        )
        assert headers == {
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "Origin": APP_ORIGIN,
            "Referer": AUTH_PAGE,
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
            "X-Requested-With": None,
            "Process-Id": "process-fixture",
            "X-TS-AJAX-Request": "true",
            "X-CSRF-Token": expected_csrf,
        }

        if url == PIN_CREATE_ENDPOINT:
            self.pin_created = True
            assert set(json) == {"pin", "deviceprint"}
            assert json["deviceprint"] == FIXTURE_DEVICEPRINT
            ciphertext = base64.b64decode(json["pin"], validate=True)
            assert len(ciphertext) == 256
            return FakeResponse(
                {
                    "webAuthnInfo": {
                        "challenge": "synthetic-challenge",
                        "userId": "synthetic-user-id",
                        "userName": "fixture-user",
                    }
                },
                headers={"X-CSRF-Token": "csrf-stage-two-fixture"},
            )
        if url == AUTH_FINISH_ENDPOINT:
            assert json == {"deviceprint": FIXTURE_DEVICEPRINT}
            return FakeResponse({"redirect": SEAMLESS_REDIRECT})
        raise AssertionError(f"unexpected POST {url}")

    def cookie_jar(self) -> CookieJar:
        return self.jar

    async def aclose(self):
        self.closed = True

    def _add_ufs_cookies(self):
        for name, value in (
            ("UFS-SESSION", "ufs-session-fixture"),
            ("UFS-TOKEN", "ufs-token-fixture"),
        ):
            cookie = _record_to_cookie(CookieRecord(
                name=name,
                value=value,
                domain="online.sberbank.ru",
                path="/",
                secure=True,
                http_only=True,
                host_only=False,
            ))
            assert cookie is not None
            self.jar.set_cookie(cookie)


def test_primary_auth_har_flow_enrolls_pin_and_returns_ufs_session(monkeypatch):
    async def scenario():
        transport = PrimaryFlowTransport()
        encrypted_fixture = base64.b64encode(bytes(range(256))).decode()
        rsa_inputs: list[tuple[str, str]] = []

        def deterministic_rsa(public_key: str, pin: str) -> str:
            rsa_inputs.append((public_key, pin))
            return encrypted_fixture

        DeterministicSrp.verified_proofs = []
        monkeypatch.setattr("sber_unofficial.pin.PinSrp", DeterministicSrp)
        monkeypatch.setattr(
            "sber_unofficial.pin._rsa_oaep_encrypt",
            deterministic_rsa,
        )

        async with AsyncPrimaryAuth.new(
            browser=BrowserProfile(),
            deviceprint=FIXTURE_DEVICEPRINT,
            transport=transport,
        ) as auth:
            with pytest.raises(PinOtpRequired) as required:
                await auth.login(
                    FIXTURE_LOGIN,
                    FIXTURE_PASSWORD,
                    store_login=True,
                    public_key_credential_available=True,
                )
            assert required.value.lifetime == 120
            assert await auth.confirm_otp(FIXTURE_OTP) is None
            result = await auth.create_pin(FIXTURE_PIN)

        credentials = SberCredentials.from_bundle(result)
        assert credentials.ufs_session == "ufs-session-fixture"
        assert credentials.ufs_token == "ufs-token-fixture"
        assert result.web_base == "https://web2.online.sberbank.ru"
        assert result.api_base == "https://web-node2.online.sberbank.ru"
        assert DeterministicSrp.verified_proofs == ["decafbad", "decafbad"]
        assert rsa_inputs == [("synthetic-public-key", FIXTURE_PIN)]
        assert len(transport.rq_uids) == len(set(transport.rq_uids)) == 2
        assert transport.calls == [
            ("GET", AUTH_PAGE),
            ("POST_FORM", AUTH_ENDPOINT),
            ("POST_FORM", AUTH_ENDPOINT),
            ("POST_FORM", AUTH_ENDPOINT),
            ("POST", PIN_CREATE_ENDPOINT),
            ("POST", AUTH_FINISH_ENDPOINT),
            ("POST", SEAMLESS_REDIRECT),
            ("GET", READY_ENDPOINT),
        ]
        assert transport.closed

    asyncio.run(scenario())


def test_primary_wrong_sms_keeps_the_challenge_for_a_second_attempt(monkeypatch):
    async def scenario():
        transport = PrimaryFlowTransport(wrong_otp_once=True)
        DeterministicSrp.verified_proofs = []
        monkeypatch.setattr("sber_unofficial.pin.PinSrp", DeterministicSrp)

        async with AsyncPrimaryAuth.new(
            browser=BrowserProfile(),
            deviceprint=FIXTURE_DEVICEPRINT,
            transport=transport,
        ) as auth:
            with pytest.raises(PinOtpRequired):
                await auth.login(
                    FIXTURE_LOGIN,
                    FIXTURE_PASSWORD,
                    store_login=True,
                    public_key_credential_available=True,
                )
            with pytest.raises(PinAuthError) as wrong:
                await auth.confirm_otp("111111")
            assert wrong.value.code == "wrong_code"
            assert await auth.confirm_otp(FIXTURE_OTP) is None

        assert len(transport.form_bodies) == 4
        assert transport.closed

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "transport_options",
    [
        {"retry_exhausted": True},
        {"retry_exhausted_flag": True},
    ],
)
def test_primary_retry_otp_reports_exhausted_state(monkeypatch, transport_options):
    async def scenario():
        transport = PrimaryFlowTransport(**transport_options)
        monkeypatch.setattr("sber_unofficial.pin.PinSrp", DeterministicSrp)

        async with AsyncPrimaryAuth.new(
            browser=BrowserProfile(),
            deviceprint=FIXTURE_DEVICEPRINT,
            transport=transport,
        ) as auth:
            with pytest.raises(PinOtpRequired):
                await auth.login(
                    FIXTURE_LOGIN,
                    FIXTURE_PASSWORD,
                    public_key_credential_available=True,
                )
            with pytest.raises(PinAuthError) as exhausted:
                await auth.retry_otp()
            assert exhausted.value.code == "attempts_limit_reached"
            assert auth._primary_token == "token-stage-three-fixture"
            assert auth._primary_otp_pending

    asyncio.run(scenario())


def test_primary_web_pin_skip_finishes_without_creating_pin(monkeypatch):
    async def scenario():
        transport = PrimaryFlowTransport(web_pin_skip=True)
        monkeypatch.setattr("sber_unofficial.pin.PinSrp", DeterministicSrp)

        async with AsyncPrimaryAuth.new(
            browser=BrowserProfile(),
            deviceprint=FIXTURE_DEVICEPRINT,
            transport=transport,
        ) as auth:
            with pytest.raises(PinOtpRequired):
                await auth.login(
                    FIXTURE_LOGIN,
                    FIXTURE_PASSWORD,
                    public_key_credential_available=True,
                )
            result = await auth.confirm_otp(FIXTURE_OTP)

        assert result is not None
        assert SberCredentials.from_bundle(result).ufs_token == "ufs-token-fixture"
        assert ("POST", AUTH_FINISH_ENDPOINT) in transport.calls
        assert ("POST", PIN_CREATE_ENDPOINT) not in transport.calls

    asyncio.run(scenario())


def test_primary_captcha_retry_preserves_rotated_token(monkeypatch):
    async def scenario():
        transport = PrimaryFlowTransport(captcha_once=True)
        monkeypatch.setattr("sber_unofficial.pin.PinSrp", DeterministicSrp)

        async with AsyncPrimaryAuth.new(
            browser=BrowserProfile(),
            deviceprint=FIXTURE_DEVICEPRINT,
            transport=transport,
        ) as auth:
            with pytest.raises(PinCaptchaRequired) as captcha:
                await auth.login(
                    FIXTURE_LOGIN,
                    FIXTURE_PASSWORD,
                    public_key_credential_available=True,
                )
            assert captcha.value.image_url.startswith(
                f"{APP_ORIGIN}/CSAFront/captcha.png?noc="
            )
            assert auth._primary_token == "token-captcha-fixture"

            with pytest.raises(PinOtpRequired):
                await auth.login(
                    FIXTURE_LOGIN,
                    FIXTURE_PASSWORD,
                    public_key_credential_available=True,
                    captcha_code="ABCD",
                )

        assert transport.form_bodies[1]["token"] == "token-captcha-fixture"
        assert transport.form_bodies[1]["captchaCode"] == "ABCD"

    asyncio.run(scenario())


def _assert_secret_absent_from_pin_traceback(error: BaseException, secret: str) -> None:
    traceback = error.__traceback__
    pin_frames = []
    while traceback is not None:
        if traceback.tb_frame.f_code.co_filename.endswith("sber_unofficial/pin.py"):
            pin_frames.append(traceback.tb_frame)
        traceback = traceback.tb_next
    assert pin_frames
    assert all(secret not in repr(frame.f_locals) for frame in pin_frames)
    assert error.__context__ is not None
    assert error.__context__.__traceback__ is None


def test_primary_malformed_srp_does_not_retain_password_in_traceback():
    async def scenario():
        transport = PrimaryFlowTransport(malformed_srp=True)
        async with AsyncPrimaryAuth.new(
            browser=BrowserProfile(),
            deviceprint=FIXTURE_DEVICEPRINT,
            transport=transport,
        ) as auth:
            with pytest.raises(PinAuthError) as malformed:
                await auth.login(
                    FIXTURE_LOGIN,
                    FIXTURE_PASSWORD,
                    public_key_credential_available=True,
                )
            assert malformed.value.code == "invalid_srp_challenge"
            _assert_secret_absent_from_pin_traceback(
                malformed.value,
                FIXTURE_PASSWORD,
            )

    asyncio.run(scenario())


def test_primary_malformed_rsa_key_does_not_retain_pin_in_traceback(monkeypatch):
    async def scenario():
        transport = PrimaryFlowTransport()
        monkeypatch.setattr("sber_unofficial.pin.PinSrp", DeterministicSrp)

        async with AsyncPrimaryAuth.new(
            browser=BrowserProfile(),
            deviceprint=FIXTURE_DEVICEPRINT,
            transport=transport,
        ) as auth:
            with pytest.raises(PinOtpRequired):
                await auth.login(
                    FIXTURE_LOGIN,
                    FIXTURE_PASSWORD,
                    public_key_credential_available=True,
                )
            assert await auth.confirm_otp(FIXTURE_OTP) is None
            with pytest.raises(PinAuthError) as malformed:
                await auth.create_pin(FIXTURE_PIN)
            assert malformed.value.code == "invalid_pin_public_key"
            _assert_secret_absent_from_pin_traceback(malformed.value, FIXTURE_PIN)

    asyncio.run(scenario())


def test_primary_create_pin_key_survives_a_failed_attempt(monkeypatch):
    # A2: a failed create_pin must keep _pin_public_key so the caller can retry
    # instead of dead-ending on pin_create_not_ready after a transient failure.
    async def scenario():
        transport = PrimaryFlowTransport()
        monkeypatch.setattr("sber_unofficial.pin.PinSrp", DeterministicSrp)
        async with AsyncPrimaryAuth.new(
            browser=BrowserProfile(),
            deviceprint=FIXTURE_DEVICEPRINT,
            transport=transport,
        ) as auth:
            with pytest.raises(PinOtpRequired):
                await auth.login(
                    FIXTURE_LOGIN,
                    FIXTURE_PASSWORD,
                    public_key_credential_available=True,
                )
            assert await auth.confirm_otp(FIXTURE_OTP) is None
            with pytest.raises(PinAuthError):
                await auth.create_pin(FIXTURE_PIN)
            assert auth._pin_public_key is not None  # retained for retry

    asyncio.run(scenario())
