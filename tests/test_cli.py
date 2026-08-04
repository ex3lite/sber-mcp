from __future__ import annotations

import asyncio
import stat
from types import SimpleNamespace

import pytest

import sber_unofficial.__main__ as cli
from sber_unofficial import (
    BrowserProfile,
    CookieRecord,
    PinCaptchaRequired,
    PinOtpRequired,
    SessionBundle,
)


DEVICEPRINT = "version=fixture&screen=synthetic"
LOGIN = "fixture-login"
PASSWORD = "fixture-password"
OTP = "000000"
PIN = "13579"


def _profile() -> SessionBundle:
    return SessionBundle(
        api_base="https://web-node-fixture.online.sberbank.ru",
        web_base="https://web-fixture.online.sberbank.ru",
        cookies=tuple(
            CookieRecord(
                name=name,
                value=f"{name.lower()}-fixture",
                domain="online.sberbank.ru",
                path="/CSAFront" if name == "remembered" else "/",
                secure=True,
                http_only=True,
                host_only=name == "remembered",
                expires=4_102_444_800,
            )
            for name in ("remembered", "UFS-SESSION", "UFS-TOKEN")
        ),
        browser=BrowserProfile((('user-agent', 'Fixture Chrome'),)),
        deviceprint=DEVICEPRINT,
    )


class FakePrimaryAuth:
    instances: list["FakePrimaryAuth"] = []

    def __init__(self, browser: BrowserProfile, deviceprint: str):
        self.browser = browser
        self.deviceprint = deviceprint
        self.calls: list[tuple] = []
        self.closed = False
        self.instances.append(self)

    @classmethod
    def new(cls, *, browser, deviceprint):
        return cls(browser, deviceprint)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        self.closed = True

    async def login(self, login, password, **kwargs):
        self.calls.append(("login", login, password, kwargs))
        raise PinOtpRequired(lifetime=120, remaining_attempts=None)

    async def confirm_otp(self, code):
        self.calls.append(("confirm_otp", code))
        return None

    async def create_pin(self, pin):
        self.calls.append(("create_pin", pin))
        return _profile()


def _private_deviceprint(tmp_path):
    path = tmp_path / "deviceprint.txt"
    path.write_text(f"{DEVICEPRINT}\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def test_enroll_uses_private_inputs_and_saves_mode_0600(tmp_path, monkeypatch, capsys):
    output = tmp_path / "profile.json"
    har = tmp_path / "browser.har"
    expected_browser = BrowserProfile((("user-agent", "Fixture Chrome"),))
    FakePrimaryAuth.instances = []
    monkeypatch.setattr(cli, "AsyncPrimaryAuth", FakePrimaryAuth)
    monkeypatch.setattr(
        cli.BrowserProfile,
        "from_har",
        classmethod(lambda cls, path: expected_browser if path == har else None),
    )
    monkeypatch.setattr("builtins.input", lambda prompt: LOGIN)
    secrets = iter((PASSWORD, OTP, PIN, PIN))
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(secrets))
    args = cli._parser().parse_args([
        "enroll",
        "--deviceprint-file",
        str(_private_deviceprint(tmp_path)),
        "--har",
        str(har),
        "--output",
        str(output),
    ])

    asyncio.run(cli._enroll_command(args))

    auth = FakePrimaryAuth.instances[0]
    assert auth.browser == expected_browser
    assert auth.deviceprint == DEVICEPRINT
    assert auth.calls == [
        (
            "login",
            LOGIN,
            PASSWORD,
            {
                "store_login": True,
                "public_key_credential_available": False,
            },
        ),
        ("confirm_otp", OTP),
        ("create_pin", PIN),
    ]
    assert auth.closed
    assert SessionBundle.load(output).deviceprint == DEVICEPRINT
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    captured = capsys.readouterr()
    assert captured.out.strip() == str(output)
    assert all(secret not in captured.out + captured.err for secret in (LOGIN, PASSWORD, OTP, PIN))


def test_enroll_rejects_mismatched_pin_before_create(tmp_path, monkeypatch):
    class DirectPrimaryAuth(FakePrimaryAuth):
        async def login(self, login, password, **kwargs):
            self.calls.append(("login", login, password, kwargs))
            return None

    DirectPrimaryAuth.instances = []
    monkeypatch.setattr(cli, "AsyncPrimaryAuth", DirectPrimaryAuth)
    monkeypatch.setattr("builtins.input", lambda prompt: LOGIN)
    secrets = iter((PASSWORD, PIN, "97531"))
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(secrets))
    args = cli._parser().parse_args([
        "enroll",
        "--deviceprint-file",
        str(_private_deviceprint(tmp_path)),
        "--output",
        str(tmp_path / "profile.json"),
    ])

    with pytest.raises(ValueError, match="PIN не совпадают"):
        asyncio.run(cli._enroll_command(args))

    assert [call[0] for call in DirectPrimaryAuth.instances[0].calls] == ["login"]


def test_enroll_accepts_direct_session_without_pin_creation(tmp_path, monkeypatch):
    class DirectSessionAuth(FakePrimaryAuth):
        async def login(self, login, password, **kwargs):
            self.calls.append(("login", login, password, kwargs))
            return _profile()

        async def confirm_otp(self, code):
            pytest.fail("OTP не должен запрашиваться")

        async def create_pin(self, pin):
            pytest.fail("готовая сессия не должна создавать PIN")

    DirectSessionAuth.instances = []
    monkeypatch.setattr(cli, "AsyncPrimaryAuth", DirectSessionAuth)
    monkeypatch.setattr("builtins.input", lambda prompt: LOGIN)
    prompts = iter((PASSWORD,))
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(prompts))
    output = tmp_path / "profile.json"
    args = cli._parser().parse_args([
        "enroll",
        "--deviceprint-file",
        str(_private_deviceprint(tmp_path)),
        "--output",
        str(output),
    ])

    asyncio.run(cli._enroll_command(args))

    assert [call[0] for call in DirectSessionAuth.instances[0].calls] == ["login"]
    assert SessionBundle.load(output).deviceprint == DEVICEPRINT


def test_enroll_continues_primary_login_after_captcha(tmp_path, monkeypatch):
    class CaptchaPrimaryAuth(FakePrimaryAuth):
        async def login(self, login, password, **kwargs):
            self.calls.append(("login", login, password, kwargs))
            if len(self.calls) == 1:
                raise PinCaptchaRequired(
                    "captcha",
                    code="need_captcha",
                    status_code=400,
                    image_url="https://online.sberbank.ru/CSAFront/captcha.png",
                    audio_url=None,
                )
            raise PinOtpRequired(lifetime=120, remaining_attempts=None)

    async def prompt_captcha(auth, challenge, args, number):
        assert isinstance(auth, CaptchaPrimaryAuth)
        assert challenge.code == "need_captcha"
        assert args.captcha_output == captcha_output
        assert number == 1
        return "ABCD", False

    CaptchaPrimaryAuth.instances = []
    monkeypatch.setattr(cli, "AsyncPrimaryAuth", CaptchaPrimaryAuth)
    monkeypatch.setattr(cli, "_prompt_captcha", prompt_captcha)
    monkeypatch.setattr("builtins.input", lambda prompt: LOGIN)
    secrets = iter((PASSWORD, OTP, PIN, PIN))
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(secrets))
    output = tmp_path / "profile.json"
    captcha_output = tmp_path / "captcha.png"
    args = cli._parser().parse_args([
        "enroll",
        "--deviceprint-file",
        str(_private_deviceprint(tmp_path)),
        "--captcha-output",
        str(captcha_output),
        "--output",
        str(output),
    ])

    asyncio.run(cli._enroll_command(args))

    auth = CaptchaPrimaryAuth.instances[0]
    assert auth.calls[:2] == [
        (
            "login",
            LOGIN,
            PASSWORD,
            {
                "store_login": True,
                "public_key_credential_available": False,
            },
        ),
        (
            "login",
            LOGIN,
            PASSWORD,
            {
                "store_login": True,
                "public_key_credential_available": False,
                "captcha_code": "ABCD",
            },
        ),
    ]
    assert auth.calls[2:] == [("confirm_otp", OTP), ("create_pin", PIN)]
    assert SessionBundle.load(output).deviceprint == DEVICEPRINT


class FakeNetworkClient:
    profile_calls: list[tuple] = []
    session_calls: list = []

    def __init__(self):
        self.products = SimpleNamespace(get=self._products)
        self.operations = SimpleNamespace(list=self._operations)
        self.session = SimpleNamespace(export=lambda path: None)

    @classmethod
    async def from_pin_profile(cls, path, *, pin):
        assert callable(pin)
        cls.profile_calls.append((path, pin()))
        return cls()

    @classmethod
    def from_session_file(cls, path):
        cls.session_calls.append(path)
        return cls()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def _products(self, *, force_update):
        return {"kind": "balances", "force_update": force_update}

    async def _operations(self, *, resource, from_, to):
        return {"kind": "operations", "resource": resource, "from": from_, "to": to}


@pytest.mark.parametrize("command", ["balances", "operations"])
def test_network_commands_read_pin_from_keychain_without_exposing_it(
    command, tmp_path, monkeypatch, capsys
):
    FakeNetworkClient.profile_calls = []
    FakeNetworkClient.session_calls = []
    security_calls = []
    writes = []

    def fake_security(argv, **kwargs):
        security_calls.append((argv, kwargs))
        assert PIN not in argv
        assert "env" not in kwargs
        return SimpleNamespace(stdout=f"{PIN}\n")

    monkeypatch.setattr(cli, "AsyncSberClient", FakeNetworkClient)
    monkeypatch.setattr(cli.subprocess, "run", fake_security)
    monkeypatch.setattr(cli, "_write_private_json", lambda path, value: writes.append((path, value)))
    session = tmp_path / "profile.json"
    output = tmp_path / f"{command}.json"
    args = cli._parser().parse_args([
        command,
        str(session),
        "--output",
        str(output),
        "--pin-keychain-service",
        "sber-sdk-fixture",
        "--pin-keychain-account",
        "fixture-user",
    ])

    asyncio.run(cli._network_command(args))

    assert FakeNetworkClient.profile_calls == [(session, PIN)]
    assert FakeNetworkClient.session_calls == []
    assert security_calls == [
        (
            [
                "/usr/bin/security",
                "find-generic-password",
                "-s",
                "sber-sdk-fixture",
                "-a",
                "fixture-user",
                "-w",
            ],
            {"check": True, "capture_output": True, "text": True},
        )
    ]
    assert writes and writes[0][0] == output
    captured = capsys.readouterr()
    assert captured.out.strip() == str(output)
    assert PIN not in captured.out + captured.err


@pytest.mark.parametrize(
    "option",
    ["--pin-keychain-service", "--pin-keychain-account"],
)
def test_network_command_requires_keychain_options_as_a_pair(tmp_path, option):
    args = cli._parser().parse_args([
        "balances",
        str(tmp_path / "profile.json"),
        "--output",
        str(tmp_path / "balances.json"),
        option,
        "sber-sdk-fixture",
    ])
    with pytest.raises(ValueError, match="должны задаваться вместе"):
        asyncio.run(cli._network_command(args))


def test_network_command_keeps_session_file_fallback(tmp_path, monkeypatch):
    FakeNetworkClient.profile_calls = []
    FakeNetworkClient.session_calls = []
    monkeypatch.setattr(cli, "AsyncSberClient", FakeNetworkClient)
    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda *args, **kwargs: pytest.fail("Keychain не должен вызываться"),
    )
    monkeypatch.setattr(cli, "_write_private_json", lambda path, value: None)
    session = tmp_path / "session.json"
    args = cli._parser().parse_args([
        "balances",
        str(session),
        "--output",
        str(tmp_path / "balances.json"),
    ])

    asyncio.run(cli._network_command(args))

    assert FakeNetworkClient.session_calls == [session]
    assert FakeNetworkClient.profile_calls == []
