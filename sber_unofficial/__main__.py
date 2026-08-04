"""Command-line entry point for the async SDK."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import subprocess
import tempfile
from datetime import date
from pathlib import Path
from typing import Any

from .models import _write_private_json

from .client import AsyncSberClient
from .errors import PinAuthError, PinCaptchaRequired, PinOtpRequired, SberError
from .pin import AsyncPinAuth, AsyncPrimaryAuth
from .session import BrowserProfile, SessionBundle, _read_session_file


def _date(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("дата должна быть YYYY-MM-DD") from error


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sber-unofficial",
        description="Неофициальный async SDK СберБанк Онлайн",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    import_session = commands.add_parser(
        "import-session",
        help="офлайн собрать приватный SessionBundle из HAR и cookies.txt",
    )
    import_session.add_argument("har", type=Path)
    import_session.add_argument("--cookies", type=Path, required=True)
    import_session.add_argument("--output", type=Path, required=True)

    inspect_session = commands.add_parser(
        "inspect-session",
        help="офлайн показать только отредактированную metadata сессии",
    )
    inspect_session.add_argument("session", type=Path)

    pin_login = commands.add_parser(
        "pin-login",
        help="получить SessionBundle через remembered-browser PIN без браузера",
    )
    pin_login.add_argument("cookies", type=Path, help="Chrome JSON cookie export с mode 0600")
    pin_login.add_argument("--output", type=Path, required=True)
    pin_login.add_argument("--har", type=Path, help="взять наблюдаемые UA/Client Hints из HAR")
    pin_login.add_argument(
        "--deviceprint-file",
        type=Path,
        required=True,
        help="приватный файл с window.bfd.getData()",
    )
    pin_login.add_argument("--captcha-output", type=Path)

    enroll = commands.add_parser(
        "enroll",
        help="войти в новом browser profile и создать PIN без браузера",
    )
    enroll.add_argument("--output", type=Path, required=True)
    enroll.add_argument("--har", type=Path, help="взять наблюдаемые UA/Client Hints из HAR")
    enroll.add_argument(
        "--deviceprint-file",
        type=Path,
        required=True,
        help="приватный файл с window.bfd.getData()",
    )
    enroll.add_argument("--captcha-output", type=Path)

    balances = commands.add_parser("balances", help="получить карты, счета и балансы")
    balances.add_argument("session", type=Path)
    balances.add_argument("--force-update", action="store_true")
    balances.add_argument("--output", type=Path, required=True)
    balances.add_argument("--save-session", type=Path)
    balances.add_argument("--pin-keychain-service")
    balances.add_argument("--pin-keychain-account")

    operations = commands.add_parser("operations", help="получить историю операций")
    operations.add_argument("session", type=Path)
    operations.add_argument("--resource")
    operations.add_argument("--from", dest="from_", type=_date)
    operations.add_argument("--to", type=_date)
    operations.add_argument("--output", type=Path, required=True)
    operations.add_argument("--save-session", type=Path)
    operations.add_argument("--pin-keychain-service")
    operations.add_argument("--pin-keychain-account")
    return parser


async def _network_command(args: argparse.Namespace) -> None:
    service = args.pin_keychain_service
    account = args.pin_keychain_account
    if (service is None) != (account is None) or service == "" or account == "":
        raise ValueError(
            "--pin-keychain-service и --pin-keychain-account должны задаваться вместе"
        )
    if service is not None:
        client = await AsyncSberClient.from_pin_profile(
            args.session,
            pin=lambda: _read_keychain_pin(service, account),
        )
    else:
        client = AsyncSberClient.from_session_file(args.session)
    async with client:
        if args.command == "balances":
            result: Any = await client.products.get(force_update=args.force_update)
        else:
            result = await client.operations.list(
                resource=args.resource,
                from_=args.from_,
                to=args.to,
            )
        _write_private_json(args.output, result)
        if args.save_session:
            client.session.export(args.save_session)
    print(args.output)


async def _pin_login_command(args: argparse.Namespace) -> None:
    browser = BrowserProfile.from_har(args.har) if args.har else None
    deviceprint = _read_deviceprint(args.deviceprint_file)
    async with AsyncPinAuth.from_browser_cookies(
        args.cookies,
        browser=browser,
        deviceprint=deviceprint,
    ) as auth:
        bundle = await _interactive_pin_login(auth, args)
        bundle.save(args.output)
    print(args.output)


async def _enroll_command(args: argparse.Namespace) -> None:
    browser = BrowserProfile.from_har(args.har) if args.har else BrowserProfile()
    deviceprint = _read_deviceprint(args.deviceprint_file)
    async with AsyncPrimaryAuth.new(browser=browser, deviceprint=deviceprint) as auth:
        login = input("Логин СберБанк Онлайн: ").strip()
        password = getpass.getpass("Пароль СберБанк Онлайн: ")
        try:
            captcha_code: str | None = None
            audio_captcha = False
            captcha_number = 0
            while True:
                current_code, captcha_code = captcha_code, None
                try:
                    captcha_args = {}
                    if current_code is not None:
                        key = "audio_captcha_code" if audio_captcha else "captcha_code"
                        captcha_args[key] = current_code
                    bundle = await auth.login(
                        login,
                        password,
                        store_login=True,
                        public_key_credential_available=False,
                        **captcha_args,
                    )
                    break
                except PinCaptchaRequired as challenge:
                    captcha_number += 1
                    captcha_code, audio_captcha = await _prompt_captcha(
                        auth,
                        challenge,
                        args,
                        captcha_number,
                    )
                except PinOtpRequired:
                    bundle = await _interactive_otp(auth)
                    break
        finally:
            password = ""

        if bundle is None:
            pin = getpass.getpass("Новый PIN СберБанк Онлайн: ")
            confirmation = getpass.getpass("Повторите новый PIN: ")
            try:
                if pin != confirmation:
                    raise ValueError("введённые PIN не совпадают")
                bundle = await auth.create_pin(pin)
            finally:
                pin = confirmation = ""
        bundle.save(args.output)
    print(args.output)


def _read_keychain_pin(service: str, account: str) -> str:
    try:
        result = subprocess.run(
            [
                "/usr/bin/security",
                "find-generic-password",
                "-s",
                service,
                "-a",
                account,
                "-w",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        raise ValueError("не удалось получить PIN из macOS Keychain") from None
    pin = result.stdout.rstrip("\r\n")
    if not pin or "\r" in pin or "\n" in pin:
        raise ValueError("macOS Keychain вернул некорректный PIN")
    return pin


def _read_deviceprint(path: Path) -> str:
    try:
        value = _read_session_file(path, require_private=True).decode("utf-8").rstrip("\r\n")
    except UnicodeError as error:
        raise ValueError("deviceprint-file должен быть UTF-8") from error
    if not value or len(value) > 64 * 1024 or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError("deviceprint-file содержит некорректное значение")
    return value


async def _interactive_pin_login(auth: AsyncPinAuth, args: argparse.Namespace) -> SessionBundle:
    captcha_code: str | None = None
    audio_captcha = False
    captcha_number = 0
    while True:
        pin = getpass.getpass("PIN СберБанк Онлайн: ")
        try:
            current_code, captcha_code = captcha_code, None
            if current_code is None:
                return await auth.login(pin)
            if audio_captcha:
                return await auth.login(pin, audio_captcha_code=current_code)
            return await auth.login(pin, captcha_code=current_code)
        except PinCaptchaRequired as challenge:
            captcha_number += 1
            captcha_code, audio_captcha = await _prompt_captcha(auth, challenge, args, captcha_number)
        except PinOtpRequired:
            bundle = await _interactive_otp(auth)
            assert bundle is not None   # AsyncPinAuth.confirm_otp always yields a session
            return bundle
        finally:
            pin = ""


async def _prompt_captcha(
    auth: AsyncPinAuth,
    challenge: PinCaptchaRequired,
    args: argparse.Namespace,
    number: int,
) -> tuple[str, bool]:
    audio = challenge.image_url is None
    url = challenge.audio_url if audio else challenge.image_url
    if not url:
        raise challenge
    content = await auth.fetch_captcha(url)
    suffix = ".audio" if audio else ".png"
    path = _captcha_path(args.captcha_output, number, suffix)
    _write_private_bytes(path, content)
    print(f"Captcha сохранена: {path}")
    return getpass.getpass("Код с captcha: "), audio


async def _interactive_otp(
    auth: AsyncPinAuth | AsyncPrimaryAuth,
    *,
    max_prompts: int = 5,
) -> SessionBundle | None:
    prompts = 0
    while prompts < max_prompts:
        prompts += 1
        code = getpass.getpass("SMS-код: ")
        try:
            return await auth.confirm_otp(code)
        except PinAuthError as error:
            # The primary flow reports remaining_attempts=None (unknown); treat that as
            # "keep trying" but bound the loop locally so a wrong code can't spin forever.
            if error.code == "wrong_code" and error.remaining_attempts != 0:
                if error.remaining_attempts is not None:
                    print(f"SMS-код неверен; осталось попыток: {error.remaining_attempts}")
                else:
                    print(f"SMS-код неверен; локальных попыток осталось: {max_prompts - prompts}")
                continue
            if error.code == "expired_code":
                answer = input("SMS-код истёк. Запросить новый? [y/N]: ").strip().lower()
                if answer in {"y", "yes", "д", "да"}:
                    challenge = await auth.retry_otp()
                    lifetime = challenge.lifetime if challenge.lifetime is not None else "неизвестно"
                    print(f"Новый SMS-код запрошен; срок: {lifetime} сек.")
                    continue
            raise
        finally:
            code = ""
    raise PinAuthError(
        "Исчерпан лимит локальных попыток ввода SMS-кода",
        code="local_attempts_exhausted",
    )


def _captcha_path(requested: Path | None, number: int, suffix: str) -> Path:
    if requested is None:
        return _temporary_captcha_path(suffix)
    if number == 1:
        return requested
    return requested.with_name(f"{requested.stem}-{number}{requested.suffix or suffix}")


def _temporary_captcha_path(suffix: str) -> Path:
    descriptor, raw_path = tempfile.mkstemp(prefix="sber-captcha-", suffix=suffix)
    os.close(descriptor)
    path = Path(raw_path)
    path.unlink()
    return path


def _write_private_bytes(path: Path, content: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as file:
            descriptor = -1
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def main() -> None:
    parser = _parser()
    args = parser.parse_args()
    # Create output parents up front: a missing directory otherwise surfaces only in
    # the final save(), after enrollment/PIN creation has already run and cannot repeat.
    for attr in ("output", "save_session", "captcha_output"):
        target = getattr(args, attr, None)
        if target is not None:
            target.parent.mkdir(parents=True, exist_ok=True)
    try:
        if args.command == "import-session":
            bundle = SessionBundle.from_files(args.har, args.cookies)
            bundle.save(args.output)
            print(json.dumps({
                "output": str(args.output),
                "cookie_count": len(bundle.cookies),
                "api_base": bundle.api_base,
                "web_base": bundle.web_base,
            }, ensure_ascii=False, indent=2))
        elif args.command == "inspect-session":
            print(json.dumps(SessionBundle.load(args.session).redacted(), ensure_ascii=False, indent=2))
        elif args.command == "pin-login":
            asyncio.run(_pin_login_command(args))
        elif args.command == "enroll":
            asyncio.run(_enroll_command(args))
        else:
            asyncio.run(_network_command(args))
    except (SberError, OSError, ValueError, EOFError, KeyboardInterrupt) as error:
        parser.exit(2, f"error: {error}\n")


if __name__ == "__main__":
    main()
