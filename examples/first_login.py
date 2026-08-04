#!/usr/bin/env python3
"""First login — fully programmatic, no CLI and no browser.

Generates a synthetic device fingerprint, runs the login -> (captcha) -> OTP ->
new-PIN pipeline entirely in code, and saves a reusable profile. Afterwards,
examples/quickstart.py (or AsyncSberClient.from_pin_profile) reads with just a PIN.

    python examples/first_login.py
"""

from __future__ import annotations

import asyncio
from getpass import getpass
from pathlib import Path

from sber_unofficial import (
    AsyncPrimaryAuth,
    AsyncSberClient,
    PinCaptchaRequired,
    PinOtpRequired,
    generate_antifraud_deviceprint,
    generate_deviceprint,
)

PROFILE = Path("~/sber/profile.json").expanduser()


async def main() -> None:
    login = input("Login (phone or login): ")
    password = getpass("Password: ")

    # No browser needed: mint a device fingerprint pair in the window.bfd shapes.
    deviceprint = generate_deviceprint()
    auth = AsyncPrimaryAuth.new(
        deviceprint=deviceprint,
        antifraud_deviceprint=generate_antifraud_deviceprint(deviceprint),
    )

    async with auth:
        try:
            bundle = await auth.login(login, password, store_login=True)
        except PinCaptchaRequired as exc:
            await auth.fetch_captcha(exc.image_url)          # solve it out of band
            bundle = await auth.login(login, password, captcha_code=input("Captcha: "))
        except PinOtpRequired:                               # Sber sent an SMS
            bundle = await auth.confirm_otp(getpass("SMS code: "))
        if bundle is None:                                   # server wants a new PIN
            bundle = await auth.create_pin(getpass("New 5-digit PIN: "))

    PROFILE.parent.mkdir(parents=True, exist_ok=True)
    bundle.save(PROFILE)                                     # atomic, mode 0600

    async with AsyncSberClient(bundle) as sber:
        await sber.warm_up()
        portfolio = await sber.portfolio()
        print(f"Authenticated: {len(portfolio.cards)} cards, "
              f"{len(portfolio.accounts)} accounts.")
    print(f"Profile saved to {PROFILE} — reuse it with a PIN, no re-login.")


if __name__ == "__main__":
    asyncio.run(main())
