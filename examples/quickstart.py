#!/usr/bin/env python3
"""Standalone SDK quickstart — read products and operations, no MCP, no agent.

Prerequisites: a saved profile. Create one either with the SDK's own CLI

    sber-unofficial enroll --output ~/sber/profile.json --deviceprint-file ~/sber/deviceprint.txt

or, if you installed the ``[mcp]`` extra, with the interactive login

    sber-unofficial-mcp login          # auto-generates the deviceprint for you

Then run:  python examples/quickstart.py ~/sber/profile.json
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from sber_unofficial import AsyncSberClient, AuthenticationExpired


async def read(profile: Path, pin: str) -> None:
    # from_pin_profile resumes the saved session and renews it via PIN only if the
    # UFS session has expired. The client owns its transport, so use `async with`.
    async with await AsyncSberClient.from_pin_profile(profile, pin=pin) as sber:
        portfolio = await sber.portfolio()

        print("Cards:")
        for card in portfolio.cards:
            print(f"  {card.name}  ••••{card.last4}  {card.balance}")   # balance: Money | None

        print("Accounts:")
        for acc in portfolio.accounts:
            print(f"  {acc.name}  ••••{acc.last4}  {acc.balance}")

        print("Recent operations:")
        for op in await sber.operations.list(limit=20):
            print(f"  {op.date}  {op.amount}  {op.description}")


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit("usage: python examples/quickstart.py <profile.json> [pin]")
    profile = Path(sys.argv[1]).expanduser()
    pin = sys.argv[2] if len(sys.argv) > 2 else input("PIN: ")
    try:
        asyncio.run(read(profile, pin))
    except AuthenticationExpired:
        sys.exit("session expired and PIN re-login failed — re-run `enroll`/`login`")


if __name__ == "__main__":
    main()
