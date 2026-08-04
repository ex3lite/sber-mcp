# Unofficial async SberBank Online SDK

> Languages: [RU](SDK.ru.md) · **EN** · Project overview & MCP server — see the
> [main README](../README.md). MCP docs: [RU](mcp/README.ru.md) ·
> [EN](mcp/README.en.md) · [中文](mcp/README.zh.md).

A Python SDK that talks to SberBank Online over direct HTTP requests — no Chrome,
WebDriver, CDP, or HAR. It installs with just `certifi` + `curl-cffi` (the MCP
server is a separate package, `sber-unofficial-mcp`). Capabilities:

- cards, accounts, and current available balances;
- operation history across all products or a single `card:<id>` / `ct-account:<id>` / `account:<id>`;
- a card's custom name;
- transfers between your own cards/accounts via a two-phase workflow.

> **Unofficial project.** Not affiliated with SberBank. Use may violate the
> service's terms and get your account blocked; it works with real money and
> credentials. No warranty, no liability — [DISCLAIMER.md](../DISCLAIMER.md) ·
> [LICENSE](../LICENSE).

## Install

```bash
pip install sber-unofficial-sdk         # pure SDK
# from source: git clone https://github.com/ex3lite/sber-mcp && cd sber-mcp && uv sync
```

This gives the `sber_unofficial` module and the `sber-unofficial` console script
(the SDK CLI, below). The MCP server is a separate package: `pip install sber-unofficial-mcp`.

## Quickstart

Create a profile once — fully in code, no CLI ([First login](#first-login-cold-browser)
below; `sber-unofficial enroll` / `sber-unofficial-mcp login` are optional shortcuts).
Then read directly in code:

```python
import asyncio
from pathlib import Path
from sber_unofficial import AsyncSberClient

async def main():
    # Resumes the saved session; renews it via PIN only if the UFS session expired.
    async with await AsyncSberClient.from_pin_profile(
        Path("~/sber/profile.json").expanduser(), pin="12345",
    ) as sber:
        portfolio = await sber.portfolio()          # one call: cards + accounts
        for card in portfolio.cards:
            print(card.name, card.last4, card.balance)      # balance: Money | None
        for op in await sber.operations.list(limit=20):
            print(op.date, op.amount, op.description)

asyncio.run(main())
```

A runnable version is [examples/quickstart.py](../examples/quickstart.py).

## Authentication

Everything is browserless. Challenges (captcha, SMS/OTP, new PIN) surface as
**typed exceptions** carrying the prompt data; you pass the human's answer back as
an argument on the next call. Pick the entry point by what you already have:

| You have | Use |
|---|---|
| login + password (first time) | `AsyncPrimaryAuth` / CLI `enroll` |
| a browser that already remembers the PIN (Chrome cookie export) | `AsyncPinAuth.from_browser_cookies` / CLI `pin-login` |
| a saved profile | `AsyncSberClient.from_pin_profile` / `from_session_file` |
| only `UFS-SESSION` + `UFS-TOKEN` | `AsyncSberClient.from_credentials` |

### First login (cold browser)

```python
import asyncio
from pathlib import Path
from sber_unofficial import (AsyncPrimaryAuth, PinOtpRequired, PinCaptchaRequired,
                             generate_deviceprint, generate_antifraud_deviceprint)

async def main():
    # No browser needed — the SDK mints the window.bfd-shaped fingerprints itself.
    # (If antifraud rejects them, capture real values from the console and pass those.)
    dp = generate_deviceprint()
    auth = AsyncPrimaryAuth.new(deviceprint=dp,
                                antifraud_deviceprint=generate_antifraud_deviceprint(dp))
    async with auth:
        try:
            bundle = await auth.login("my-login", "my-password", store_login=True)
        except PinCaptchaRequired as exc:
            await auth.fetch_captcha(exc.image_url)          # solve -> code
            bundle = await auth.login("my-login", "my-password", captcha_code="1234")
        except PinOtpRequired:                               # Sber sent an SMS
            bundle = await auth.confirm_otp(input("SMS code: "))
        if bundle is None:                                   # server wants a new PIN
            bundle = await auth.create_pin("12345")
        bundle.save(Path("~/sber/profile.json").expanduser())   # atomic, mode 0600

asyncio.run(main())
```

### Resume with a PIN

```python
from pathlib import Path
from sber_unofficial import AsyncSberClient

client = await AsyncSberClient.from_pin_profile(
    Path("~/sber/profile.json").expanduser(), pin="12345",   # pin may also be a callable
)
await client.warm_up()
```

`from_pin_profile` loads the bundle, tries the live session, and on
`MissingSession`/`AuthenticationExpired` runs a PIN login, saves the refreshed
bundle back, and remembers the PIN provider so later 401s re-auth silently.

### Credentials only

```python
import os
from sber_unofficial import AsyncSberClient, SberCredentials

creds = SberCredentials(ufs_session=os.environ["SBER_UFS_SESSION"],
                        ufs_token=os.environ["SBER_UFS_TOKEN"])
async with AsyncSberClient.from_credentials(creds) as sber:   # discovers hosts itself
    products = await sber.products.get()
```

The persistence unit is a `SessionBundle`: `save(path)` writes atomically at mode
`0600`; `load(path)` refuses symlinks, wrong owner, or group/other-readable files
(`InsecureSessionFile`).

## Reading

`portfolio()` is the efficient single call returning a client-bound
`BankPortfolio(accounts, cards)`:

```python
portfolio = await sber.portfolio()
for card in portfolio.cards:      # BankCard: id, name, last4, type, balance, account, ...
    print(card.name, card.last4, card.balance)
for acc in portfolio.accounts:    # BankAccount: id, name, last4, balance, cards, ...
    print(acc.name, acc.balance)
```

Operations — `list` (sorted newest-first), `page` (cursor), or `iter` (dedup
async generator):

```python
from datetime import date
ops = await sber.operations.list(resource="card:12345", from_=date(2026, 1, 1), limit=50)
page = await sber.operations.page(resource="card:12345", offset=0, limit=30)  # -> .operations, .next_offset
async for op in sber.operations.iter(limit=30):
    ...   # Operation: id, date, amount (Money|None), description, merchant, state, ...
```

`Money` is `Decimal amount` + `str currency`. IDs for `operations`/`transfers`
come from the portfolio's resource fields — never build them by hand.

Extended reads (HAR-verified, in the same read-only allowlist):

```python
detail = await sber.operations.details(op.id)      # one operation: state, amount, fields[]
info = await sber.cards.info(card.id)              # tuple[CardInfo] — limits, credit, expiry (last4 only)
limits = await sber.cards.limits(card.id)          # CardLimits | None (purchase/available/total)
amounts = await sber.analytics.amounts(            # PFM: spending/income by category
    from_=date(2026, 8, 1), to=date(2026, 8, 31), income_type="outcome")
for cat in amounts.periods[0].categories:
    print(cat.name, cat.national_amount, cat.count_operations)
```

## Mutations

Writes need a captured `antifraud_deviceprint` in the bundle. A write whose result
is unknown is raised as `MutationUncertain` and is **never** auto-retried.

Rename a card:

```python
await sber.cards.rename("12345", "Salary")
```

Transfer between your own products — three explicit steps:

```python
from decimal import Decimal

draft = await sber.transfers.start()                     # -> sources[], destinations[]
prepared = await sber.transfers.prepare(
    draft, source_id="card:12345", destination_id="account:987",
    amount=Decimal("100.00"), currency="RUB",
)                                                        # money has NOT moved yet
result = await sber.transfers.confirm(prepared)          # MONEY MOVES; one-shot
print(result.document_id)
```

`confirm()` runs an atomic multi-POST sequence under a write lock; it is one-shot
and holds the lock across all posts, so a retry never sends a second transfer.

## CLI (`sber-unofficial`)

The SDK ships its own CLI — no agent, no MCP:

| Command | Network | Purpose |
|---|---|---|
| `enroll --output P --deviceprint-file D [--har H] [--captcha-output C]` | yes | First login on a fresh profile + create a PIN (interactive prompts) |
| `pin-login COOKIES --output P --deviceprint-file D [--har H]` | yes | Remembered-browser PIN login from a Chrome cookie export |
| `balances SESSION --output P [--force-update] [--save-session]` | yes | Fetch cards, accounts, balances |
| `operations SESSION --output P [--resource R] [--from D] [--to D] [--save-session]` | yes | Fetch operation history |
| `import-session HAR --cookies C --output P` | no | Build a private `SessionBundle` from a HAR + cookies (legacy migration) |
| `inspect-session SESSION` | no | Print redacted session metadata (no secrets) |

```bash
sber-unofficial enroll --output ~/sber/profile.json --deviceprint-file ~/sber/deviceprint.txt
sber-unofficial balances   ~/sber/profile.json --output ~/sber/balances.json
sber-unofficial operations ~/sber/profile.json --output ~/sber/ops.json --resource card:12345
```

Secrets (PIN, SMS, captcha) are asked via hidden interactive prompts — never as
CLI args or environment variables.

## Types & errors

- Data classes: `BankPortfolio`, `BankAccount`, `BankCard`, `Account`, `Card`,
  `Products`, `Operation`, `OperationsPage`, `Money`, `Resource`, `TransferDraft`,
  `PreparedTransfer`, `TransferResult`, `TransferResource`, `CardLedgerEntry`.
- Exceptions (all subclass `SberError`, except `ParseError(ValueError)`):
  `AuthenticationExpired`, `ApiError`, `ApiRejected`, `TransportError`,
  `MutationUncertain`, `MissingSession`, `InsecureSessionFile`, `PinAuthError`
  (`PinCaptchaRequired`, `PinOtpRequired`). Catch `SberError` for everything at once.

Everything above is importable directly: `from sber_unofficial import AsyncSberClient, …`.

## Security

Session files are mode `0600`; the SDK refuses to read a secret-bearing file with
unsafe permissions. Integration is direct **client ↔ SberBank** — no third-party
services, proxies, or clouds. See the [main README](../README.md) and
[AUTHENTICATION.md](../AUTHENTICATION.md).
