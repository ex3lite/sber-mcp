<p align="center"><img src="{{IMG}}/banner.svg" alt="SBER-MCP — unofficial MCP server and async SDK for SberBank Online" width="900"></p>

<p align="center">
  An unofficial <b>MCP server</b> and async <b>SDK</b> for SberBank Online:
  login, reading products and operations, transfers between your own products —
  <b>direct, client&nbsp;↔&nbsp;SberBank</b>.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-1B7A2C.svg" alt="MIT"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-2C4E6B.svg" alt="Python 3.11+">
  <a href="https://pypi.org/project/sber-unofficial-mcp/"><img src="https://img.shields.io/pypi/v/sber-unofficial-mcp?label=mcp&color=21A038" alt="PyPI · sber-unofficial-mcp"></a>
  <a href="https://pypi.org/project/sber-unofficial-sdk/"><img src="https://img.shields.io/pypi/v/sber-unofficial-sdk?label=sdk&color=21A038" alt="PyPI · sber-unofficial-sdk"></a>
  <a href="https://github.com/{{REPO}}/actions/workflows/ci.yml"><img src="https://github.com/{{REPO}}/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

<p align="center">
  {{LANG_NAV}}
  &nbsp;·&nbsp;
  <a href="docs/mcp/README.en.md">MCP documentation</a> ·
  <a href="docs/SDK.en.md">SDK reference</a>
</p>

> **Unofficial project.** Not affiliated with SberBank. Use may violate the
> service's terms and get your account blocked; it works with real money and
> credentials. No warranty, no liability —
> [DISCLAIMER.md](DISCLAIMER.md) · [LICENSE](LICENSE).

## Try it without a bank account

```bash
claude mcp add sber-demo -- uvx sber-unofficial-mcp --demo
```

Ask the agent what is on your cards and it answers from a synthetic portfolio. Demo
mode **contacts no bank at all**: no login, no password, not a single network request.
See how it works before deciding whether to trust it with anything real.

## One-command login

<p align="center"><img src="{{IMG}}/hero-login.svg" alt="sber-unofficial-mcp login — interactive login, the profile is saved with mode 0600" width="900"></p>

<p align="center"><sub>Interactively asks for login, password, SMS code and a new PIN, generates the
device fingerprint itself, and saves the profile with mode <code>0600</code>. No cookies, no
HAR, no manual file editing.</sub></p>

## What this is

One project, **two equally valid ways** to use it; both work over direct HTTP
requests, with no Chrome, WebDriver, or HAR.

| | |
|---|---|
| **SBER-MCP** — an agent (Claude, Codex, Cursor) reads products and operations and makes transfers between your own products with an explicit human confirmation.<br><br>`uv tool install sber-unofficial-mcp` | **SBER-SDK** — the same capabilities in your own Python code or from the terminal, with no agent and no MCP. Installs with just `certifi`+`curl-cffi`.<br><br>`uv add sber-unofficial-sdk` |

## Where the secrets live

<p align="center"><img src="{{IMG}}/flow.svg" alt="Data flow: agent → MCP server on your machine → SberBank" width="900"></p>

- **Direct, client ↔ SberBank.** No third-party services, proxies, or clouds in
  the path — traffic goes straight from your machine to SberBank's servers. Your
  data does not pass through the project's infrastructure, because there is none.
- **Secrets never pass through the agent.** No tool takes or returns a login,
  password, PIN, OTP, deviceprint, cookie, or token. Transient secrets are written
  by the human into a `0600` file; the server reads it and unlinks it before the
  network call. In detail — [MCP doc §1](docs/mcp/README.en.md).
- **Read-only by default.** The tools that change the account are not registered at
  startup at all — they are absent from the agent's schema, so it can neither call
  them by mistake nor be talked into calling them. Transfers and card rename are
  enabled by an explicit `--allow-writes`.
- **The agent does not manage sessions.** Log in once — after that `sber_products()`
  and the rest take no `session_id`; the server holds the active session.
- **Transfers stay under human control.** `prepare` prices the transfer, `confirm`
  executes it only after an explicit yes; the token is burned before the network
  call, so a repeat does not send the money twice.

## Quick start

**1. Install** (the `sber-unofficial-mcp` command):

```bash
uv tool install sber-unofficial-mcp     # or: pipx install sber-unofficial-mcp
```

**2. Log in once, with one command.** It interactively (hidden input) asks for
login, password, SMS code and a new PIN, generates the device fingerprint itself,
and saves a `0600` profile:

```bash
sber-unofficial-mcp login
sber-unofficial-mcp status      # check that the profile is saved
```

**3. Register it with your agent.** From then on the server logs in by itself from
the saved profile.

<details open>
<summary><b>Claude Code</b></summary>

```bash
claude mcp add sber -- sber-unofficial-mcp
```
</details>

<details>
<summary><b>Claude Desktop</b> — <code>claude_desktop_config.json</code></summary>

```json
{
  "mcpServers": {
    "sber": { "command": "sber-unofficial-mcp" }
  }
}
```
</details>

<details>
<summary><b>Codex</b> — <code>~/.codex/config.toml</code></summary>

```toml
[mcp_servers.sber]
command = "sber-unofficial-mcp"
```
</details>

<details>
<summary><b>Cursor</b> — <code>~/.cursor/mcp.json</code></summary>

```json
{
  "mcpServers": {
    "sber": { "command": "sber-unofficial-mcp" }
  }
}
```
</details>

That gives you a **read-only** server. To allow transfers and card rename, add the
flag: `claude mcp add sber -- sber-unofficial-mcp --allow-writes`.

> `sber_transfer_confirm` moves real money. **Do not** put it in any auto-allow list.

## What it looks like in the agent

<p align="center"><img src="{{IMG}}/agent-chat.svg" alt="The agent answers by calling sber_products()" width="760"></p>

## Tools

<p align="center"><img src="{{IMG}}/tools.svg" alt="{{TOOL_COUNT}} MCP tools by group" width="900"></p>

{{TOOL_COUNT}} tools: {{TOOL_LIST}}. The full reference, the result envelope and
`next_action`, and the agent runbook are in the [MCP documentation](docs/mcp/README.en.md).

## Use it as an SDK or a CLI (no agent)

The MCP server is a thin wrapper over `sber_unofficial`, a standalone async SDK
(SRP login, RSA-OAEP PIN encryption, two-phase transfer, PIN re-login with no browser).
The SDK does **not** pull in the MCP dependencies:

```bash
uv add sber-unofficial-sdk              # or: pip install sber-unofficial-sdk
```

**The whole pipeline in code — no CLI, no browser.** The deviceprint is generated
by the SDK itself. Step 1 — the first login, once (full example: [examples/first_login.py](examples/first_login.py)):

```python
from sber_unofficial import (AsyncPrimaryAuth, PinOtpRequired,
                             generate_deviceprint, generate_antifraud_deviceprint)

dp = generate_deviceprint()                                    # no browser
auth = AsyncPrimaryAuth.new(deviceprint=dp,
                            antifraud_deviceprint=generate_antifraud_deviceprint(dp))
async with auth:
    try:
        bundle = await auth.login(login, password, store_login=True)
    except PinOtpRequired:                                     # Sber sent an SMS
        bundle = await auth.confirm_otp(sms_code)
    if bundle is None:                                         # a new PIN is needed
        bundle = await auth.create_pin("12345")
    bundle.save("profile.json")                                # atomic, mode 0600
```

Step 2 — from then on you just read, using the PIN (example: [examples/quickstart.py](examples/quickstart.py)):

```python
from sber_unofficial import AsyncSberClient

async with await AsyncSberClient.from_pin_profile("profile.json", pin="12345") as sber:
    portfolio = await sber.portfolio()                         # cards + accounts in one request
    for card in portfolio.cards:
        print(card.name, card.last4, card.balance)             # Money(amount, currency)
    for op in await sber.operations.list(limit=20):
        print(op.date, op.amount, op.description)
```

**Optional** — if you prefer the terminal, the SDK has its own agent-free CLI:
`sber-unofficial enroll` → `sber-unofficial balances/operations` (see [docs/SDK.en.md](docs/SDK.en.md)).

The full reference (constructors, authentication, entities, errors, transfers, CLI) —
[docs/SDK.en.md](docs/SDK.en.md) · [SDK (RU)](docs/SDK.ru.md); authentication details
and the evidence behind them — [AUTHENTICATION.md](AUTHENTICATION.md).

## Check that everything is in place

<p align="center"><img src="{{IMG}}/status.svg" alt="sber-unofficial-mcp status" width="560"></p>

- The secret-protection model and exactly what enforces it — [MCP doc §1 and §8](docs/mcp/README.en.md).
- Found a vulnerability — [SECURITY.md](SECURITY.md) (not through a public issue).
- PRs and issues are welcome — [CONTRIBUTING.md](CONTRIBUTING.md). The one rule:
  **never commit real credentials, cookies, deviceprints, sessions, HAR files, or balances.**
{{STARS_SECTION}}{{CONTRIBUTORS_SECTION}}
## License

[MIT](LICENSE). The full disclaimer — [DISCLAIMER.md](DISCLAIMER.md).
An unofficial project, not affiliated with SberBank; all responsibility for
its use rests with the user.

<p align="center"><sub>The graphics and the READMEs are generated: <code>python tools/render_brand.py</code> → <code>docs/img/</code> · version {{VERSION}}</sub></p>
