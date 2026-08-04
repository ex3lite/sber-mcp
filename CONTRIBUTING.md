# Contributing

Thanks for your interest. This is an unofficial, reverse-engineered client — please
read [DISCLAIMER.md](DISCLAIMER.md) and [SECURITY.md](SECURITY.md) before contributing.

## The one rule that matters most

**Never commit real data.** No credentials, cookies, `deviceprint`, session files,
HAR captures, balances, account/card numbers, or PII — not in code, tests, fixtures,
screenshots, or commit messages. Tests and docs use **synthetic** values only.
`.gitignore` blocks the usual offenders; that is a safety net, not permission to be
careless. If something leaks, see SECURITY.md.

## Dev setup

```bash
git clone https://github.com/ex3lite/sber-mcp
cd sber-mcp
uv sync --extra mcp            # or: pip install -e ".[mcp]" plus the dev group
```

## Before you open a PR

```bash
uv run pytest                  # all tests must pass
uv run ruff check .            # must be clean
```

- Keep the diff focused; unrelated churn slows review.
- Add a test for any non-trivial logic (a branch, a parser, a money/auth path).
- Update the trilingual docs (`docs/mcp/README.{ru,en,zh}.md`) when you change the
  tool surface. RU is the source of truth; EN/ZH mirror it.
- Screenshots are generated from `tools/render_screenshots.py` with synthetic data —
  regenerate rather than hand-editing SVGs.

## Architecture notes

- `sber_unofficial/` is the shipped package. `_http.py` is transport, `models.py` is
  the domain layer, `mcp_server.py` is the MCP server + CLI.
- Root `sber_client.py` and `outputs/` are repo-local backward-compat shims — **not**
  shipped in the wheel. Don't add package logic there.
- Secrets never cross the MCP tool boundary: long-lived ones live in a `0600` config,
  transient ones go through the single-use file inbox. Keep it that way.

## Commit style

Short imperative subject (`Add …`, `Fix …`, `Document …`). No AI-tooling trailers.
By contributing you agree your work is licensed under the repo's [MIT License](LICENSE).
