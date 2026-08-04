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
uv sync --all-packages        # SDK + the MCP server (./mcp) + dev tools
```

This is a uv workspace: the core SDK is at the root (`sber-unofficial-sdk`,
package `sber_unofficial`) and the MCP server is under `./mcp`
(`sber-unofficial-mcp`, package `sber_unofficial_mcp`) and depends on the SDK.

## Before you open a PR

```bash
uv run pytest                  # all tests must pass
uv run ruff check .            # must be clean
```

- Keep the diff focused; unrelated churn slows review.
- Add a test for any non-trivial logic (a branch, a parser, a money/auth path).
- Update the trilingual docs (`docs/mcp/README.{ru,en,zh}.md`) when you change the
  tool surface. RU is the source of truth; EN/ZH mirror it.
- **`README.md`, `README.en.md`, `README.zh.md` and `docs/img/` are generated** —
  never edit them by hand. Edit the source and re-run the generator:

  ```bash
  python tools/render_brand.py     # stdlib only, no install needed
  ```

  | To change | Edit |
  |---|---|
  | README prose, per language | `docs/brand/readme.{ru,en,zh}.md` |
  | Text inside a graphic | `docs/brand/content.toml` |
  | A graphic's layout | `tools/render_brand.py` |

  RU is the source of truth for both; translate from it, never between
  translations. The version and the tool list are read out of the MCP server, so
  never type either by hand — a new tool appears in every language automatically,
  and a tool whose name fits no group in `TOOL_GROUPS` fails the render on purpose.
  All sample data is synthetic. CI regenerates on `main` and fails a PR whose
  committed output is stale.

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

## Releases

Both packages version in lockstep. To cut a release, bump **both** `__version__`
to the same value, then tag:

```bash
# 1. bump both to the same version:
#    sber_unofficial/__init__.py           -> __version__ = "0.7.0"
#    mcp/sber_unofficial_mcp/__init__.py   -> __version__ = "0.7.0"
git commit -am "Release v0.7.0"
# 2. tag and push — GitHub Actions does the rest
git tag v0.7.0
git push origin main v0.7.0
```

The `Release` workflow verifies the tag matches both versions, runs the tests,
builds **both** distributions (`sber-unofficial-sdk` + `sber-unofficial-mcp`),
attaches them to a GitHub Release, and publishes both to PyPI via OIDC Trusted
Publishing. You can also trigger it manually from the Actions tab with a tag input.
