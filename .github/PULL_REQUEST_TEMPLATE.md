<!-- Thanks for contributing. Keep the diff focused. -->

## What & why

<!-- One or two sentences. Link an issue if there is one. -->

## Checklist

- [ ] `uv run pytest` passes
- [ ] `uv run ruff check .` is clean
- [ ] Added/updated a test for any non-trivial logic
- [ ] Updated the trilingual docs (`docs/mcp/README.{ru,en,zh}.md`) if the tool surface changed
- [ ] **No real data** in the diff — no credentials, cookies, deviceprint, session files, HAR, balances, or account/card numbers (synthetic values only)
- [ ] Secrets still never cross the MCP tool boundary
