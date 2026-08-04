# sber-unofficial-mcp

MCP server that exposes the unofficial SberBank Online SDK to AI agents (Claude,
Codex, Cursor): browserless auth, product/operation reads, and self-transfers gated
by explicit human approval. **Secrets never cross the agent boundary**; integration
is direct **client ↔ SberBank**, with no third-party services.

```bash
pip install sber-unofficial-mcp     # pulls in sber-unofficial-sdk
sber-unofficial-mcp login           # one-time interactive login
```

Then connect the `sber-unofficial-mcp` command to your agent. The core SDK is a
separate package, [`sber-unofficial-sdk`](https://pypi.org/project/sber-unofficial-sdk/),
usable on its own.

Full documentation: https://github.com/ex3lite/sber-mcp
