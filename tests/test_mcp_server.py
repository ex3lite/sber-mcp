"""Security-critical tests for the MCP server (no mcp package needed)."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
from decimal import Decimal

import pytest

import sber_unofficial_mcp.server as srv
from sber_unofficial.errors import (
    ApiRejected,
    MutationUncertain,
    PinAuthError,
    PinOtpRequired,
    TransportError,
)
from sber_unofficial.models import ParseError

SECRETS = ["hunter2pass", "313370login", "654321otp", "12345pin", "ZXCVcaptcha"]
LUHN_PAN = "4111 1111 1111 1111"  # a valid test PAN that _text must redact


def _home(tmp_path):
    home = tmp_path / "sber-mcp"
    home.mkdir()
    os.chmod(home, 0o700)
    return home


def _registry(tmp_path, monkeypatch):
    monkeypatch.setattr(srv, "_REG", None)
    monkeypatch.setenv("SBER_MCP_HOME", str(_home(tmp_path)))
    return srv._registry()


# ── map_error is always secret-free and always routable ──────────────────────


def test_map_error_never_leaks_and_always_routes():
    cases = [
        PinOtpRequired(lifetime=300, remaining_attempts=2),
        PinAuthError("PIN отклонён", code="wrong_pin", remaining_attempts=2),
        PinAuthError("заблокирован", code="pin_blocked"),
        ApiRejected("rejected", code="C1", title=f"Карта {LUHN_PAN} отклонена", text="see details"),
        ParseError("неверная денежная сумма: '31337'"),  # message interpolates a value
        MutationUncertain("sent, unknown"),
        TransportError("net down"),
    ]
    valid_actions = {
        srv.NA_CONTINUE, srv.NA_SUBMIT, srv.NA_RETRY_OTP, srv.NA_REAUTH_PIN, srv.NA_REENROLL,
        srv.NA_RESTART, srv.NA_FIX_SECRET, srv.NA_FIX_ARGS, srv.NA_WAIT, srv.NA_APPROVAL,
        srv.NA_ABORT, srv.NA_UNKNOWN,
    }
    for exc in cases:
        env = srv.map_error(exc)
        blob = json.dumps(env, ensure_ascii=False)
        assert env["next_action"] in valid_actions
        assert env["message"] == srv.MESSAGES[env["code"]]      # static table, never str(exc)
        assert "31337" not in blob                              # ParseError value never echoed
        assert LUHN_PAN not in blob and "4111 1111 1111" not in blob  # PAN redacted in ApiRejected
    # MutationUncertain is always the never-retry contract
    assert srv.map_error(MutationUncertain("x"))["next_action"] == srv.NA_UNKNOWN


def test_parse_error_maps_to_static_message():
    env = srv.map_error(ParseError("неверная денежная сумма: 'secret-value'"))
    assert env["code"] == "parse_error"
    assert "secret-value" not in json.dumps(env)


# ── the guard turns any raise into an envelope, never str(exc) ────────────────


def test_guard_never_raises_and_hides_exception_text():
    async def boom(*_a, **_k):
        raise RuntimeError("SECRET-boom-detail")

    guarded = srv._guard(boom)
    env = asyncio.run(guarded())
    assert env["status"] == "error"
    assert "SECRET-boom-detail" not in json.dumps(env)


def test_guard_reraises_cancellation():
    async def cancel(*_a, **_k):
        raise asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(srv._guard(cancel)())


# ── secret inbox: single-use, wipe-before-return, inode pin ──────────────────


def test_inbox_is_empty_then_single_use_then_consumed(tmp_path, monkeypatch):
    reg = _registry(tmp_path, monkeypatch)
    st = reg._new_state("default", "cold", "awaiting_otp")
    path = reg.arm_inbox(st, ["otp"])
    assert path.exists() and (path.stat().st_mode & 0o777) == 0o600

    assert reg.read_inbox(st) is None                       # empty sentinel, kept for the human

    path.write_text("654321otp\n", encoding="utf-8")        # truncate-in-place preserves inode
    lines = reg.read_inbox(st)
    assert lines == ["654321otp"]
    assert not path.exists()                                # wiped before use
    with pytest.raises(ValueError):
        reg.read_inbox(st)                                  # consumed → second read refused


def test_inbox_rejects_inode_replacement(tmp_path, monkeypatch):
    reg = _registry(tmp_path, monkeypatch)
    st = reg._new_state("default", "cold", "awaiting_otp")
    path = reg.arm_inbox(st, ["otp"])
    # vim/sed -i style: unlink + recreate → new inode (and often 0644). Reader must refuse.
    path.unlink()
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    os.write(fd, b"999999\n")
    os.close(fd)
    with pytest.raises(srv._InboxReplaced):
        reg.read_inbox(st)


# ── config presence/permission checks via the SDK's private loader ───────────


def test_config_reports_insecure_permissions(tmp_path, monkeypatch):
    home = _home(tmp_path)
    monkeypatch.setattr(srv, "_REG", None)
    monkeypatch.setenv("SBER_MCP_HOME", str(home))
    monkeypatch.delenv("SBER_LOGIN", raising=False)
    monkeypatch.delenv("SBER_PASSWORD", raising=False)
    cred = home / "credentials.json"
    cred.write_text(json.dumps({"login": "313370login", "password": "hunter2pass",
                                "deviceprint": "dp"}), encoding="utf-8")
    os.chmod(cred, 0o644)                                    # world-readable → insecure
    status = srv.Config(profile="default", home=home).artifact_status()
    assert status["login"] == "insecure_permissions"
    # Fix perms → configured, and the values are NEVER in the status dict
    os.chmod(cred, 0o600)
    status = srv.Config(profile="default", home=home).artifact_status()
    assert status["login"] == "configured" and status["password"] == "configured"
    assert "hunter2pass" not in json.dumps(status)
    assert "313370login" not in json.dumps(status)


# ── transfer confirm: token burn, acknowledgement gate, zero double-send ──────


class _FakeAmount:
    def __init__(self, amount, currency):
        self.amount, self.currency = amount, currency


class _FakeResult:
    document_id = "doc-fixture"


class _FakeTransfers:
    def __init__(self):
        self.confirm_calls = 0

    async def confirm(self, prepared):
        self.confirm_calls += 1
        return _FakeResult()


class _FakeClient:
    def __init__(self):
        self.transfers = _FakeTransfers()
        self.bundle = type("B", (), {"antifraud_deviceprint": "af",
                                     "redacted": lambda self: {"redacted": True}})()


def _prepared_session(reg):
    st = reg._new_state("default", "cold", "authenticated")
    st.client = _FakeClient()
    token = "cnf_" + "a" * 32
    rec = srv.PreparedRecord(
        token=token, prepared=object(), review={"amount": "100.00 RUB"},
        destination_id="account:987", amount_text="100.00 RUB",
        audit_id="aud_x", expires_at=srv._now() + srv.timedelta(minutes=5))
    rec.prepared = type("P", (), {"amount": _FakeAmount(Decimal("100.00"), "RUB")})()
    st.prepared[token] = rec
    return st, token


def test_transfer_confirm_burns_token_and_never_double_sends(tmp_path, monkeypatch):
    reg = _registry(tmp_path, monkeypatch)
    st, token = _prepared_session(reg)
    async def scenario():
        first = await srv.sber_transfer_confirm(
            token, acknowledged_amount="100.00 RUB",
            acknowledged_destination_id="account:987", session_id=st.session_id)
        assert first["status"] == "ok" and first["data"]["document_id"] == "doc-fixture"
        assert st.client.transfers.confirm_calls == 1
        # A second confirm with the SAME token must make ZERO further network calls.
        second = await srv.sber_transfer_confirm(
            token, acknowledged_amount="100.00 RUB",
            acknowledged_destination_id="account:987", session_id=st.session_id)
        assert second["code"] == "transfer_already_attempted"
        assert st.client.transfers.confirm_calls == 1
    asyncio.run(scenario())


def test_transfer_confirm_rejects_acknowledgement_mismatch_without_network(tmp_path, monkeypatch):
    reg = _registry(tmp_path, monkeypatch)
    st, token = _prepared_session(reg)
    async def scenario():
        env = await srv.sber_transfer_confirm(
            token, acknowledged_amount="5000.00 RUB",   # wrong
            acknowledged_destination_id="account:987", session_id=st.session_id)
        assert env["code"] == "acknowledgement_mismatch"
        assert st.client.transfers.confirm_calls == 0
    asyncio.run(scenario())


def test_uncertain_transfer_latches_session_and_blocks_further_transfers(tmp_path, monkeypatch):
    reg = _registry(tmp_path, monkeypatch)
    st, token = _prepared_session(reg)

    async def uncertain(_prepared):
        st.client.transfers.confirm_calls += 1
        raise MutationUncertain("sent, unknown")

    st.client.transfers.confirm = uncertain

    async def scenario():
        env = await srv.sber_transfer_confirm(
            token, acknowledged_amount="100.00 RUB",
            acknowledged_destination_id="account:987", session_id=st.session_id)
        assert env["code"] == "mutation_uncertain"
        assert env["next_action"] == srv.NA_UNKNOWN
        assert st.unresolved_audit is not None
        # transfer_start is now blocked until resolve_uncertain
        blocked = await srv.sber_transfer_start(st.session_id)
        assert blocked["code"] == "unresolved_uncertain_transfer"
        resolved = await srv.sber_transfer_resolve_uncertain(st.unresolved_audit, found=True, session_id=st.session_id)
        assert resolved["data"]["transfers_unblocked"] is True
        assert st.unresolved_audit is None
    asyncio.run(scenario())


def test_data_tools_resolve_active_session_without_session_id(tmp_path, monkeypatch):
    reg = _registry(tmp_path, monkeypatch)
    st, _ = _prepared_session(reg)
    assert reg.resolve() is st                       # the agent carries no handle
    assert reg.resolve(st.session_id) is st          # explicit id still honoured
    env = asyncio.run(srv.sber_session_info())       # tool called with NO session_id
    assert env["status"] == "ok" and env["session_id"] == st.session_id


def test_resolve_is_ambiguous_only_without_a_default_profile(tmp_path, monkeypatch):
    reg = _registry(tmp_path, monkeypatch)
    st, _ = _prepared_session(reg)                   # profile "default"
    other = reg._new_state("second", "cold", "authenticated")
    other.client = _FakeClient()
    assert reg.resolve() is st                        # "default" wins over the crowd
    reg.by_profile.pop("default")                     # now two peers, no default
    try:
        reg.resolve()
        raise AssertionError("expected _Ambiguous")
    except srv._Ambiguous as exc:
        assert len(exc.session_ids) == 2
    env = asyncio.run(srv._guard(srv.sber_session_info)())
    assert env["code"] == "session_ambiguous" and env["next_action"] == srv.NA_FIX_ARGS


# ── no secret-named field in any tool schema (only when mcp is importable) ────


def test_demo_serves_a_synthetic_portfolio_with_no_login_and_no_network(tmp_path, monkeypatch):
    monkeypatch.setenv("SBER_MCP_DEMO", "1")
    _registry(tmp_path, monkeypatch)                      # seeds the demo session

    env = asyncio.run(srv.sber_products())                # no auth step, no session_id
    assert env["status"] == "ok" and env["data"]["writes_allowed"] is False
    cards = env["data"]["cards"]
    assert [c["last4"] for c in cards] == ["4821", "1907"]
    assert cards[0]["balance"]["amount"] == "84213.55"
    assert env["data"]["accounts"][0]["card_ids"] == ["demo-card-1", "demo-card-2"]

    ops = asyncio.run(srv.sber_operations(limit=3))["data"]["operations"]
    assert len(ops) == 3 and ops[0]["merchant"] == "Пятёрочка"

    status = asyncio.run(srv.sber_setup_status())["data"]
    assert status["mode"] == "demo" and status["state_dir"] is None


def _tool_names(monkeypatch, **env) -> set[str]:
    for key in ("SBER_MCP_ALLOW_WRITES", "SBER_MCP_DEMO"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return {t.name for t in asyncio.run(srv._build_server().list_tools())}


@pytest.mark.skipif(importlib.util.find_spec("mcp") is None, reason="mcp not installed")
def test_no_secret_named_field_in_any_tool_schema(monkeypatch):
    monkeypatch.setenv("SBER_MCP_ALLOW_WRITES", "1")
    server = srv._build_server()
    tools = asyncio.run(server.list_tools())
    banned = {"login", "password", "pin", "otp", "code", "deviceprint", "cookie",
              "token", "secret", "captcha_code", "new_pin", "ufs_session", "ufs_token"}
    for t in tools:
        props = set((t.input_schema or {}).get("properties", {}))
        assert not (props & banned), f"{t.name} exposes secret field {props & banned}"
    assert len(tools) == 14


@pytest.mark.skipif(importlib.util.find_spec("mcp") is None, reason="mcp not installed")
def test_writes_are_absent_from_the_schema_until_opted_in(monkeypatch):
    """Read-only is the default, and it holds by non-registration, not by a check."""
    default = _tool_names(monkeypatch)
    assert not (default & srv._WRITE_TOOLS), "a write tool is exposed by default"
    assert "sber_products" in default and "sber_operations" in default

    opted_in = _tool_names(monkeypatch, SBER_MCP_ALLOW_WRITES="1")
    assert srv._WRITE_TOOLS <= opted_in, "--allow-writes did not restore the write tools"
    assert opted_in - default == set(srv._WRITE_TOOLS)


@pytest.mark.skipif(importlib.util.find_spec("mcp") is None, reason="mcp not installed")
def test_demo_exposes_reads_only_and_never_writes_even_if_asked(monkeypatch):
    demo = _tool_names(monkeypatch, SBER_MCP_DEMO="1")
    assert not (demo & srv._WRITE_TOOLS) and not (demo & srv._AUTH_TOOLS)

    # Demo wins over the write opt-in: there is nothing real to write to.
    both = _tool_names(monkeypatch, SBER_MCP_DEMO="1", SBER_MCP_ALLOW_WRITES="1")
    assert not (both & srv._WRITE_TOOLS)
