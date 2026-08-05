"""MCP server exposing the unofficial SberBank Online SDK to an agent.

Security model (see docs/mcp/*): a secret is NEVER a tool argument or a tool
result. Long-lived secrets (login, password, deviceprint) are read by the server
from a 0600 config file/env. Transient secrets (SMS code, PIN, captcha code) are
supplied by the human through a "secret inbox" file the server creates empty; the
agent calls a continue-tool with no secret argument, and the server reads, unlinks
and wipes the value. Every tool returns one envelope; no tool raises to MCP.

Run: ``sber-unofficial-mcp`` (installs with ``pip install sber-unofficial-mcp``).
"""

from __future__ import annotations

import asyncio
import functools
import hmac
import json
import os
import re
import secrets
import stat
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Awaitable, Callable, cast

from sber_unofficial.client import AsyncSberClient
from sber_unofficial.deviceprint import generate_antifraud_deviceprint, generate_deviceprint
from sber_unofficial.errors import (
    ApiError,
    ApiRejected,
    AuthenticationExpired,
    InsecureSessionFile,
    MissingSession,
    MutationUncertain,
    PinAuthError,
    PinCaptchaRequired,
    PinOtpRequired,
    SberError,
    TransportError,
)
from sber_unofficial.models import ParseError, _text
from sber_unofficial.pin import AsyncPinAuth, AsyncPrimaryAuth
from sber_unofficial.session import (
    SberCredentials,
    SessionBundle,
    _read_session_file,
    _validate_private_source,
)

# ── constants ────────────────────────────────────────────────────────────────

SESSION_ID = re.compile(r"^s_[A-Za-z0-9_-]{16,64}$")
PROFILE = re.compile(r"^[a-z0-9_-]{1,32}$")
CARD_ID = re.compile(r"^[0-9]{1,16}$")
CARD_NAME = re.compile(r"^[A-Za-zА-Яа-яЁё0-9 ,.\-]{1,56}$")
AMOUNT = re.compile(r"^\d{1,15}(\.\d{1,2})?$")
TRANSFER_RES = re.compile(r"^(transactionAccount|card|account):[A-Za-z0-9_-]{1,128}$")
OP_RESOURCE = re.compile(r"^(card|ct-account|account):[A-Za-z0-9_-]{1,128}$")
DRAFT_ID = re.compile(r"^dft_[0-9a-f]{32}$")
CONF_TOKEN = re.compile(r"^cnf_[0-9a-f]{32}$")

MAX_SESSIONS = 4
MAX_OPS = 200
PENDING_TTL = timedelta(minutes=15)
AUTH_IDLE_TTL = timedelta(minutes=30)

# device fingerprints written once by `sber-unofficial-mcp login` and reused by the server
DEVICEPRINT_FILE = "deviceprint.txt"
ANTIFRAUD_FILE = "antifraud-deviceprint.txt"

# next_action — closed set of 12
NA_CONTINUE = "CONTINUE"
NA_SUBMIT = "SUBMIT_SECRET"
NA_RETRY_OTP = "RETRY_OTP"
NA_REAUTH_PIN = "REAUTH_PIN"
NA_REENROLL = "REENROLL"
NA_RESTART = "RESTART_AUTH"
NA_FIX_SECRET = "FIX_SECRET_FILE"
NA_FIX_ARGS = "FIX_ARGUMENTS"
NA_WAIT = "WAIT_AND_RETRY"
NA_APPROVAL = "HUMAN_APPROVAL_REQUIRED"
NA_ABORT = "ABORT"
NA_UNKNOWN = "RESULT_UNKNOWN_DO_NOT_RETRY"

# static, English, secret-free messages keyed by code. NEVER str(exc).
MESSAGES = {
    "otp_required": "Sber requires an SMS one-time code. A human must write it to the delivery file.",
    "captcha_required": "Sber requires a captcha. A human must view the image and write the code to the delivery file.",
    "captcha_rejected": "The captcha code was rejected. A human must solve it again.",
    "pin_required": "A remembered-browser PIN is required. A human must write it to the delivery file.",
    "pin_creation_required": "Sber wants a new PIN to be created. A human must write it twice to the delivery file.",
    "pin_rejected": "The PIN was rejected by Sber.",
    "pin_blocked": "PIN login is blocked; the remembered browser must be re-enrolled.",
    "pin_unavailable": "PIN login is unavailable; re-enrol with login and password.",
    "otp_rejected": "The SMS code was rejected.",
    "otp_expired": "The SMS code expired; request a new one.",
    "otp_resend_too_early": "A new SMS code was requested too soon; wait and retry.",
    "attempts_exhausted": "The attempt limit was reached; the flow cannot continue.",
    "bank_temporarily_unavailable": "Sber is temporarily unavailable.",
    "user_blocked": "The user or channel is blocked by the bank; contact the bank.",
    "auth_process_reset": "The authentication process was reset by the bank; start again.",
    "auth_state_invalid": "The authentication object is in an unexpected state; start again.",
    "auth_protocol_unexpected": "Sber returned an unexpected authentication response; start again.",
    "auth_bootstrap_failed": "The authentication bootstrap failed; retry shortly.",
    "unsafe_server_response": "A security guard rejected a server-supplied URL; do not retry.",
    "captcha_unavailable": "The captcha could not be fetched; start again.",
    "pin_key_invalid": "Sber sent an invalid PIN public key; start again.",
    "webauthn_required": "Sber requires an unsupported mandatory WebAuthn step.",
    "browser_not_remembered": "This browser is not remembered for PIN login; re-enrol.",
    "browser_already_remembered": "This browser is already remembered; use PIN re-auth.",
    "auth_page_unrecognised": "The login page was not recognised; start again.",
    "pin_auth_failed": "PIN authentication failed; start again.",
    "secret_file_insecure": "A secret file has unsafe permissions or owner.",
    "session_file_invalid": "The saved session/profile file is missing or malformed.",
    "session_stale": "The stored session cookies are stale; PIN re-auth is needed.",
    "deviceprint_missing": "The deviceprint is not configured.",
    "antifraud_deviceprint_missing": "The antifraud deviceprint is not configured; mutations are unavailable.",
    "session_expired": "The Sber session expired; re-authenticate.",
    "session_not_found": "No such session; start authentication again.",
    "secret_not_configured": "A required secret is not configured.",
    "api_rejected": "Sber rejected the request.",
    "api_unexpected": "Sber returned an unexpected response.",
    "page_limit": "The pagination guard was reached; narrow the date range.",
    "parse_error": "A Sber response could not be parsed.",
    "transport_failed": "The HTTP request to Sber failed.",
    "mutation_uncertain": "The write was sent to Sber. Its outcome is unknown. Do not repeat it.",
    "transfer_already_attempted": "This transfer was already attempted; its outcome stands.",
    "unresolved_uncertain_transfer": "This session has an unresolved uncertain transfer; resolve it first.",
    "invalid_arguments": "The supplied arguments are invalid.",
    "invalid_secret_value": "The value written to the delivery file has the wrong shape.",
    "session_closed": "The session transport is already closed; start again.",
    "local_io_failed": "A local file operation failed.",
    "session_busy": "Another call is already in flight for this session.",
    "too_many_sessions": "The session limit was reached; close a session first.",
    "inbox_empty": "The delivery file is still empty; the human has not written the value yet.",
    "inbox_replaced": "The delivery file was replaced unsafely; a fresh one was armed.",
    "unknown_confirmation_token": "The confirmation token is unknown or belongs to another session.",
    "confirmation_token_expired": "The confirmation token expired; start a new transfer.",
    "acknowledgement_mismatch": "The acknowledged amount/destination does not match the prepared transfer.",
    "draft_already_prepared": "This draft was already prepared; start a new transfer.",
    "transfer_approval_required": "A transfer is priced and awaiting explicit human approval.",
    "challenge_timeout": "The pending authentication challenge timed out.",
    "internal_error": "An unexpected internal error occurred.",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat()


# ── envelope builders ────────────────────────────────────────────────────────


def _envelope(status: str, code: str, next_action: str, *, retryable: bool = False,
              details: dict | None = None, session_id: str | None = None,
              state: str | None = None, data: dict | None = None) -> dict:
    env: dict[str, Any] = {
        "status": status,
        "code": code,
        "message": MESSAGES.get(code, MESSAGES["internal_error"]),
        "retryable": retryable,
        "next_action": next_action,
        "details": details or {},
    }
    if session_id is not None:
        env["session_id"] = session_id
    if state is not None:
        env["state"] = state
    if data is not None:
        env["data"] = data
    return env


def ok(data: dict, *, code: str = "ok", session_id: str | None = None, state: str | None = None) -> dict:
    env = _envelope("ok", code, NA_CONTINUE, data=data, session_id=session_id, state=state)
    env["message"] = "Success."
    return env


def err(code: str, next_action: str, *, retryable: bool = False, details: dict | None = None,
        session_id: str | None = None, state: str | None = None) -> dict:
    return _envelope("error", code, next_action, retryable=retryable, details=details,
                     session_id=session_id, state=state)


def challenge(code: str, *, details: dict, session_id: str, state: str,
              next_action: str = NA_SUBMIT) -> dict:
    return _envelope("challenge", code, next_action, details=details,
                     session_id=session_id, state=state)


# ── secret-free serialisation of SDK models ──────────────────────────────────


def _money(m) -> dict | None:
    if m is None:
        return None
    return {"amount": format(m.amount, "f"), "currency": m.currency}


def _resource(r) -> dict | None:
    if r is None:
        return None
    return {"type": r.type, "id": r.id}


def _account_out(a) -> dict:
    return {
        "id": a.id, "kind": a.kind, "name": a.name, "last4": a.last4,
        "state": a.state, "hidden": a.hidden, "arrested": a.arrested,
        "balance": _money(a.balance),
        "operation_resource": a.operation_resource,
        "transfer_resource": a.transfer_resource,
        "card_ids": [c.id for c in a.cards],
    }


def _card_out(c) -> dict:
    return {
        "id": c.id, "name": c.name, "last4": c.last4, "type": c.type,
        "state": c.state, "hidden": c.hidden, "arrested": c.arrested,
        "is_main": c.is_main, "balance": _money(c.balance),
        "balance_source": c.balance_source, "account_id": c.account_id,
        "account_balance": _money(c.account_balance),
        "operation_resource": c.operation_resource,
        "transfer_resource": c.transfer_resource,
    }


def _operation_out(o) -> dict:
    return {
        "id": o.id, "date": o.date, "form": o.form, "type": o.type,
        "state": o.state, "state_name": o.state_name, "merchant": o.merchant,
        "description": o.description, "amount": _money(o.amount),
        "billing_amount": _money(o.billing_amount),
        "commission": _money(o.commission),
        "from_resource": _resource(o.from_resource),
        "to_resource": _resource(o.to_resource),
        "is_financial": o.is_financial, "is_hidden": o.is_hidden,
        "balance_after": _money(o.balance_after),
    }


def _transfer_res_out(r) -> dict:
    return {"resource_id": r.id, "kind": r.kind, "name": r.name, "currency": r.currency}


def _safe_text(value: Any, limit: int = 200) -> str | None:
    """Redact an embedded PAN and bound length before a server string enters output."""
    if not isinstance(value, str) or not value:
        return None
    return _text(value)[:limit]


# ── error mapper (secret-free; order per contract §3.6) ──────────────────────


def map_error(exc: BaseException) -> dict:
    if isinstance(exc, PinOtpRequired):
        # A challenge, not an error; represented identically whether raised or returned.
        return _envelope("challenge", "otp_required", NA_SUBMIT, details={
            "expects": ["otp"],
            "expires_in_seconds": exc.lifetime,
            "remaining_attempts": exc.remaining_attempts,
            "resend_available": True,
        })
    if isinstance(exc, PinCaptchaRequired):
        rejected = exc.code == "invalid_captcha"
        return _envelope("challenge", "captcha_rejected" if rejected else "captcha_required",
                         NA_SUBMIT, details={"expects": ["captcha_code"], "sdk_code": exc.code})
    if isinstance(exc, PinAuthError):
        return _map_pin_auth_error(exc)
    if isinstance(exc, ApiRejected):
        return err("api_rejected", NA_ABORT, details={
            "sdk_code": _safe_text(exc.code, 128), "title": _safe_text(exc.title),
            "text": _safe_text(exc.text), "uuid": _safe_text(exc.uuid, 256),
            "system": _safe_text(exc.system, 256),
        })
    if isinstance(exc, ParseError):
        return err("parse_error", NA_ABORT)  # message interpolates the value — never echo
    if isinstance(exc, ApiError):
        return err("api_unexpected", NA_ABORT)
    if isinstance(exc, MutationUncertain):
        return err("mutation_uncertain", NA_UNKNOWN, details={"phase": "sent_result_unknown"})
    if isinstance(exc, AuthenticationExpired):
        return err("session_expired", NA_REAUTH_PIN)
    if isinstance(exc, InsecureSessionFile):
        return err("secret_file_insecure", NA_FIX_SECRET,
                   details={"fix": "chmod 600 <path>; must be a regular file you own"})
    if isinstance(exc, MissingSession):
        return err("session_file_invalid", NA_FIX_SECRET)
    if isinstance(exc, TransportError):
        return err("transport_failed", NA_WAIT, retryable=True, details={"retry_after_seconds": 5})
    if isinstance(exc, SberError):
        return err("auth_protocol_unexpected", NA_RESTART)
    if isinstance(exc, (ValueError, TypeError)):
        return err("invalid_arguments", NA_FIX_ARGS)
    if isinstance(exc, OSError):
        return err("local_io_failed", NA_FIX_SECRET,
                   details={"errno_name": os.strerror(exc.errno) if exc.errno is not None else None})
    return err("internal_error", NA_ABORT, details={"exception_type": type(exc).__name__})


_PIN_CODE_MAP = {
    "pin_blocked": ("pin_blocked", NA_REENROLL),
    "pin_disabled": ("pin_unavailable", NA_REENROLL),
    "pin_unavailable": ("pin_unavailable", NA_REENROLL),
    "expired_code": ("otp_expired", NA_RETRY_OTP),
    "attempts_limit_reached": ("attempts_exhausted", NA_ABORT),
    "user_is_blocked": ("user_blocked", NA_ABORT),
    "user_channel_blocked": ("user_blocked", NA_ABORT),
    "webauthn_required": ("webauthn_required", NA_ABORT),
    "invalid_pin_public_key": ("pin_key_invalid", NA_RESTART),
}
_PIN_WAIT = {"too_early": 30, "temporarily_unavailable": 60}
_PIN_RESET = {"invalid_request", "service_unavailable"}
_PIN_STATE = {
    "otp_not_pending", "otp_already_pending", "config_not_loaded", "pin_create_not_ready",
    "redirect_loop", "missing_redirect", "invalid_redirect", "redirect_failed",
}
_PIN_UNSAFE = {"unsafe_endpoint", "unsafe_redirect", "unsafe_captcha_url"}
_PIN_BOOTSTRAP = {
    "bootstrap_failed", "ufs_bootstrap_failed", "ufs_ready_failed",
    "missing_ufs_host", "missing_ufs_api_host", "missing_ufs_session",
}


def _map_pin_auth_error(exc: PinAuthError) -> dict:
    code = exc.code or "unknown_pin_error"
    remaining = exc.remaining_attempts
    if code == "wrong_pin":
        nxt = NA_SUBMIT if (remaining or 0) > 1 else NA_FIX_SECRET
        return err("pin_rejected", nxt, details={"remaining_attempts": remaining})
    if code == "wrong_code":
        nxt = NA_SUBMIT if remaining != 0 else NA_ABORT
        return err("otp_rejected", nxt, details={"remaining_attempts": remaining})
    if code in _PIN_CODE_MAP:
        mcode, nxt = _PIN_CODE_MAP[code]
        return err(mcode, nxt, details={"remaining_attempts": remaining})
    if code in _PIN_WAIT:
        mcode = "otp_resend_too_early" if code == "too_early" else "bank_temporarily_unavailable"
        return err(mcode, NA_WAIT, retryable=True, details={"retry_after_seconds": _PIN_WAIT[code]})
    if code in _PIN_RESET:
        return err("auth_process_reset", NA_RESTART)
    if code in _PIN_STATE:
        return err("auth_state_invalid", NA_RESTART)
    if code in _PIN_UNSAFE:
        return err("unsafe_server_response", NA_ABORT)
    if code in _PIN_BOOTSTRAP:
        return err("auth_bootstrap_failed", NA_WAIT, retryable=True, details={"retry_after_seconds": 30})
    return err("pin_auth_failed", NA_RESTART, details={"sdk_code": _safe_text(code, 64)})


# ── configuration & secret files ─────────────────────────────────────────────


def _home() -> Path:
    return Path(os.environ.get("SBER_MCP_HOME", str(Path.home() / ".config" / "sber-mcp")))


def _require_private_dir(path: Path) -> None:
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode):
        raise InsecureSessionFile(f"{path} must be a directory")
    getuid = getattr(os, "getuid", None)
    if getuid is not None and info.st_uid != getuid():
        raise InsecureSessionFile(f"{path} must be owned by you")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise InsecureSessionFile(f"{path} must not be group/other accessible (chmod 700)")


def _read_secret_file(path: Path) -> str:
    raw = _read_session_file(path, require_private=True)
    return raw.decode("utf-8").rstrip("\r\n")


@dataclass
class Config:
    """Long-lived secrets, loaded per call, never cached on a live object."""

    profile: str
    home: Path

    def _cred_path(self) -> Path:
        env = os.environ.get("SBER_MCP_CREDENTIALS")
        if env:
            return Path(env)
        specific = self.home / f"credentials-{self.profile}.json"
        return specific if specific.exists() else self.home / "credentials.json"

    def _cred_json(self) -> dict:
        raw = _read_session_file(self._cred_path(), require_private=True)
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise MissingSession("credentials.json must be a JSON object")
        return payload

    def login_password(self) -> tuple[str, str]:
        login = os.environ.get("SBER_LOGIN")
        password = os.environ.get("SBER_PASSWORD")
        if login and password:
            return login, password
        data = self._cred_json()
        login, password = data.get("login"), data.get("password")
        if not isinstance(login, str) or not login or not isinstance(password, str) or not password:
            raise MissingSession("login/password not configured")
        return login, password

    def deviceprint(self) -> str:
        env = os.environ.get("SBER_DEVICEPRINT_FILE")
        if env:
            return _read_secret_file(Path(env))
        state_file = self.home / DEVICEPRINT_FILE
        if state_file.exists():                       # written by `sber-unofficial-mcp login`
            return _read_secret_file(state_file)
        data = self._cred_json()
        if data.get("deviceprint_file"):
            return _read_secret_file(Path(data["deviceprint_file"]))
        value = data.get("deviceprint")
        if not isinstance(value, str) or not value:
            raise MissingSession("deviceprint not configured")
        return value

    def antifraud(self) -> str | None:
        env = os.environ.get("SBER_ANTIFRAUD_DEVICEPRINT_FILE")
        if env:
            return _read_secret_file(Path(env))
        state_file = self.home / ANTIFRAUD_FILE
        if state_file.exists():
            return _read_secret_file(state_file)
        try:
            data = self._cred_json()
        except (MissingSession, InsecureSessionFile, OSError, ValueError):
            return None
        if data.get("antifraud_deviceprint_file"):
            return _read_secret_file(Path(data["antifraud_deviceprint_file"]))
        value = data.get("antifraud_deviceprint")
        return value if isinstance(value, str) and value else None

    def cookies_export(self) -> Path | None:
        data = self._cred_json()
        p = data.get("cookies_export_file")
        return Path(p) if isinstance(p, str) and p else None

    def ufs_credentials(self) -> SberCredentials | None:
        env_s, env_t = os.environ.get("SBER_UFS_SESSION"), os.environ.get("SBER_UFS_TOKEN")
        if env_s and env_t:
            return SberCredentials(ufs_session=env_s, ufs_token=env_t)
        try:
            data = self._cred_json()
        except (MissingSession, InsecureSessionFile, OSError, ValueError):
            return None
        s, t = data.get("ufs_session"), data.get("ufs_token")
        if isinstance(s, str) and s and isinstance(t, str) and t:
            return SberCredentials(ufs_session=s, ufs_token=t)
        return None

    def artifact_status(self) -> dict:
        def state(getter) -> str:
            try:
                return "configured" if getter() else "missing"
            except InsecureSessionFile:
                return "insecure_permissions"
            except (MissingSession, OSError, ValueError):
                return "missing"
        return {
            "login": state(lambda: self.login_password()[0]),
            "password": state(lambda: self.login_password()[1]),
            "deviceprint": state(self.deviceprint),
            "antifraud_deviceprint": "configured" if self.antifraud() else "missing",
            "ufs_credentials": "configured" if self.ufs_credentials() else "missing",
        }


# ── session registry ─────────────────────────────────────────────────────────


@dataclass
class PreparedRecord:
    token: str
    prepared: Any
    review: dict
    destination_id: str
    amount_text: str
    audit_id: str
    expires_at: datetime
    spent: bool = False
    outcome: str = "prepared"          # prepared | in_flight | completed | uncertain | rejected
    task: asyncio.Task | None = None
    result: dict | None = None


@dataclass
class SessionState:
    session_id: str
    profile: str
    mode: str
    state: str
    auth: AsyncPrimaryAuth | AsyncPinAuth | None = None
    client: AsyncSberClient | None = None
    expects: list[str] = field(default_factory=list)
    inbox_path: Path | None = None
    inbox_inode: tuple[int, int] | None = None
    inbox_fd: int | None = None
    challenge_code: str | None = None
    challenge_expires: datetime | None = None
    captcha_artifact: Path | None = None
    captcha_challenge: Any = None       # last PinCaptchaRequired (safe URLs only), for audio re-fetch
    consumed: bool = False
    drafts: dict[str, Any] = field(default_factory=dict)
    prepared: dict[str, PreparedRecord] = field(default_factory=dict)
    unresolved_audit: str | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    created_at: datetime = field(default_factory=_now)
    last_activity: datetime = field(default_factory=_now)


class Registry:
    def __init__(self, home: Path):
        self.home = home
        self.by_profile: dict[str, SessionState] = {}
        self.by_id: dict[str, SessionState] = {}
        self._inbox_root = home / "inbox"
        self._audit = home / "audit.jsonl"

    # -- lookup --
    def get(self, session_id: str) -> SessionState:
        if not SESSION_ID.fullmatch(session_id or ""):
            raise ValueError("invalid session_id")
        state = self.by_id.get(session_id)
        if state is None:
            raise _NotFound()
        return state

    def resolve(self, session_id: str | None = None, profile: str = "default") -> SessionState:
        """The session a data/mutation tool should act on.

        An explicit ``session_id`` always wins (back-compat). Otherwise the active
        session is used: the one bound to ``profile``, or — when exactly one session
        exists — that one. The agent therefore never has to carry a session handle;
        it authenticates once and calls the data tools bare.
        """
        if session_id:
            return self.get(session_id)
        st = self.by_profile.get(profile)
        if st is not None:
            return st
        live = list(self.by_id.values())
        if len(live) == 1:
            return live[0]
        if not live:
            raise _NotFound()
        raise _Ambiguous([s.session_id for s in live])

    def _new_state(self, profile: str, mode: str, state: str) -> SessionState:
        sid = "s_" + secrets.token_urlsafe(16)
        st = SessionState(session_id=sid, profile=profile, mode=mode, state=state)
        self.by_profile[profile] = st
        self.by_id[sid] = st
        return st

    # -- inbox --
    def _close_inbox_fd(self, st: SessionState) -> None:
        if st.inbox_fd is not None:
            try:
                os.close(st.inbox_fd)
            except OSError:
                pass
            st.inbox_fd = None

    def arm_inbox(self, st: SessionState, expects: list[str]) -> Path:
        _require_private_dir(self.home)
        session_dir = self._inbox_root / st.session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(session_dir, 0o700)
        _require_private_dir(session_dir)
        self._close_inbox_fd(st)
        for existing in session_dir.iterdir():          # drop stale answers
            if existing.name.startswith("otp-"):
                existing.unlink()
        nonce = secrets.token_hex(4)
        path = session_dir / f"otp-{nonce}.txt"
        # Keep the fd open for the challenge's lifetime: os.fstat(fd).st_nlink drops
        # to 0 the moment the armed file is unlinked, so an unlink+recreate swap
        # (vim/sed -i) is detected even where the OS reuses the inode number.
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDONLY
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
        info = os.fstat(fd)
        st.inbox_inode = (info.st_dev, info.st_ino)
        st.inbox_fd = fd
        st.inbox_path, st.expects, st.consumed = path, list(expects), False
        return path

    def read_inbox(self, st: SessionState) -> list[str] | None:
        """Return the human-written lines and wipe the file, or None if still empty."""
        if st.inbox_path is None:
            raise ValueError("no open challenge")
        if st.consumed:
            raise ValueError("challenge already consumed")
        # Detect an unlink+recreate swap first — robust to inode-number reuse.
        if st.inbox_fd is not None and os.fstat(st.inbox_fd).st_nlink == 0:
            self.arm_inbox(st, st.expects)
            raise _InboxReplaced()
        raw = _read_session_file(st.inbox_path, require_private=True)
        info = st.inbox_path.lstat()
        if st.inbox_inode is not None and (info.st_dev, info.st_ino) != st.inbox_inode:
            # inode changed outright (e.g. moved onto a new device/inode) — refuse.
            self.arm_inbox(st, st.expects)
            raise _InboxReplaced()
        if not raw.strip():
            return None
        st.consumed = True                              # before use: single-shot
        os.unlink(st.inbox_path)                         # wipe before the network call
        self._close_inbox_fd(st)
        st.inbox_path = None
        lines = [ln.strip() for ln in raw.decode("utf-8").splitlines() if ln.strip()]
        return lines

    def clear_inbox(self, st: SessionState) -> None:
        self._close_inbox_fd(st)
        session_dir = self._inbox_root / st.session_id
        if session_dir.exists():
            for f in session_dir.iterdir():
                try:
                    f.unlink()
                except OSError:
                    pass
        st.inbox_path = st.inbox_inode = None

    # -- audit --
    def audit(self, operation: str, args: dict, outcome: str, document_id: str | None = None) -> str:
        audit_id = f"aud_{_iso(_now())}_{secrets.token_hex(2)}"
        record = {"audit_id": audit_id, "operation": operation, "sent_at": _iso(_now()),
                  "args": args, "outcome": outcome, "document_id": document_id}
        _require_private_dir(self.home)
        fd = os.open(self._audit, os.O_CREAT | os.O_APPEND | os.O_WRONLY
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(fd, (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return audit_id

    # -- lifecycle --
    async def close(self, st: SessionState) -> dict:
        discarded = {"challenges": 1 if st.inbox_path else 0,
                     "drafts": len(st.drafts), "prepared_transfers": len(st.prepared)}
        obj = st.client or st.auth
        if obj is not None:
            try:
                await obj.aclose()
            except Exception:
                pass
        self.clear_inbox(st)
        self.by_profile.pop(st.profile, None)
        self.by_id.pop(st.session_id, None)
        st.state = "closed"
        return discarded

    async def close_all(self) -> None:
        for st in list(self.by_id.values()):
            await self.close(st)

    async def reap_once(self) -> None:
        now = _now()
        for st in list(self.by_id.values()):
            idle = now - st.last_activity
            pending = st.state.startswith("awaiting_")
            if pending and (st.challenge_expires and now > st.challenge_expires or idle > PENDING_TTL):
                await self.close(st)
            elif st.state == "authenticated" and idle > AUTH_IDLE_TTL:
                await self.close(st)

    async def reap_forever(self) -> None:
        while True:
            await asyncio.sleep(60)
            try:
                await self.reap_once()
            except Exception:
                pass


class _NotFound(Exception):
    pass


class _Ambiguous(Exception):
    """No session_id was given and more than one active session exists."""

    def __init__(self, session_ids: list[str]):
        self.session_ids = session_ids


class _InboxReplaced(Exception):
    pass


_REG: Registry | None = None


def _registry() -> Registry:
    global _REG
    if _REG is None:
        _REG = Registry(_home())
        if _demo_mode():
            _seed_demo(_REG)
    return _REG


def _seed_demo(reg: Registry) -> None:
    """Hand the demo an already-authenticated session.

    Nothing to log in to, so the agent skips straight to reading — which is the
    only way "install it and ask about your balance" is one step rather than six.
    """
    from .demo import DemoClient
    st = reg._new_state("default", "demo", "authenticated")
    st.client = cast(Any, DemoClient())


# ── auth flow helpers ────────────────────────────────────────────────────────


def _profile_path(reg: Registry, profile: str) -> Path:
    return reg.home / "profiles" / f"{profile}.json"


async def _enter_authenticated(reg: Registry, st: SessionState, bundle: SessionBundle) -> None:
    path = _profile_path(reg, st.profile)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    bundle.save(path)
    if st.auth is not None:
        await st.auth.aclose()
        st.auth = None
    client = AsyncSberClient.from_session_file(path)
    await client.warm_up()
    st.client, st.state = client, "authenticated"
    reg.clear_inbox(st)


def _apply_login_result(st: SessionState, bundle: SessionBundle | None, config: Config) -> dict:
    """Translate an AsyncPrimaryAuth/PinAuth login/confirm result into a challenge/None marker."""
    if bundle is not None:
        return {"bundle": bundle}
    # None → server wants a new PIN (primary flow, pinInfo.publicKey)
    length = getattr(getattr(st.auth, "_config", None), "pin_length", 5)
    st.state, st.challenge_code = "awaiting_pin_setup", "pin_creation_required"
    st.challenge_expires = _now() + timedelta(minutes=15)
    return {"challenge": ("pin_creation_required",
                          {"expects": ["new_pin", "new_pin_confirm"], "pin_length": length})}


def _challenge_details_from_exc(exc: PinOtpRequired | PinCaptchaRequired) -> tuple[str, str, dict]:
    if isinstance(exc, PinOtpRequired):
        return ("awaiting_otp", "otp_required", {
            "expects": ["otp"], "expires_in_seconds": exc.lifetime,
            "remaining_attempts": exc.remaining_attempts, "resend_available": True})
    rejected = exc.code == "invalid_captcha"
    return ("awaiting_captcha", "captcha_rejected" if rejected else "captcha_required",
            {"expects": ["captcha_code"]})


def _redacted(bundle: SessionBundle) -> dict:
    return bundle.redacted()


def _capabilities(st: SessionState) -> dict:
    """What this *session* can do — a property of the profile, not of the policy.

    Deliberately not ANDed with `_allow_writes()`: the runtime guards below use
    this to explain *why* a mutation is impossible, and "no antifraud deviceprint"
    and "this server refuses writes" are different answers. The policy is reported
    alongside as `writes_allowed`.
    """
    mutations = bool(st.client and st.client.bundle.antifraud_deviceprint is not None)
    return {"read": st.state == "authenticated", "mutations": mutations}


# ── operating mode ───────────────────────────────────────────────────────────
#
# Two switches, both off by default, both resolvable from either the command
# line or the environment (an MCP client may control one but not the other).
#
#   --allow-writes   register the tools that change the account. Without it the
#                    server is strictly read-only: the write tools are never
#                    registered, so the agent cannot see them, cannot be talked
#                    into calling them, and cannot call them by mistake.
#   --demo           serve a synthetic portfolio and open no connection at all,
#                    so the server can be tried without a bank account.

_WRITE_TOOLS = frozenset({
    "sber_card_rename", "sber_transfer_start", "sber_transfer_prepare",
    "sber_transfer_confirm", "sber_transfer_resolve_uncertain",
})
# Meaningless in demo mode: the demo session is already authenticated, and these
# are the only tools that would otherwise reach for the network.
_AUTH_TOOLS = frozenset({"sber_auth_start", "sber_auth_continue", "sber_auth_resend_otp"})

_ALLOW_WRITES_FLAG = False
_DEMO_FLAG = False


def _env_on(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() not in ("", "0", "false", "no", "off")


def _demo_mode() -> bool:
    return _DEMO_FLAG or _env_on("SBER_MCP_DEMO")


def _allow_writes() -> bool:
    """Writes are opt-in — and demo mode never writes, whatever else is set."""
    if _demo_mode():
        return False
    return _ALLOW_WRITES_FLAG or _env_on("SBER_MCP_ALLOW_WRITES")


# ── the 14 tools (plain async functions; wrapped for MCP in _build_server) ────


async def sber_setup_status(profile: str | None = None) -> dict:
    reg = _registry()
    if _demo_mode():
        # Reporting the on-disk artifacts here would say "nothing configured" and
        # send the agent off to authenticate — into a bank the demo never calls.
        return ok({"mode": "demo", "state_dir": None, "profiles": [],
                   "sessions": [{"session_id": s.session_id, "profile": s.profile,
                                 "state": s.state, "capabilities": _capabilities(s)}
                                for s in reg.by_id.values()],
                   "note": "Demo mode: synthetic data, no bank contacted, "
                           "no login needed. Read tools are ready to call."})
    names = [profile] if profile else _configured_profiles(reg)
    profiles = []
    for name in names or ["default"]:
        if not PROFILE.fullmatch(name):
            continue
        cfg = Config(profile=name, home=reg.home)
        arts = cfg.artifact_status()
        arts["saved_profile"] = _file_state(_profile_path(reg, name))
        modes = []
        if arts["saved_profile"] == "present":
            modes += ["auto", "pin"]
        if arts["login"] == "configured" and arts["password"] == "configured":
            modes.append("cold")
        if arts["ufs_credentials"] == "configured":
            modes.append("credentials")
        blocking = []
        if arts["antifraud_deviceprint"] != "configured":
            blocking.append("antifraud_deviceprint missing → card rename and transfers unavailable; "
                            "capture window.bfd.getEncodedData()")
        profiles.append({"profile": name, "artifacts": arts,
                         "modes_available": sorted(set(modes)),
                         "mutations_possible": arts["antifraud_deviceprint"] == "configured",
                         "blocking": blocking})
    sessions = [{"session_id": s.session_id, "profile": s.profile, "state": s.state,
                 "capabilities": _capabilities(s), "created_at": _iso(s.created_at),
                 "last_activity": _iso(s.last_activity)} for s in reg.by_id.values()]
    return ok({"state_dir": str(reg.home), "writes_allowed": _allow_writes(),
               "profiles": profiles, "sessions": sessions})


def _file_state(path: Path) -> str:
    try:
        _validate_private_source(path, str(path))
        return "present"
    except InsecureSessionFile:
        return "insecure_permissions"
    except MissingSession:
        return "missing"


def _configured_profiles(reg: Registry) -> list[str]:
    found = set()
    prof_dir = reg.home / "profiles"
    if prof_dir.is_dir():
        for p in prof_dir.glob("*.json"):
            if PROFILE.fullmatch(p.stem):
                found.add(p.stem)
    if reg.home.is_dir():
        for c in reg.home.glob("credentials*.json"):
            stem = c.stem.replace("credentials-", "") if c.stem != "credentials" else "default"
            if PROFILE.fullmatch(stem):
                found.add(stem)
    found.update(reg.by_profile)
    return sorted(found) or ["default"]


async def sber_auth_start(mode: str = "auto", profile: str = "default") -> dict:
    reg = _registry()
    if not PROFILE.fullmatch(profile):
        return err("invalid_arguments", NA_FIX_ARGS, details={"field": "profile"})
    if mode not in ("auto", "cold", "pin", "credentials"):
        return err("invalid_arguments", NA_FIX_ARGS, details={"field": "mode"})
    existing = reg.by_profile.get(profile)
    if existing is not None and existing.state == "authenticated":
        return ok(_auth_data(existing, reused="live"), session_id=existing.session_id,
                  state="authenticated")
    if len(reg.by_id) >= MAX_SESSIONS and existing is None:
        return err("too_many_sessions", NA_ABORT,
                   details={"closable": list(reg.by_id)})
    cfg = Config(profile=profile, home=reg.home)
    if mode == "auto":
        return await _start_auto(reg, cfg, profile)
    if mode == "cold":
        return await _start_cold(reg, cfg, profile)
    if mode == "pin":
        return await _start_pin(reg, cfg, profile)
    return await _start_credentials(reg, cfg, profile)


def _auth_data(st: SessionState, *, reused: str | None = None) -> dict:
    return {"session_id": st.session_id, "profile": st.profile, "mode": st.mode,
            "reused": reused, "capabilities": _capabilities(st),
            "session": _redacted(st.client.bundle) if st.client else None}


async def _start_auto(reg: Registry, cfg: Config, profile: str) -> dict:
    path = _profile_path(reg, profile)
    if not path.exists():
        return err("session_file_invalid", NA_REENROLL,
                   details={"hint": "no saved profile; use mode=cold or mode=pin"})
    st = reg._new_state(profile, "auto", "authenticated")
    try:
        client = AsyncSberClient.from_session_file(path)
        await client.warm_up()
        st.client = client
        return ok(_auth_data(st, reused="profile"), session_id=st.session_id, state="authenticated")
    except (MissingSession, AuthenticationExpired):
        # UFS expired — the saved profile is itself the remembered-browser jar.
        st.auth = AsyncPinAuth(SessionBundle.load(path))
        st.mode, st.state, st.client = "pin", "awaiting_pin", None
        return _arm(reg, st, "pin_required", ["pin"])


async def _start_cold(reg: Registry, cfg: Config, profile: str) -> dict:
    st = reg._new_state(profile, "cold", "awaiting_otp")
    st.auth = AsyncPrimaryAuth.new(deviceprint=cfg.deviceprint(),
                                   antifraud_deviceprint=cfg.antifraud())
    login, password = cfg.login_password()
    return await _drive_primary_login(reg, st, login, password)


async def _drive_primary_login(reg: Registry, st: SessionState, login: str, password: str,
                               *, captcha_code: str | None = None) -> dict:
    assert isinstance(st.auth, AsyncPrimaryAuth)
    try:
        try:
            bundle = await st.auth.login(login, password, store_login=True,
                                         captcha_code=captcha_code)
        finally:
            login = password = ""
    except PinOtpRequired as exc:
        return _arm_from_exc(reg, st, exc)
    except PinCaptchaRequired as exc:
        return await _arm_captcha(reg, st, exc)
    return await _finish_or_pinsetup(reg, st, bundle)


async def _finish_or_pinsetup(reg: Registry, st: SessionState, bundle: SessionBundle | None) -> dict:
    if bundle is not None:
        await _enter_authenticated(reg, st, bundle)
        return ok(_auth_data(st), session_id=st.session_id, state="authenticated")
    length = getattr(getattr(st.auth, "_config", None), "pin_length", 5)
    st.state, st.challenge_code = "awaiting_pin_setup", "pin_creation_required"
    st.challenge_expires = _now() + timedelta(minutes=15)
    return _arm(reg, st, "pin_creation_required", ["new_pin", "new_pin_confirm"],
                extra={"pin_length": length})


async def _start_pin(reg: Registry, cfg: Config, profile: str) -> dict:
    cookies = cfg.cookies_export()
    if cookies is None:
        return err("session_file_invalid", NA_REENROLL,
                   details={"hint": "mode=pin needs cookies_export_file for first enrolment"})
    st = reg._new_state(profile, "pin", "awaiting_pin")
    st.auth = AsyncPinAuth.from_browser_cookies(cookies, deviceprint=cfg.deviceprint(),
                                                antifraud_deviceprint=cfg.antifraud())
    return _arm(reg, st, "pin_required", ["pin"])


async def _start_credentials(reg: Registry, cfg: Config, profile: str) -> dict:
    creds = cfg.ufs_credentials()
    if creds is None:
        return err("secret_not_configured", NA_FIX_SECRET, details={"field": "ufs_session/ufs_token"})
    st = reg._new_state(profile, "credentials", "authenticated")
    client = AsyncSberClient.from_credentials(creds, session_path=_profile_path(reg, profile),
                                              antifraud_deviceprint=cfg.antifraud())
    await client.warm_up()
    st.client = client
    return ok(_auth_data(st, reused=None), session_id=st.session_id, state="authenticated")


def _arm(reg: Registry, st: SessionState, code: str, expects: list[str],
         *, extra: dict | None = None) -> dict:
    path = reg.arm_inbox(st, expects)
    st.challenge_code = code
    st.challenge_expires = _now() + timedelta(minutes=15)
    details = {"delivery": {"mode": "file", "path": str(path)}, "expects": expects}
    if st.captcha_artifact is not None:
        details["artifact_path"] = str(st.captcha_artifact)
    if extra:
        details.update(extra)
    return challenge(code, details=details, session_id=st.session_id, state=st.state)


def _arm_from_exc(reg: Registry, st: SessionState, exc: PinOtpRequired) -> dict:
    st.state = "awaiting_otp"
    path = reg.arm_inbox(st, ["otp"])
    st.challenge_code = "otp_required"
    st.challenge_expires = _now() + timedelta(seconds=min(exc.lifetime or 300, 300))
    return challenge("otp_required", details={
        "delivery": {"mode": "file", "path": str(path)}, "expects": ["otp"],
        "expires_in_seconds": exc.lifetime, "remaining_attempts": exc.remaining_attempts,
        "resend_available": True}, session_id=st.session_id, state="awaiting_otp")


async def _arm_captcha(reg: Registry, st: SessionState, exc: PinCaptchaRequired,
                       *, audio: bool = False) -> dict:
    st.state = "awaiting_captcha"
    st.captcha_challenge = exc
    url = exc.audio_url if audio else exc.image_url
    if url:
        assert st.auth is not None
        try:
            content = await st.auth.fetch_captcha(url)
            session_dir = reg._inbox_root / st.session_id
            session_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(session_dir, 0o700)
            artifact = session_dir / ("captcha.wav" if audio else "captcha.png")
            fd = os.open(artifact, os.O_CREAT | os.O_TRUNC | os.O_WRONLY
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.write(fd, content)
            finally:
                os.close(fd)
            st.captcha_artifact = artifact
        except SberError:
            st.captcha_artifact = None
    expects = ["captcha_code"] if st.mode == "cold" else ["pin", "captcha_code"]
    code = "captcha_rejected" if exc.code == "invalid_captcha" else "captcha_required"
    return _arm(reg, st, code, expects)


async def sber_auth_continue(session_id: str | None = None, wait_seconds: int = 30,
                             use_audio_captcha: bool = False) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
    except _NotFound:
        return err("session_not_found", NA_RESTART)
    session_id = st.session_id
    if not st.state.startswith("awaiting_"):
        return err("auth_state_invalid", NA_RESTART, session_id=session_id, state=st.state)
    st.last_activity = _now()
    if st.state == "awaiting_captcha" and use_audio_captcha:
        if st.captcha_challenge is None or st.captcha_challenge.audio_url is None:
            return err("invalid_arguments", NA_FIX_ARGS, session_id=session_id, state=st.state,
                       details={"field": "use_audio_captcha"})
        return await _arm_captcha(reg, st, st.captcha_challenge, audio=True)
    # poll the inbox
    deadline = time.monotonic() + max(0, min(int(wait_seconds), 300))
    while True:
        try:
            lines = reg.read_inbox(st)
        except _InboxReplaced:
            return err("inbox_replaced", NA_SUBMIT, session_id=session_id, state=st.state,
                       details={"delivery": {"mode": "file", "path": str(st.inbox_path)}})
        if lines is not None:
            break
        if time.monotonic() >= deadline:
            return err("inbox_empty", NA_SUBMIT, session_id=session_id, state=st.state,
                       details={"delivery": {"mode": "file", "path": str(st.inbox_path)},
                                "retry_after_seconds": 10})
        await asyncio.sleep(1)
    return await _advance(reg, st, lines)


async def _advance(reg: Registry, st: SessionState, lines: list[str]) -> dict:
    state = st.state
    assert st.auth is not None
    try:
        if state == "awaiting_pin":
            pin = _one(lines, st)
            try:
                bundle = await st.auth.login(pin)
            finally:
                pin = ""
            return await _finish_pin_result(reg, st, bundle)
        if state == "awaiting_otp":
            code = _one(lines, st)
            try:
                bundle = await st.auth.confirm_otp(code)
            finally:
                code = ""
            return await _finish_or_pinsetup(reg, st, bundle)
        if state == "awaiting_pin_setup":
            if len(lines) < 2 or not hmac.compare_digest(lines[0], lines[1]):
                for i in range(len(lines)):
                    lines[i] = ""
                return _arm(reg, st, "pin_creation_required", ["new_pin", "new_pin_confirm"],
                            extra={"problem": "pin_mismatch"})
            pin = lines[0]
            lines[0] = lines[1] = ""
            assert isinstance(st.auth, AsyncPrimaryAuth)
            try:
                _validate_pin_shape(pin, getattr(getattr(st.auth, "_config", None), "pin_length", 5))
                bundle = await st.auth.create_pin(pin)
            finally:
                pin = ""
            await _enter_authenticated(reg, st, bundle)
            return ok(_auth_data(st), session_id=st.session_id, state="authenticated")
        if state == "awaiting_captcha":
            return await _advance_captcha(reg, st, lines)
    except PinOtpRequired as exc:
        return _arm_from_exc(reg, st, exc)
    except PinCaptchaRequired as exc:
        if st.state == "awaiting_otp":
            await reg.close(st)
            return err("auth_process_reset", NA_RESTART)  # captcha during OTP unsupported (R-6)
        return await _arm_captcha(reg, st, exc)
    return err("auth_state_invalid", NA_RESTART, session_id=st.session_id, state=st.state)


async def _advance_captcha(reg: Registry, st: SessionState, lines: list[str]) -> dict:
    cfg = Config(profile=st.profile, home=reg.home)
    if st.mode == "cold":
        captcha = _one(lines, st)
        login, password = cfg.login_password()
        try:
            return await _drive_primary_login(reg, st, login, password, captcha_code=captcha)
        finally:
            captcha = ""
    pin, captcha = (lines + ["", ""])[0], (lines + ["", ""])[1]
    assert st.auth is not None
    try:
        bundle = await st.auth.login(pin, captcha_code=captcha)
    finally:
        pin = captcha = ""
    return await _finish_pin_result(reg, st, bundle)


async def _finish_pin_result(reg: Registry, st: SessionState, bundle: SessionBundle | None) -> dict:
    if bundle is None:
        return await _finish_or_pinsetup(reg, st, bundle)
    await _enter_authenticated(reg, st, bundle)
    return ok(_auth_data(st), session_id=st.session_id, state="authenticated")


def _one(lines: list[str], st: SessionState) -> str:
    if not lines:
        raise ValueError("empty secret")
    return lines[0]


def _validate_pin_shape(pin: str, length: int) -> None:
    if not isinstance(pin, str) or len(pin) != length or not pin.isascii() or not pin.isdigit():
        raise ValueError(f"PIN must be exactly {length} ASCII digits")


async def sber_auth_resend_otp(session_id: str | None = None) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
    except _NotFound:
        return err("session_not_found", NA_RESTART)
    session_id = st.session_id
    if st.state != "awaiting_otp":
        return err("auth_state_invalid", NA_RESTART, session_id=session_id, state=st.state)
    st.last_activity = _now()
    assert st.auth is not None
    exc = await st.auth.retry_otp()          # returns PinOtpRequired
    return _arm_from_exc(reg, st, exc)


async def sber_session_info(session_id: str | None = None, check_live: bool = False) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
    except _NotFound:
        return err("session_not_found", NA_RESTART)
    session_id = st.session_id
    live = "unknown"
    if check_live and st.client is not None:
        try:
            await st.client.warm_up(force=True)
            live = "ok"
        except AuthenticationExpired:
            return err("session_expired", NA_REAUTH_PIN, session_id=session_id, state=st.state)
    data = {
        "session_id": st.session_id, "profile": st.profile, "state": st.state,
        "capabilities": _capabilities(st), "created_at": _iso(st.created_at),
        "last_activity": _iso(st.last_activity), "live": live,
        "pending": {"challenge": st.challenge_code, "open_drafts": len(st.drafts),
                    "prepared_transfers": len(st.prepared),
                    "unresolved_audit_id": st.unresolved_audit},
        "session": _redacted(st.client.bundle) if st.client else None,
    }
    return ok(data, session_id=session_id, state=st.state)


async def sber_session_close(session_id: str | None = None) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
    except _NotFound:
        return ok({"state": "closed", "discarded": {"challenges": 0, "drafts": 0,
                                                     "prepared_transfers": 0}})
    discarded = await reg.close(st)
    return ok({"state": "closed", "discarded": discarded})


def _need_client(st: SessionState) -> AsyncSberClient:
    if st.client is None or st.state != "authenticated":
        raise _NotFound()
    return st.client


async def sber_products(session_id: str | None = None, force_update: bool = False) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
        client = _need_client(st)
    except _NotFound:
        return err("session_not_found", NA_RESTART)
    session_id = st.session_id
    st.last_activity = _now()
    portfolio = await client.portfolio(force_update=bool(force_update))
    return ok({"fetched_at": _iso(_now()),
               "mutations_available": _capabilities(st)["mutations"],
               "writes_allowed": _allow_writes(),
               "accounts": [_account_out(a) for a in portfolio.accounts],
               "cards": [_card_out(c) for c in portfolio.cards]},
              session_id=session_id, state="authenticated")


def _parse_date(value: str | None):
    if value is None:
        return None
    return datetime.strptime(value, "%Y-%m-%d").date()


async def sber_operations(session_id: str | None = None, resource: str | None = None,
                          from_date: str | None = None, to_date: str | None = None,
                          limit: int = 30, max_pages: int = 3) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
        client = _need_client(st)
    except _NotFound:
        return err("session_not_found", NA_RESTART)
    session_id = st.session_id
    if resource is not None and not OP_RESOURCE.fullmatch(resource):
        return err("invalid_arguments", NA_FIX_ARGS, details={"field": "resource"})
    limit = max(1, min(int(limit), 50))
    max_pages = max(1, min(int(max_pages), 5))
    st.last_activity = _now()
    ops = await client.operations.list(resource=resource, limit=limit,
                                        from_=_parse_date(from_date), to=_parse_date(to_date),
                                        max_pages=max_pages)
    truncated = len(ops) > MAX_OPS
    ops = ops[:MAX_OPS]
    return ok({"resource": resource, "from_date": from_date, "to_date": to_date,
               "count": len(ops), "truncated": truncated,
               "operations": [_operation_out(o) for o in ops]},
              session_id=session_id, state="authenticated")


async def sber_operations_page(session_id: str | None = None, resource: str | None = None, offset: int = 0,
                               limit: int = 30, from_date: str | None = None,
                               to_date: str | None = None) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
        client = _need_client(st)
    except _NotFound:
        return err("session_not_found", NA_RESTART)
    session_id = st.session_id
    if resource is not None and not OP_RESOURCE.fullmatch(resource):
        return err("invalid_arguments", NA_FIX_ARGS, details={"field": "resource"})
    limit = max(1, min(int(limit), 50))
    st.last_activity = _now()
    page = await client.operations.page(resource=resource, offset=max(0, int(offset)), limit=limit,
                                        from_=_parse_date(from_date), to=_parse_date(to_date))
    return ok({"count": len(page.operations), "next_offset": page.next_offset,
               "operations": [_operation_out(o) for o in page.operations]},
              session_id=session_id, state="authenticated")


async def sber_card_rename(card_id: str, name: str, session_id: str | None = None) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
        client = _need_client(st)
    except _NotFound:
        return err("session_not_found", NA_RESTART)
    session_id = st.session_id
    if not CARD_ID.fullmatch(str(card_id)):
        return err("invalid_arguments", NA_FIX_ARGS, details={"field": "card_id"})
    if not CARD_NAME.fullmatch(name or ""):
        return err("invalid_arguments", NA_FIX_ARGS, details={"field": "name"})
    if not _capabilities(st)["mutations"]:
        return err("antifraud_deviceprint_missing", NA_FIX_SECRET)
    if st.unresolved_audit:
        return err("unresolved_uncertain_transfer", NA_UNKNOWN)
    st.last_activity = _now()
    await client.warm_up(force=True)                       # preflight: clean read failure vs uncertain
    audit_id = reg.audit("card_rename", {"card_id": card_id, "name": name}, "in_flight")
    await client.cards.rename(card_id, name)
    reg.audit("card_rename", {"card_id": card_id, "name": name}, "completed")
    return ok({"card_id": card_id, "name": name, "audit_id": audit_id},
              session_id=session_id, state="authenticated")


async def sber_transfer_start(session_id: str | None = None) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
        client = _need_client(st)
    except _NotFound:
        return err("session_not_found", NA_RESTART)
    session_id = st.session_id
    if not _capabilities(st)["mutations"]:
        return err("antifraud_deviceprint_missing", NA_FIX_SECRET)
    if st.unresolved_audit:
        return err("unresolved_uncertain_transfer", NA_UNKNOWN)
    st.last_activity = _now()
    await client.warm_up(force=True)
    draft = await client.transfers.start()
    draft_id = "dft_" + secrets.token_hex(16)
    st.drafts[draft_id] = draft
    return ok({"draft_id": draft_id, "expires_at": _iso(_now() + timedelta(seconds=600)),
               "sources": [_transfer_res_out(r) for r in draft.sources],
               "destinations": [_transfer_res_out(r) for r in draft.destinations]},
              session_id=session_id, state="authenticated")


async def sber_transfer_prepare(draft_id: str, source_id: str, destination_id: str,
                                amount: str, currency: str = "RUB", payment_purpose: str = "",
                                session_id: str | None = None) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
        client = _need_client(st)
    except _NotFound:
        return err("session_not_found", NA_RESTART)
    session_id = st.session_id
    if st.unresolved_audit:
        return err("unresolved_uncertain_transfer", NA_UNKNOWN)
    draft = st.drafts.get(draft_id)
    if draft is None or not DRAFT_ID.fullmatch(draft_id or ""):
        return err("invalid_arguments", NA_FIX_ARGS, details={"field": "draft_id"})
    if not TRANSFER_RES.fullmatch(source_id or "") or not TRANSFER_RES.fullmatch(destination_id or ""):
        return err("invalid_arguments", NA_FIX_ARGS, details={"field": "source_id/destination_id"})
    if not AMOUNT.fullmatch(amount or ""):
        return err("invalid_arguments", NA_FIX_ARGS, details={"field": "amount", "constraint": "decimal string > 0"})
    try:
        amount_dec = Decimal(amount)
    except InvalidOperation:
        return err("invalid_arguments", NA_FIX_ARGS, details={"field": "amount"})
    st.last_activity = _now()
    prepared = await client.transfers.prepare(draft, source_id=source_id,
                                              destination_id=destination_id, amount=amount_dec,
                                              currency=currency, payment_purpose=payment_purpose)
    token = "cnf_" + secrets.token_hex(16)
    src = next((r for r in draft.sources if r.id == source_id), None)
    dst = next((r for r in draft.destinations if r.id == destination_id), None)
    review = {
        "from": f"{src.name if src else source_id} ({source_id})",
        "to": f"{dst.name if dst else destination_id} ({destination_id})",
        "amount": f"{format(prepared.amount.amount, 'f')} {prepared.amount.currency}",
        "payment_purpose": payment_purpose, "prepared_at": _iso(_now()),
    }
    audit_id = reg.audit("transfer_prepare",
                         {"amount": review["amount"], "source_id": source_id,
                          "destination_id": destination_id, "payment_purpose": payment_purpose},
                         "prepared")
    st.prepared[token] = PreparedRecord(
        token=token, prepared=prepared, review=review, destination_id=destination_id,
        amount_text=review["amount"], audit_id=audit_id,
        expires_at=_now() + timedelta(seconds=300))
    return challenge("transfer_approval_required", next_action=NA_APPROVAL, details={
        "confirmation_token": token, "expires_at": _iso(st.prepared[token].expires_at),
        "review": review,
        "instructions": "Show `review` to the human verbatim. Call sber_transfer_confirm only "
                        "after an explicit yes.",
    }, session_id=session_id, state="authenticated")


async def sber_transfer_confirm(confirmation_token: str, acknowledged_amount: str,
                                acknowledged_destination_id: str,
                                session_id: str | None = None) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
        _need_client(st)
    except _NotFound:
        return err("session_not_found", NA_RESTART)
    session_id = st.session_id
    rec = st.prepared.get(confirmation_token)
    if rec is None or not CONF_TOKEN.fullmatch(confirmation_token or ""):
        return err("unknown_confirmation_token", NA_RESTART)
    if rec.spent:
        # A repeat never starts a second sequence: await the in-flight task or return the outcome.
        if rec.outcome == "in_flight" and rec.task is not None:
            try:
                await asyncio.shield(rec.task)
            except BaseException:
                pass
        return err("transfer_already_attempted", NA_UNKNOWN,
                   details={"recorded_outcome": rec.outcome, "result": rec.result})
    if _now() > rec.expires_at:
        return err("confirmation_token_expired", NA_FIX_ARGS)
    if not hmac.compare_digest(acknowledged_amount or "", rec.amount_text) or \
       not hmac.compare_digest(acknowledged_destination_id or "", rec.destination_id):
        return err("acknowledgement_mismatch", NA_FIX_ARGS)
    if st.unresolved_audit:
        return err("unresolved_uncertain_transfer", NA_UNKNOWN)
    st.last_activity = _now()
    rec.spent, rec.outcome = True, "in_flight"           # BURN FIRST
    reg.audit("transfer_confirm", {"amount": rec.amount_text,
                                   "destination_id": rec.destination_id}, "in_flight")
    assert st.client is not None
    try:
        rec.task = asyncio.ensure_future(st.client.transfers.confirm(rec.prepared))
        result = await asyncio.shield(rec.task)
    except MutationUncertain:
        rec.outcome = "uncertain"
        st.unresolved_audit = rec.audit_id
        reg.audit("transfer_confirm", {"amount": rec.amount_text,
                                       "destination_id": rec.destination_id}, "uncertain")
        env = err("mutation_uncertain", NA_UNKNOWN, details={
            "operation": "transfer_confirm", "phase": "sent_result_unknown",
            "audit_id": rec.audit_id, "verify_with": ["sber_operations", "sber_products"],
            "verify_hint": {"amount": rec.amount_text, "destination_id": rec.destination_id}},
            session_id=session_id, state="authenticated")
        rec.result = env
        return env
    except BaseException as exc:
        rec.outcome = "uncertain"
        st.unresolved_audit = rec.audit_id
        rec.result = map_error(exc)
        return rec.result
    rec.outcome = "completed"
    reg.audit("transfer_confirm", {"amount": rec.amount_text,
                                   "destination_id": rec.destination_id}, "completed",
              document_id=result.document_id)
    data = {"status": "completed", "document_id": result.document_id,
            "amount": _money(rec.prepared.amount), "destination_id": rec.destination_id,
            "audit_id": rec.audit_id, "do_not_retry": True}
    rec.result = ok(data, session_id=session_id, state="authenticated")
    return rec.result


async def sber_transfer_resolve_uncertain(audit_id: str, found: bool,
                                          session_id: str | None = None) -> dict:
    reg = _registry()
    try:
        st = reg.resolve(session_id)
    except _NotFound:
        return err("session_not_found", NA_RESTART)
    session_id = st.session_id
    if st.unresolved_audit != audit_id:
        return err("invalid_arguments", NA_FIX_ARGS, details={"field": "audit_id"})
    st.unresolved_audit = None
    resolved = "applied" if found else "not_applied"
    reg.audit("transfer_resolve", {"audit_id": audit_id}, resolved)
    return ok({"audit_id": audit_id, "resolved_as": resolved, "transfers_unblocked": True},
              session_id=session_id, state="authenticated")


# ── MCP wiring (imported lazily so the module is usable without `mcp`) ─────────

AGENT_INSTRUCTIONS = """\
You are driving a real bank via the sber-unofficial MCP. You never see, type, or pass a
secret: no tool takes a login, password, PIN, OTP, deviceprint, cookie, or token. You also
do not manage sessions: authenticate once with sber_auth_start, then call the data and
transfer tools with no session_id — the server acts on the active session. Pass session_id
only to disambiguate when more than one login is active. Branch ONLY on `next_action`. When it is SUBMIT_SECRET, relay `details.delivery.path` and any
`details.artifact_path` to the human verbatim and wait — never write the file yourself and
never solve a captcha. RESULT_UNKNOWN_DO_NOT_RETRY is terminal: never repeat the write; run
only the reads in `details.verify_with`. A transfer needs an explicit human "yes" between
prepare and confirm. Financial data is the human's; do not repeat it outside this session.
"""

# Appended when the corresponding mode is active, so the instructions never
# describe tools that are not registered in this process.
READ_ONLY_INSTRUCTIONS = """\
This server is running READ-ONLY: nothing that changes the account is available. If the
human asks for a transfer or a card rename, tell them the server must be restarted with
--allow-writes; do not look for another way to do it.
"""

DEMO_INSTRUCTIONS = """\
This server is running in DEMO mode. The portfolio and operations are synthetic sample
data, no bank is contacted, and there is nothing to authenticate — just call the read
tools. Say plainly that the figures are demo data whenever you report them.
"""

_TOOLS: list[Callable[..., Awaitable[dict]]] = [
    sber_setup_status, sber_auth_start, sber_auth_continue, sber_auth_resend_otp,
    sber_session_info, sber_session_close, sber_products, sber_operations,
    sber_operations_page, sber_card_rename, sber_transfer_start, sber_transfer_prepare,
    sber_transfer_confirm, sber_transfer_resolve_uncertain,
]


def _guard(fn: Callable[..., Awaitable[dict]]) -> Callable[..., Awaitable[dict]]:
    """One decorator, every tool: no tool ever raises to MCP; per-session serialisation."""
    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> dict:
        try:
            return await fn(*args, **kwargs)
        except asyncio.CancelledError:
            raise
        except _NotFound:
            return err("session_not_found", NA_RESTART)
        except _Ambiguous as exc:
            return err("session_ambiguous", NA_FIX_ARGS,
                       details={"active_sessions": exc.session_ids,
                                "hint": "more than one active session; pass session_id"})
        except BaseException as exc:  # noqa: BLE001 — deliberate: envelope, never a raw raise
            return map_error(exc)
    return wrapper


def _build_server():
    try:
        from mcp.server import MCPServer as _Server  # mcp >= 2
    except ImportError:  # pragma: no cover
        from mcp.server.fastmcp import FastMCP as _Server  # mcp 1.x
    instructions = AGENT_INSTRUCTIONS
    if _demo_mode():
        instructions += DEMO_INSTRUCTIONS
    elif not _allow_writes():
        instructions += READ_ONLY_INSTRUCTIONS
    server = _Server("sber-unofficial", instructions=instructions)
    _assert_no_show_locals()
    for fn in _TOOLS:
        # Gate at registration, not inside the tool: an unregistered tool is not
        # in the agent's schema at all, which is a stronger guarantee than any
        # check the model could be argued out of. `_TOOLS` itself stays whole —
        # tools/render_brand.py parses that list to build the README graphics.
        if fn.__name__ in _WRITE_TOOLS and not _allow_writes():
            continue
        if fn.__name__ in _AUTH_TOOLS and _demo_mode():
            continue
        server.tool(name=fn.__name__, description=(fn.__doc__ or fn.__name__).strip())(_guard(fn))
    return server


def _assert_no_show_locals() -> None:
    """Refuse to run under a traceback renderer that captures locals (secrets in frames)."""
    try:
        import rich.traceback as rt
    except ImportError:
        return
    installed = getattr(rt, "_installed_hook", None)
    if installed is not None and getattr(installed, "show_locals", False):  # pragma: no cover
        raise RuntimeError("rich traceback show_locals is on; refuse to expose secret-bearing frames")


# ── polished interactive CLI (optional rich/questionary, graceful fallback) ───

SBER_GREEN = "#21A038"
# Sberbank brand gradient: blue → cyan → green → lime → yellow.
_GRADIENT = [
    (0.00, (0, 140, 255)),
    (0.28, (0, 176, 200)),
    (0.52, (26, 170, 62)),
    (0.76, (140, 205, 40)),
    (1.00, (250, 224, 0)),
]
_SBER_FIGLET = """
███████╗██████╗ ███████╗██████╗     ███╗   ███╗ ██████╗██████╗
██╔════╝██╔══██╗██╔════╝██╔══██╗    ████╗ ████║██╔════╝██╔══██╗
███████╗██████╔╝█████╗  ██████╔╝    ██╔████╔██║██║     ██████╔╝
╚════██║██╔══██╗██╔══╝  ██╔══██╗    ██║╚██╔╝██║██║     ██╔═══╝
███████║██████╔╝███████╗██║  ██║    ██║ ╚═╝ ██║╚██████╗██║
╚══════╝╚═════╝ ╚══════╝╚═╝  ╚═╝    ╚═╝     ╚═╝ ╚═════╝╚═╝"""


def _lang() -> str:
    """Interface language from the system locale (override with SBER_MCP_LANG)."""
    value = (os.environ.get("SBER_MCP_LANG") or os.environ.get("LC_ALL")
             or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or "").lower()
    if value.startswith("ru"):
        return "ru"
    if value.startswith(("zh", "cn")):
        return "zh"
    return "en"


_MSG = {
    "login_method":  {"ru": "Способ входа", "en": "Login method", "zh": "登录方式"},
    "m_phone":       {"ru": "Телефон", "en": "Phone", "zh": "手机号"},
    "m_login":       {"ru": "Логин", "en": "Login", "zh": "登录名"},
    "m_card":        {"ru": "Карта", "en": "Card", "zh": "银行卡"},
    "p_phone":       {"ru": "Номер телефона", "en": "Phone number", "zh": "手机号"},
    "p_login":       {"ru": "Логин", "en": "Login", "zh": "登录名"},
    "p_card":        {"ru": "Номер карты", "en": "Card number", "zh": "卡号"},
    "p_password":    {"ru": "Пароль", "en": "Password", "zh": "密码"},
    "p_sms":         {"ru": "Код из SMS", "en": "SMS code", "zh": "短信验证码"},
    "p_new_pin":     {"ru": "Новый PIN ({n} цифр)", "en": "New PIN ({n} digits)", "zh": "新 PIN（{n} 位）"},
    "p_repeat_pin":  {"ru": "Повторите PIN", "en": "Repeat PIN", "zh": "再次输入 PIN"},
    "p_captcha":     {"ru": "Код с картинки", "en": "Captcha code", "zh": "验证码"},
    "e_empty":       {"ru": "Пустое значение, повторите.", "en": "Empty value, try again.", "zh": "不能为空，请重试。"},
    "e_pin_digits":  {"ru": "Нужно {n} цифр.", "en": "Need {n} digits.", "zh": "需要 {n} 位数字。"},
    "e_pin_mismatch": {"ru": "PIN не совпадают.", "en": "PINs do not match.", "zh": "两次 PIN 不一致。"},
    "e_wrong_sms":   {"ru": "Неверный SMS-код, повторите.", "en": "Wrong SMS code, try again.", "zh": "短信验证码错误，请重试。"},
    "e_too_many_sms": {"ru": "Слишком много попыток ввода кода.", "en": "Too many code attempts.", "zh": "验证码尝试次数过多。"},
    "e_bad_choice":  {"ru": "Некорректный выбор.", "en": "Invalid choice.", "zh": "选择无效。"},
    "q_otp_resend":  {"ru": "Код истёк. Запросить новый?", "en": "Code expired. Request a new one?", "zh": "验证码已过期，重新获取？"},
    "captcha_saved": {"ru": "Captcha сохранена: {path}", "en": "Captcha saved: {path}", "zh": "验证码已保存：{path}"},
    "choose":        {"ru": "Выбор [1-{n}]:", "en": "Choose [1-{n}]:", "zh": "请选择 [1-{n}]："},
    "saved":         {"ru": "Профиль сохранён: {path}", "en": "Profile saved: {path}", "zh": "配置档已保存：{path}"},
    "login_failed":  {"ru": "Вход не выполнен: {code}", "en": "Login failed: {code}", "zh": "登录失败：{code}"},
    "cancelled":     {"ru": "Отменено.", "en": "Cancelled.", "zh": "已取消。"},
    "srv_l1":        {"ru": "MCP-сервер работает на stdio и ждёт MCP-хост.",
                      "en": "MCP server is running on stdio, waiting for an MCP host.",
                      "zh": "MCP 服务器正在 stdio 上运行，等待 MCP 宿主连接。"},
    "srv_l2":        {"ru": "Это не зависание — так его запускает Claude / Codex / Cursor.",
                      "en": "This is not a hang — Claude / Codex / Cursor spawn it this way.",
                      "zh": "这不是卡死 —— Claude / Codex / Cursor 就是这样启动它的。"},
    "srv_l3":        {"ru": "Ctrl+C — выход.", "en": "Ctrl+C to exit.", "zh": "Ctrl+C 退出。"},
    "st_title":      {"ru": "Состояние", "en": "Status", "zh": "状态"},
    "st_state_dir":  {"ru": "Каталог", "en": "State dir", "zh": "状态目录"},
    "st_profile":    {"ru": "Профиль", "en": "Profile", "zh": "配置档"},
    "st_saved":      {"ru": "Сохранённая сессия", "en": "Saved session", "zh": "已保存会话"},
    "st_deviceprint": {"ru": "Deviceprint", "en": "Deviceprint", "zh": "设备指纹"},
    "st_antifraud":  {"ru": "Antifraud deviceprint", "en": "Antifraud deviceprint", "zh": "反欺诈指纹"},
    "st_mutations":  {"ru": "Переводы / мутации", "en": "Transfers / mutations", "zh": "转账 / 写操作"},
    "v_present":     {"ru": "есть", "en": "present", "zh": "已就绪"},
    "v_missing":     {"ru": "нет", "en": "missing", "zh": "缺失"},
    "v_insecure":    {"ru": "небезопасные права", "en": "insecure perms", "zh": "权限不安全"},
    "v_yes":         {"ru": "доступны", "en": "available", "zh": "可用"},
    "v_no":          {"ru": "недоступны", "en": "unavailable", "zh": "不可用"},
    "hint_ready":    {"ru": "Готово. Подключите к Claude / Codex / Cursor.",
                      "en": "Ready. Connect it to Claude / Codex / Cursor.",
                      "zh": "已就绪。连接到 Claude / Codex / Cursor。"},
    "hint_login":    {"ru": "Выполните вход: sber-unofficial-mcp login",
                      "en": "Log in: sber-unofficial-mcp login",
                      "zh": "请先登录：sber-unofficial-mcp login"},
}


def _t(key: str, **kw: Any) -> str:
    entry = _MSG.get(key, {})
    text = entry.get(_lang()) or entry.get("en") or key
    return text.format(**kw) if kw else text


def _has(module: str) -> bool:
    import importlib.util
    return importlib.util.find_spec(module) is not None


def _interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _grad(t: float, stops: list = _GRADIENT) -> str:
    """Hex colour at position t∈[0,1] along the brand gradient."""
    t = max(0.0, min(1.0, t))
    for (p0, c0), (p1, c1) in zip(stops, stops[1:], strict=False):
        if p0 <= t <= p1:
            k = 0.0 if p1 == p0 else (t - p0) / (p1 - p0)
            r, g, b = (round(c0[i] + (c1[i] - c0[i]) * k) for i in range(3))
            return f"#{r:02x}{g:02x}{b:02x}"
    return SBER_GREEN


def _gradient_line(text: str):
    """A rich Text with the brand gradient applied horizontally across the string."""
    from rich.text import Text
    out = Text()
    n = max(1, len(text) - 1)
    for i, ch in enumerate(text):
        out.append(ch, style=f"bold {_grad(i / n)}")
    return out


def _print_banner() -> None:
    if _has("rich"):
        from rich.console import Console
        from rich.text import Text
        console = Console(highlight=False)
        rows = _SBER_FIGLET.strip("\n").split("\n")
        h = max(1, len(rows) - 1)
        w = max(1, max(len(r) for r in rows) - 1)
        block = Text()
        for y, row in enumerate(rows):                 # per-cell diagonal gradient (blue→yellow)
            for x, ch in enumerate(row):
                if ch == " ":
                    block.append(" ")
                else:
                    block.append(ch, style=f"bold {_grad(0.66 * (y / h) + 0.34 * (x / w))}")
            block.append("\n")
        console.print(block, end="")
        console.print("  unofficial", style=SBER_GREEN)
        console.print()
    else:
        print(_SBER_FIGLET)
        print("  unofficial\n")


def _q_style():
    import questionary
    return questionary.Style([
        ("qmark", f"fg:{SBER_GREEN} bold"),
        ("question", "bold"),
        ("pointer", f"fg:{SBER_GREEN} bold"),
        ("highlighted", f"fg:{SBER_GREEN} bold"),
        ("selected", f"fg:{SBER_GREEN}"),
        ("answer", f"fg:{SBER_GREEN} bold"),
    ])


async def _select(title: str, choices: list[tuple[str, Any]]) -> Any:
    """Arrow-key selector when possible; numbered menu otherwise.

    Uses questionary's ``ask_async`` so it runs INSIDE the caller's event loop —
    ``.ask()`` would call ``asyncio.run()`` again and blow up on a nested loop.
    """
    if _has("questionary") and _interactive():
        import questionary
        answer = await questionary.select(
            title, choices=[label for label, _ in choices],
            style=_q_style(), qmark="◗", instruction=" ",
        ).ask_async()
        if answer is None:
            raise KeyboardInterrupt
        return dict(choices)[answer]
    print(f"\n{title}")
    for index, (label, _value) in enumerate(choices, 1):
        print(f"  {index}) {label}")
    while True:
        raw = input(_t("choose", n=len(choices)) + " ").strip()
        if raw.isdigit() and 1 <= int(raw) <= len(choices):
            return choices[int(raw) - 1][1]
        print(_t("e_bad_choice"))


async def _ask(prompt: str) -> str:
    if _has("questionary") and _interactive():
        import questionary
        answer = await questionary.text(prompt, style=_q_style(), qmark="◗").ask_async()
        if answer is None:
            raise KeyboardInterrupt
        return answer.strip()
    return input(prompt + " ").strip()


async def _password(prompt: str) -> str:
    if _has("questionary") and _interactive():
        import questionary
        answer = await questionary.password(prompt, style=_q_style(), qmark="◗").ask_async()
        if answer is None:
            raise KeyboardInterrupt
        return answer
    from getpass import getpass
    return getpass(prompt + " ")


async def _confirm(prompt: str, *, default: bool = False) -> bool:
    if _has("questionary") and _interactive():
        import questionary
        answer = await questionary.confirm(
            prompt, default=default, style=_q_style(), qmark="◗").ask_async()
        return bool(answer)
    suffix = "Y/n" if default else "y/N"
    return input(f"{prompt} [{suffix}]: ").strip().lower() in {"y", "yes", "д", "да"}


def _note(message: str, *, kind: str = "info") -> None:
    colors = {"info": SBER_GREEN, "warn": "yellow", "error": "red", "ok": f"bold {SBER_GREEN}"}
    if _has("rich"):
        from rich.console import Console
        Console(highlight=False).print(message, style=colors.get(kind, SBER_GREEN))
    else:
        print(message)


def _server_tty_notice() -> None:
    msg = f"{_t('srv_l1')}\n{_t('srv_l2')}\n{_t('srv_l3')}"
    if _has("rich"):
        from rich.console import Console
        from rich.panel import Panel
        Console(stderr=True).print(Panel.fit(msg, title="sber-mcp", border_style=SBER_GREEN))
    else:
        print(msg, file=sys.stderr)


# ── simple CLI: one command to log in; the server then logs in on its own ─────


# Fingerprint generation lives in the core SDK (sber_unofficial.deviceprint) so the
# SDK can authenticate with no browser and no CLI; the server just reuses it.
_generate_deviceprint = generate_deviceprint
_generate_antifraud = generate_antifraud_deviceprint


def _ensure_fingerprint(home: Path, name: str, generator: Callable[[], str]) -> str:
    path = home / name
    if path.exists():
        return _read_secret_file(path)
    value = generator()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY
                 | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        file.write(value)
    return value


async def _cli_prompt_captcha(auth, challenge_exc) -> tuple[str, bool]:
    import tempfile
    audio = challenge_exc.image_url is None
    url = challenge_exc.audio_url if audio else challenge_exc.image_url
    if not url:
        raise challenge_exc
    content = await auth.fetch_captcha(url)
    fd, raw_path = tempfile.mkstemp(suffix=".wav" if audio else ".png", prefix="sber-captcha-")
    with os.fdopen(fd, "wb") as file:
        file.write(content)
    os.chmod(raw_path, 0o600)
    _note(_t("captcha_saved", path=raw_path), kind="warn")
    return (await _ask(_t("p_captcha"))), audio


async def _cli_otp_loop(auth):
    for _ in range(5):
        code = await _password(_t("p_sms"))
        try:
            return await auth.confirm_otp(code)
        except PinAuthError as error:
            if error.code == "expired_code":
                if await _confirm(_t("q_otp_resend")):
                    await auth.retry_otp()
                    continue
            if error.code == "wrong_code":
                _note(_t("e_wrong_sms"), kind="warn")
                continue
            raise
        finally:
            code = ""
    raise SystemExit(_t("e_too_many_sms"))


async def _prompt_identifier() -> str:
    """Ask which identifier the user logs in with (arrow selector), then wait for the value."""
    prompt_key = await _select(_t("login_method"), [
        (_t("m_phone"), "p_phone"),
        (_t("m_login"), "p_login"),
        (_t("m_card"), "p_card"),
    ])
    while True:
        value = await _ask(_t(prompt_key))
        if value:
            return value
        _note(_t("e_empty"), kind="warn")


async def _run_login(home: Path, profile: str, deviceprint: str, antifraud: str) -> Path:
    profile_path = home / "profiles" / f"{profile}.json"
    profile_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(profile_path.parent, 0o700)
    async with AsyncPrimaryAuth.new(deviceprint=deviceprint, antifraud_deviceprint=antifraud) as auth:
        user = await _prompt_identifier()
        password = await _password(_t("p_password"))
        try:
            captcha_code: str | None = None
            audio = False
            while True:
                try:
                    kwargs: dict[str, Any] = {}
                    if captcha_code is not None:
                        kwargs["audio_captcha_code" if audio else "captcha_code"] = captcha_code
                    bundle = await auth.login(user, password, store_login=True, **kwargs)
                    break
                except PinOtpRequired:
                    bundle = await _cli_otp_loop(auth)
                    break
                except PinCaptchaRequired as challenge_exc:
                    captcha_code, audio = await _cli_prompt_captcha(auth, challenge_exc)
        finally:
            password = ""
        if bundle is None:                                   # server wants a new PIN
            length = getattr(getattr(auth, "_config", None), "pin_length", 5)
            pin = ""
            while True:
                pin = await _password(_t("p_new_pin", n=length))
                if not (pin.isascii() and pin.isdigit() and len(pin) == length):
                    _note(_t("e_pin_digits", n=length), kind="warn")
                    continue
                if pin != await _password(_t("p_repeat_pin")):
                    _note(_t("e_pin_mismatch"), kind="warn")
                    continue
                break
            try:
                bundle = await auth.create_pin(pin)
            finally:
                pin = ""
        bundle.save(profile_path)
    return profile_path


def _cli_login(argv: list[str]) -> None:
    profile = "default"
    i = 0
    while i < len(argv):
        if argv[i] == "--profile" and i + 1 < len(argv):
            profile = argv[i + 1]
            i += 2
        else:
            raise SystemExit(f"unknown argument: {argv[i]} (usage: sber-unofficial-mcp login [--profile NAME])")
    if not PROFILE.fullmatch(profile):
        raise SystemExit("--profile must match [a-z0-9_-]{1,32}")
    _print_banner()
    home = _home()
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    deviceprint = _ensure_fingerprint(home, DEVICEPRINT_FILE, _generate_deviceprint)
    antifraud = _ensure_fingerprint(home, ANTIFRAUD_FILE, _generate_antifraud)
    try:
        path = asyncio.run(_run_login(home, profile, deviceprint, antifraud))
    except PinAuthError as error:
        raise SystemExit(_t("login_failed", code=error.code or "error")) from None
    except (SberError, OSError) as error:
        raise SystemExit(_t("login_failed", code=type(error).__name__)) from None
    except (KeyboardInterrupt, EOFError):
        raise SystemExit(_t("cancelled")) from None
    _note(_t("saved", path=path), kind="ok")


def _status_mark(state: str) -> tuple[str, str]:
    return {
        "present": (_t("v_present"), SBER_GREEN),
        "configured": (_t("v_present"), SBER_GREEN),
        "missing": (_t("v_missing"), "red"),
        "insecure_permissions": (_t("v_insecure"), "yellow"),
    }.get(state, (state, "white"))


def _cli_status(argv: list[str]) -> None:
    home = _home()
    cfg = Config(profile=os.environ.get("SBER_MCP_PROFILE", "default"), home=home)
    arts = cfg.artifact_status()
    saved = _file_state(home / "profiles" / f"{cfg.profile}.json") if home.exists() else "missing"
    mutations = arts["antifraud_deviceprint"] == "configured"
    rows = [
        (_t("st_state_dir"), (str(home), "white")),
        (_t("st_profile"), (cfg.profile, "white")),
        (_t("st_saved"), _status_mark(saved)),
        (_t("st_deviceprint"), _status_mark(arts["deviceprint"])),
        (_t("st_antifraud"), _status_mark(arts["antifraud_deviceprint"])),
        (_t("st_mutations"), (_t("v_yes"), SBER_GREEN) if mutations else (_t("v_no"), "yellow")),
    ]
    hint = _t("hint_ready") if saved == "present" else _t("hint_login")
    if _has("rich"):
        from rich import box
        from rich.console import Console
        from rich.table import Table
        table = Table(box=box.ROUNDED, border_style=SBER_GREEN, show_header=False,
                      title=_t("st_title"), title_style=f"bold {SBER_GREEN}")
        table.add_column(justify="right", style="bold")
        table.add_column()
        for label, (value, color) in rows:
            table.add_row(label, f"[{color}]{value}[/{color}]")
        console = Console(highlight=False)
        console.print(table)
        console.print("→ " + hint, style=SBER_GREEN)
    else:
        for label, (value, _color) in rows:
            print(f"{label}: {value}")
        print("→ " + hint)


def main() -> None:
    global _ALLOW_WRITES_FLAG, _DEMO_FLAG
    argv = sys.argv[1:]
    if argv and argv[0] in ("login", "setup", "enroll"):
        _cli_login(argv[1:])
        return
    if argv and argv[0] == "status":
        _cli_status(argv[1:])
        return
    if argv and argv[0] in ("serve", "run"):
        argv = argv[1:]
    if "--allow-writes" in argv:
        _ALLOW_WRITES_FLAG = True
        argv = [a for a in argv if a != "--allow-writes"]
    if "--demo" in argv:
        _DEMO_FLAG = True
        argv = [a for a in argv if a != "--demo"]
    try:
        server = _build_server()
    except ImportError as error:
        raise SystemExit("MCP support is not installed. Run: pip install sber-unofficial-mcp") from error
    if sys.stdin.isatty():
        _server_tty_notice()      # to stderr — stdout is the JSON-RPC channel
    server.run("stdio")


if __name__ == "__main__":
    main()
