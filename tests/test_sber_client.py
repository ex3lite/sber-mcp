from __future__ import annotations

import json
from datetime import date, datetime
from pathlib import Path

import pytest
import sber_client as sber_client_module

from sber_client import (
    PRODUCTS_PATH,
    AuthenticationExpired,
    InsecureSessionFile,
    MissingSession,
    SberClient,
    SessionSeed,
    WARMUP_PATH,
    inspect_har,
    load_netscape_cookies,
    seed_from_files,
    seed_from_har,
    _api_base_from_main_html,
    _browser_headers,
    _impersonation_profile,
    _make_session,
    _set_cookie_header,
    _ufs_host_from_app_shell,
)


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self.payload = payload
        self.status_code = status_code
        self.headers = {"content-type": "application/json"}

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.closed = False

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses.pop(0)

    def close(self):
        self.closed = True


def har_entry(path, *, cookies=None, request_headers=None, response_cookies=None):
    return {
        "request": {
            "method": "POST",
            "url": f"https://web-node2.online.sberbank.ru{path}",
            "headers": request_headers or [],
            "cookies": cookies or [],
        },
        "response": {"headers": [], "cookies": response_cookies or [], "content": {}},
    }


def write_har(path: Path, entries):
    path.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")


def test_api_base_is_extracted_from_runtime_main_config():
    html = (
        '<script>bootstrap({options:{config:{'
        '"ufs.block.root.url":"https:\\/\\/web-standin2.online.sberbank.ru\\/"'
        '}}})</script>'
    )
    assert _api_base_from_main_html(html) == "https://web-standin2.online.sberbank.ru"
    assert _api_base_from_main_html(
        '{"ufs.block.root.url":"https://online.sberbank.ru.attacker.example"}'
    ) is None


def test_runtime_hosts_fail_closed_on_conflicts_or_non_origins():
    assert _ufs_host_from_app_shell(
        'startup({"ufsHost":"https://web2.online.sberbank.ru"})'
    ) == "https://web2.online.sberbank.ru"
    assert _ufs_host_from_app_shell(
        '{"ufsHost":"https://web2.online.sberbank.ru/path"}'
    ) is None
    assert _ufs_host_from_app_shell(
        '{"ufsHost":null,"ufsHost":"https://web2.online.sberbank.ru"}'
    ) is None
    assert _api_base_from_main_html(
        '{"ufs.block.root.url":"https://web-node2.online.sberbank.ru",'
        '"ufs.block.root.url":"https://web-standin2.online.sberbank.ru"}'
    ) is None


def test_sensitive_har_seed(tmp_path):
    path = tmp_path / "session.har"
    entries = [
        {
            "request": {"method": "GET", "url": "https://web2.online.sberbank.ru/main", "headers": [], "cookies": []},
            "response": {"headers": [], "cookies": [], "content": {"text": ""}},
        },
        har_entry(
            PRODUCTS_PATH,
            cookies=[{
                "name": "SESSION",
                "value": "secret",
                "domain": ".online.sberbank.ru",
                "path": "/",
                "secure": True,
                "httpOnly": True,
            }],
            request_headers=[{"name": "Accept-Language", "value": "ru,en;q=0.8"}],
        ),
    ]
    write_har(path, entries)
    seed = seed_from_har(path)
    assert seed.api_base == "https://web-node2.online.sberbank.ru"
    assert seed.web_base == "https://web2.online.sberbank.ru"
    assert sum(1 for _ in seed.cookies) == 1


def test_sanitized_har_is_rejected(tmp_path):
    path = tmp_path / "sanitized.har"
    write_har(path, [
        {
            "request": {"method": "GET", "url": "https://web2.online.sberbank.ru/main", "headers": []},
            "response": {"headers": [], "content": {"text": ""}},
        },
        har_entry(PRODUCTS_PATH),
    ])
    inspection, _ = inspect_har(path)
    assert inspection.cookie_count == 0
    with pytest.raises(MissingSession):
        seed_from_har(path)


def test_products_request_shape():
    payload = {
        "success": True,
        "body": {"sections": {"technicalSection": {"sectionProductData": {
            "ctaccounts": {"data": []}, "cardsInWallet": {"data": []},
        }}}},
    }
    fake = FakeSession([FakeResponse(payload)])
    seed = SessionSeed(
        "https://web-node2.online.sberbank.ru",
        "https://web2.online.sberbank.ru",
        cookies=None,  # type: ignore[arg-type]
        observed_headers={},
    )
    client = SberClient(seed, session=fake)
    assert client.products() == ([], [])
    url, kwargs = fake.calls[0]
    assert url.endswith(PRODUCTS_PATH)
    assert kwargs["json"] == {"withData": True, "forceUpdate": False}
    assert kwargs["accept_encoding"] == "gzip, deflate, br, zstd"


def test_observed_user_agent_and_client_hints_are_preserved():
    observed = {
        "user-agent": "Observed UA",
        "sec-ch-ua": '"Chromium";v="149"',
        "sec-ch-ua-platform": '"macOS"',
        "accept-language": "ru,en;q=0.8",
    }
    seed = SessionSeed(
        "https://web-node2.online.sberbank.ru",
        "https://web2.online.sberbank.ru",
        cookies=None,  # type: ignore[arg-type]
        observed_headers=observed,
    )
    headers = _browser_headers(seed)
    assert headers["User-Agent"] == "Observed UA"
    assert headers["Sec-CH-UA"] == '"Chromium";v="149"'
    assert headers["Sec-CH-UA-Platform"] == '"macOS"'


def test_operations_n_plus_one_and_dates():
    operations = [
        {
            "uohId": str(index),
            "date": "13.07.2026T12:00:00",
            "type": "CARD",
            "classificationCode": 5411,
            "creationChannel": "UFS",
            "billingAmount": {"amount": "10.50", "currencyCode": "RUB"},
            "state": {"description": "done"},
        }
        for index in range(3)
    ]
    fake = FakeSession([FakeResponse({"success": True, "body": {"operations": operations}})])
    seed = SessionSeed(
        "https://web-node2.online.sberbank.ru",
        "https://web2.online.sberbank.ru",
        cookies=None,  # type: ignore[arg-type]
        observed_headers={},
    )
    page = SberClient(seed, session=fake).operations_page(
        resource="card:123",
        limit=2,
        from_=date(2026, 7, 1),
        to=date(2026, 7, 13),
    )
    assert len(page.operations) == 2 and page.next_offset == 2
    assert page.operations[0].classification_code == "5411"
    assert str(page.operations[0].billing_amount.amount) == "10.50"
    body = fake.calls[0][1]["json"]
    assert body["paginationSize"] == 3
    assert body["from"] == "01.07.2026T00:00:00"
    assert body["to"] == "13.07.2026T23:59:59"
    assert body["usedResource"] == ["card:123"]


def test_redirect_means_expired_session():
    fake = FakeSession([FakeResponse({}, status_code=302)])
    seed = SessionSeed(
        "https://web-node2.online.sberbank.ru",
        "https://web2.online.sberbank.ru",
        cookies=None,  # type: ignore[arg-type]
        observed_headers={},
    )
    with pytest.raises(AuthenticationExpired):
        SberClient(seed, session=fake).products()


def test_warmup_accepts_empty_204():
    fake = FakeSession([FakeResponse({}, status_code=204)])
    seed = SessionSeed(
        "https://web-node2.online.sberbank.ru",
        "https://web2.online.sberbank.ru",
        cookies=None,  # type: ignore[arg-type]
        observed_headers={},
    )
    SberClient(seed, session=fake).warm_up()
    assert fake.calls[0][0].endswith(WARMUP_PATH)


def test_stale_session_is_warmed_before_business_request():
    products = {
        "success": True,
        "body": {"sections": {"technicalSection": {"sectionProductData": {
            "ctaccounts": {"data": []}, "cardsInWallet": {"data": []},
        }}}},
    }
    fake = FakeSession([FakeResponse({}, status_code=204), FakeResponse(products)])
    seed = SessionSeed(
        "https://web-node2.online.sberbank.ru",
        "https://web2.online.sberbank.ru",
        cookies=None,  # type: ignore[arg-type]
        observed_headers={},
    )
    client = SberClient(seed, session=fake)
    # Seed the last-warmup far in the past. time.monotonic() is time-since-boot, so on
    # a freshly-booted CI runner it can be below WARMUP_DEBOUNCE_SECONDS — then
    # `monotonic() - 0` would skip the warm-up. A large negative is "long ago" for any
    # monotonic origin.
    client._last_warmup = -(10**9)
    assert client.products() == ([], [])
    assert fake.calls[0][0].endswith(WARMUP_PATH)
    assert fake.calls[1][0].endswith(PRODUCTS_PATH)


def test_set_cookie_domain_without_dot_is_domain_cookie():
    cookies = _set_cookie_header(
        "SID=secret; Domain=online.sberbank.ru; Path=/; Secure; HttpOnly",
        "online.sberbank.ru",
    )
    assert len(cookies) == 1
    assert cookies[0].domain == "online.sberbank.ru"
    assert cookies[0].domain_specified is True


def test_set_cookie_uses_rfc_default_path():
    cookies = _set_cookie_header("SID=secret; Secure", "online.sberbank.ru", "/auth/web")
    assert cookies[0].path == "/auth"


def test_later_set_cookie_deletes_prior_cookie(tmp_path):
    path = tmp_path / "delete.har"
    entries = [
        {
            "startedDateTime": "2026-07-13T09:00:00Z",
            "request": {"method": "GET", "url": "https://web2.online.sberbank.ru/main", "headers": []},
            "response": {
                "headers": [{
                    "name": "Set-Cookie",
                    "value": "SID=secret; Domain=online.sberbank.ru; Path=/; Secure",
                }],
                "content": {"text": ""},
            },
        },
        {
            "startedDateTime": "2026-07-13T09:01:00Z",
            "request": {"method": "POST", "url": f"https://web-node2.online.sberbank.ru{PRODUCTS_PATH}", "headers": []},
            "response": {
                "headers": [{
                    "name": "Set-Cookie",
                    "value": "SID=; Domain=online.sberbank.ru; Path=/; Max-Age=0; Secure",
                }],
                "content": {},
            },
        },
    ]
    write_har(path, entries)
    inspection, _ = inspect_har(path)
    assert inspection.cookie_count == 0


def test_cookie_domain_leading_dot_is_canonicalized(tmp_path):
    path = tmp_path / "replace.har"
    entries = []
    for index, (domain, value) in enumerate((
        (".online.sberbank.ru", "old"),
        ("online.sberbank.ru", "new"),
    )):
        entries.append({
            "startedDateTime": f"2026-07-13T09:0{index}:00Z",
            "request": {
                "method": "POST",
                "url": f"https://web-node2.online.sberbank.ru{PRODUCTS_PATH}",
                "headers": [],
            },
            "response": {
                "headers": [{
                    "name": "Set-Cookie",
                    "value": f"SID={value}; Domain={domain}; Path=/; Secure",
                }],
                "content": {},
            },
        })
    write_har(path, entries)
    inspection, jar = inspect_har(path)
    cookies = list(jar)
    assert inspection.cookie_count == 1
    assert cookies[0].domain == "online.sberbank.ru"
    assert cookies[0].value == "new"


def test_set_cookie_rejects_sibling_domain():
    cookies = _set_cookie_header(
        "SID=secret; Domain=web-node2.online.sberbank.ru; Path=/; Secure",
        "web2.online.sberbank.ru",
        "/main",
    )
    assert cookies == []


def test_operations_freezes_default_from_between_pages(monkeypatch):
    first = {
        "success": True,
        "body": {"operations": [
            {"uohId": "1", "state": {}},
            {"uohId": "sentinel", "state": {}},
        ]},
    }
    second = {
        "success": True,
        "body": {"operations": [{"uohId": "2", "state": {}}]},
    }
    fake = FakeSession([FakeResponse(first), FakeResponse(second)])
    seed = SessionSeed(
        "https://web-node2.online.sberbank.ru",
        "https://web2.online.sberbank.ru",
        cookies=None,  # type: ignore[arg-type]
        observed_headers={},
    )
    calls = 0

    def moving_default():
        nonlocal calls
        calls += 1
        return datetime(2026, 3, 1, 12, 0, calls)

    monkeypatch.setattr(sber_client_module, "_default_from", moving_default)
    result = SberClient(seed, session=fake).operations(limit=1)
    assert {operation.id for operation in result} == {"1", "2"}
    assert calls == 1
    assert fake.calls[0][1]["json"]["from"] == fake.calls[1][1]["json"]["from"]


def test_netscape_cookie_file_preserves_metadata_and_skips_expired(tmp_path):
    path = tmp_path / "cookies.txt"
    path.write_text(
        "# Netscape HTTP Cookie File\n"
        "#HttpOnly_.online.sberbank.ru\tTRUE\t/\tTRUE\t4102444800\tUFS-SESSION\tsecret\n"
        ".sberbank.ru\tTRUE\t/\tFALSE\t1\tOLD\texpired\n",
        encoding="utf-8",
    )
    path.chmod(0o600)
    cookies = list(load_netscape_cookies(path))
    assert len(cookies) == 1
    assert cookies[0].name == "UFS-SESSION"
    assert cookies[0].domain_specified is True
    assert cookies[0].secure is True
    assert cookies[0].has_nonstandard_attr("HttpOnly")


def test_insecure_cookie_file_is_rejected(tmp_path):
    path = tmp_path / "cookies.txt"
    path.write_text(".online.sberbank.ru\tTRUE\t/\tTRUE\t4102444800\tSID\tsecret\n", encoding="utf-8")
    path.chmod(0o644)
    with pytest.raises(InsecureSessionFile):
        load_netscape_cookies(path)


def test_external_cookie_file_completes_sanitized_har(tmp_path):
    har = tmp_path / "session.har"
    write_har(har, [
        {
            "request": {"method": "GET", "url": "https://web2.online.sberbank.ru/main", "headers": []},
            "response": {"headers": [], "content": {"text": ""}},
        },
        har_entry(PRODUCTS_PATH),
    ])
    cookies = tmp_path / "cookies.txt"
    cookies.write_text(
        ".online.sberbank.ru\tTRUE\t/\tTRUE\t4102444800\tUFS-SESSION\tsecret\n",
        encoding="utf-8",
    )
    cookies.chmod(0o600)
    seed = seed_from_files(har, cookies)
    assert seed.api_base == "https://web-node2.online.sberbank.ru"
    assert sum(1 for _ in seed.cookies) == 1


@pytest.mark.parametrize("cookie_domain", ["other.sberbank.ru", "online.sberbank.ru"])
def test_cookie_must_apply_to_both_session_hosts(tmp_path, cookie_domain):
    har = tmp_path / "session.har"
    write_har(har, [
        {
            "request": {"method": "GET", "url": "https://web2.online.sberbank.ru/main", "headers": []},
            "response": {"headers": [], "content": {"text": ""}},
        },
        har_entry(PRODUCTS_PATH),
    ])
    cookies = tmp_path / "cookies.txt"
    cookies.write_text(
        f"{cookie_domain}\tFALSE\t/\tTRUE\t4102444800\tSID\tsecret\n",
        encoding="utf-8",
    )
    cookies.chmod(0o600)
    with pytest.raises(MissingSession, match="domain/path/expiry"):
        seed_from_files(har, cookies)


def test_transport_ignores_environment_ca_bundles(tmp_path, monkeypatch):
    malicious_ca = tmp_path / "attacker.pem"
    malicious_ca.write_text("not a CA", encoding="ascii")
    for name in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE"):
        monkeypatch.setenv(name, str(malicious_ca))

    seed = SessionSeed(
        "https://web-node2.online.sberbank.ru",
        "https://web2.online.sberbank.ru",
        cookies=None,  # type: ignore[arg-type]
        observed_headers={},
    )
    session = _make_session(seed)
    try:
        import certifi

        assert session.verify == certifi.where()  # type: ignore[attr-defined]
        assert session.verify != str(malicious_ca)  # type: ignore[attr-defined]
        from curl_cffi import CurlOpt

        assert session.curl_options[CurlOpt.PROXY] == ""  # type: ignore[attr-defined]
    finally:
        session.close()


def test_impersonation_follows_client_hints_before_overridden_ua():
    assert _impersonation_profile({
        "user-agent": "Mobile Safari/604.1",
        "sec-ch-ua": '"Google Chrome";v="149", "Chromium";v="149"',
    }) == "chrome146"
    assert _impersonation_profile({"user-agent": "Mozilla/5.0 (iPhone) Safari/604.1"}) == "safari184_ios"
