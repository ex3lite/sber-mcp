"""Offline parser for SberBank Online HAR files. Makes no network requests, but
importing it pulls the package (and therefore certifi/curl-cffi); it is no longer
stdlib-only. Run as ``python -m sber_unofficial.har <file.har>`` or ``--self-test``.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import tempfile
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from ._http import OPERATIONS_PATH, PRODUCTS_PATH
from .models import (
    Account,
    Card,
    CardLedgerEntry,
    Money,
    Operation,
    ParseError,
    _id,
    _jsonable,
    _mapping,
    _optional_mapping,
    _write_private_json,
    operation_sort_key,
    parse_operations,
    parse_products,
)


def _json_content(entry: Mapping[str, Any]) -> Mapping[str, Any] | None:
    response = _optional_mapping(entry.get("response"))
    content = _optional_mapping(response.get("content"))
    text = content.get("text")
    if not isinstance(text, str):
        return None
    if content.get("encoding") == "base64":
        try:
            text = base64.b64decode(text).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
    try:
        value = json.loads(text)
    except (UnicodeDecodeError, ValueError):
        return None
    return value if isinstance(value, Mapping) else None


def _request_scopes(entry: Mapping[str, Any]) -> list[str]:
    request = _optional_mapping(entry.get("request"))
    post_data = _optional_mapping(request.get("postData"))
    text = post_data.get("text")
    if not isinstance(text, str):
        return []
    try:
        value = json.loads(text)
    except ValueError:
        return []
    scopes = value.get("usedResource", []) if isinstance(value, Mapping) else []
    if isinstance(scopes, str):
        return [scopes]
    return [_id(scope) for scope in scopes if scope is not None] if isinstance(scopes, list) else []


def _is_sber_url(url: Any) -> bool:
    try:
        parsed = urlsplit(_id(url))
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    return parsed.scheme == "https" and (host == "online.sberbank.ru" or host.endswith(".online.sberbank.ru"))


def _signed_money(value: Money | None, direction: str) -> Money | None:
    if value is None:
        return None
    amount = abs(value.amount)
    return Money(-amount if direction == "out" else amount, value.currency)


def _ledger(operations: Iterable[Operation]) -> list[CardLedgerEntry]:
    entries: dict[tuple[str, str, str], CardLedgerEntry] = {}
    for operation in operations:
        direct_cards: set[str] = set()
        for resource, direction in ((operation.from_resource, "out"), (operation.to_resource, "in")):
            if not resource or resource.type != "card":
                continue
            direct_cards.add(resource.id)
            entry = CardLedgerEntry(operation.id, resource.id, direction, _signed_money(operation.amount, direction))
            entries[(operation.id, resource.id, direction)] = entry

        for card_id in sorted(set(operation.scope_card_ids) - direct_cards):
            if operation.amount is None:
                direction = "unknown"
            elif operation.amount.amount < 0:
                direction = "out"
            elif operation.amount.amount > 0:
                direction = "in"
            else:
                direction = "neutral"
            entry = CardLedgerEntry(operation.id, card_id, direction, operation.amount)
            entries[(operation.id, card_id, direction)] = entry
    return list(entries.values())


def parse_har(har: Mapping[str, Any]) -> dict[str, Any]:
    """Parse all cached responses in a HAR; request headers/cookies are deliberately ignored."""
    log = _mapping(har.get("log"), "HAR log")
    entries = log.get("entries", [])
    if not isinstance(entries, list):
        raise ParseError("HAR log.entries: ожидался массив")

    accounts_by_id: dict[str, Account] = {}
    cards_by_id: dict[str, Card] = {}
    operations_by_id: dict[str, Operation] = {}
    ledger_by_key: dict[tuple[str, str, str], CardLedgerEntry] = {}
    matched = {"products": 0, "operations": 0, "missing_content": 0}

    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        request = _optional_mapping(entry.get("request"))
        if str(request.get("method", "")).upper() != "POST":
            continue
        if not _is_sber_url(request.get("url")):
            continue
        path = urlsplit(_id(request.get("url"))).path
        if path not in (PRODUCTS_PATH, OPERATIONS_PATH):
            continue
        payload = _json_content(entry)
        if payload is None:
            matched["missing_content"] += 1
            continue
        success = payload.get("success")
        if not (success is True or success == "true"):
            continue
        if path == PRODUCTS_PATH:
            matched["products"] += 1
            accounts, cards = parse_products(payload)
            accounts_by_id.update((account.id, account) for account in accounts if account.id)
            cards_by_id.update((card.id, card) for card in cards if card.id)
        else:
            matched["operations"] += 1
            for operation in parse_operations(payload, _request_scopes(entry)):
                if operation.id:
                    for ledger_entry in _ledger([operation]):
                        key = (ledger_entry.operation_id, ledger_entry.card_id, ledger_entry.direction)
                        ledger_by_key[key] = ledger_entry
                    previous = operations_by_id.get(operation.id)
                    if previous:
                        operation = replace(
                            operation,
                            scope_card_ids=tuple(
                                sorted(set(previous.scope_card_ids) | set(operation.scope_card_ids))
                            ),
                        )
                    operations_by_id[operation.id] = operation

    operations = sorted(
        operations_by_id.values(),
        key=lambda item: operation_sort_key(item.date),
        reverse=True,
    )
    return {
        "cards": list(cards_by_id.values()),
        "accounts": list(accounts_by_id.values()),
        "operations": operations,
        "card_ledger": list(ledger_by_key.values()),
        "capture": matched,
    }


def self_test() -> None:
    products = {
        "success": True,
        "body": {"sections": {"technicalSection": {"sectionProductData": {
            "ctaccounts": {"data": [{"id": 10, "name": "Счёт", "number": "•• 1111", "balance": {"amount": "100.25", "currency": {"code": "RUB"}}}]},
            "cardsInWallet": {"data": [
                {"id": 20, "name": "Карта", "number": "1234 5678 9012 3456", "type": "debit", "state": "active", "availableLimit": {"amount": "90.25", "currency": {"code": "RUB"}}},
                {"id": 21, "name": "Дочерняя", "number": "9999", "isCTA": True, "cardAccount": "•• 1111", "availableTotalLimit": {"amount": 100.25, "currency": {"code": "RUB"}}},
            ]},
        }}}}
    }
    operations = {"success": True, "body": {"operations": [{
        "uohId": "op-1", "date": "13.07.2026T12:34:56", "form": "ExtCardPayment",
        "state": {"category": "executed", "name": "FINANCIAL"}, "correspondent": "Магазин 4111 1111 1111 1111",
        "operationAmount": {"amount": -12.5, "currencyCode": "RUB"},
        "fromResource": {"id": "card:20"}, "isFinancial": True,
    }]}}
    accounts, cards = parse_products(products)
    parsed = parse_operations(operations, ["card:20"])
    assert accounts[0].balance == Money(Decimal("100.25"), "RUB")
    assert cards[0].last4 == "3456" and cards[0].balance_source == "availableLimit"
    assert cards[1].account_id == "10" and cards[1].balance_source == "availableTotalLimit"
    assert parsed[0].amount == Money(Decimal("-12.5"), "RUB")
    assert parsed[0].date == "2026-07-13T12:34:56+03:00" and parsed[0].scope_card_ids == ("20",)
    assert parsed[0].merchant == "Магазин •••• 1111"
    har = {"log": {"entries": [
        {
            "request": {"method": "POST", "url": f"https://web-node2.online.sberbank.ru{PRODUCTS_PATH}", "headers": [{"name": "Cookie", "value": "SECRET"}]},
            "response": {"content": {"text": json.dumps(products, ensure_ascii=False)}},
        },
        {
            "request": {"method": "POST", "url": f"https://web-node2.online.sberbank.ru{OPERATIONS_PATH}", "postData": {"text": '{"usedResource":["card:20"]}'}, "headers": [{"name": "Authorization", "value": "SECRET"}]},
            "response": {"content": {"text": json.dumps(operations, ensure_ascii=False)}},
        },
    ]}}
    serialized = json.dumps(_jsonable(parse_har(har)), ensure_ascii=False)
    assert "SECRET" not in serialized and "1234 5678 9012 3456" not in serialized and "4111 1111 1111 1111" not in serialized
    assert _is_sber_url("https://web-node2.online.sberbank.ru/x")
    assert not _is_sber_url("http://online.sberbank.ru/x")
    assert not _is_sber_url("https://online.sberbank.ru.evil.example/x")
    snapshot = parse_har(har)
    assert snapshot["card_ledger"][0].direction == "out"
    assert snapshot["card_ledger"][0].amount == Money(Decimal("-12.5"), "RUB")
    transfer = parse_operations({"body": {"operations": [{
        "uohId": "op-2", "operationAmount": {"amount": -5, "currencyCode": "RUB"},
        "fromResource": {"id": "card:20"}, "toResource": {"id": "card:21"},
    }]}})
    ledger = _ledger(transfer)
    assert {(item.card_id, item.direction, item.amount.amount)
            for item in ledger if item.amount is not None} == {
        ("20", "out", Decimal("-5")), ("21", "in", Decimal("5"))
    }
    scoped_har = {"log": {"entries": [
        {
            "request": {"method": "POST", "url": f"https://web-node2.online.sberbank.ru{OPERATIONS_PATH}", "postData": {"text": '{"usedResource":["card:A"]}'}},
            "response": {"content": {"text": json.dumps({"success": True, "body": {"operations": [{"uohId": "same", "operationAmount": {"amount": -5, "currencyCode": "RUB"}}]}})}},
        },
        {
            "request": {"method": "POST", "url": f"https://web-node2.online.sberbank.ru{OPERATIONS_PATH}", "postData": {"text": '{"usedResource":["card:B"]}'}},
            "response": {"content": {"text": json.dumps({"success": True, "body": {"operations": [{"uohId": "same", "operationAmount": {"amount": 5, "currencyCode": "RUB"}}]}})}},
        },
    ]}}
    scoped_ledger = parse_har(scoped_har)["card_ledger"]
    assert {(item.card_id, item.direction, item.amount.amount) for item in scoped_ledger} == {
        ("A", "out", Decimal("-5")), ("B", "in", Decimal("5"))
    }
    with tempfile.TemporaryDirectory() as directory:
        victim = Path(directory, "victim")
        victim.write_text("safe", encoding="utf-8")
        result = Path(directory, "result.json")
        result.symlink_to(victim)
        _write_private_json(result, {"ok": True})
        assert victim.read_text(encoding="utf-8") == "safe" and not result.is_symlink()
        assert result.stat().st_mode & 0o777 == 0o600
    print("ok")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("har", nargs="?", type=Path, help="HAR exported with response content")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    if not args.har:
        parser.error("укажите HAR-файл")

    with args.har.open(encoding="utf-8") as file:
        snapshot = parse_har(_mapping(json.load(file), "HAR"))
    output = args.har.with_suffix(args.har.suffix + ".sber.json")
    _write_private_json(output, snapshot)
    print(output)


if __name__ == "__main__":
    main()
