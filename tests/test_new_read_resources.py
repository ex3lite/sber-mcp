"""Read resources added from real (HAR-verified) shapes — synthetic fixtures only.

operation/details, card info+limits, and PFM amounts. No real data appears here.
"""

from __future__ import annotations

import asyncio
from datetime import date
from decimal import Decimal

import pytest

from sber_unofficial._http import (
    CARD_INFO_PATH,
    OPERATION_DETAILS_PATH,
    PFM_AMOUNTS_PATH,
    READ_PATHS,
)
from sber_unofficial.models import (
    Money,
    parse_card_info,
    parse_operation_details,
    parse_pfm_amounts,
)
from sber_unofficial.resources import AnalyticsAPI, CardsAPI, OperationsAPI


class FakeClient:
    """Records the (path, payload) sent and returns a preset envelope."""

    def __init__(self, response):
        self._response = response
        self.calls: list[tuple] = []

    async def _post(self, path, payload):
        self.calls.append((path, payload))
        return self._response


# ── synthetic fixtures (shapes match the real endpoints; values are made up) ──

OP_DETAILS = {"success": True, "body": {
    "uohId": "op-uuid-1", "form": "PAYMENT", "statementAvailable": True,
    "state": {"name": "Выполнено", "description": "по карте", "category": "COMPLETED"},
    "header": {"title": "Оплата", "operationAmount": {"amount": -1234.56, "currencyCode": "RUB"}},
    "fields": [
        {"name": "Категория", "type": "TEXT", "value": "Кафе"},
        {"name": "Сумма", "type": "AMOUNT", "value": {"amount": -1234.56, "currencyCode": "RUB"}},
        {"name": "Пусто", "type": "TEXT", "value": None},
    ],
}}

CARD_INFO = {"success": True, "body": {"cardDetails": {"cards": [{
    "id": 12345, "name": "Зарплатная", "number": "4111 1111 1111 1111",
    "state": "ACTIVE", "cardHolder": "IVAN IVANOV", "paySystemType": "VISA", "expireDate": "12/28",
    "limits": {
        "purchaseLimit": {"amount": "300000.00", "currency": {"code": "RUB", "name": "руб."}},
        "availableLimit": {"amount": "84250.17", "currency": {"code": "RUB", "name": "руб."}},
        "availableTotalLimit": {"amount": "84250.17", "currency": {"code": "RUB", "name": "руб."}},
    },
    "creditType": {
        "creditLimit": {"amount": "120000.00", "currency": {"code": "RUB", "name": "руб."}},
        "creditOwnSum": {"amount": "0.00", "currency": {"code": "RUB", "name": "руб."}},
        "creditDebt": {"amount": "15000.00", "currency": {"code": "RUB", "name": "руб."}},
        "creditMinPayment": {"amount": "3000.00", "currency": {"code": "RUB", "name": "руб."}},
        "creditMinPaymentDate": "2026-09-01",
    },
}]}}}

PFM = {"success": True, "body": {"amounts": [{
    "from": "2026-08-01T00:00:00+03:00", "to": "2026-08-31T23:59:59+03:00", "incomeType": "outcome",
    "nationalAmount": {"amount": "50000.00", "currency": "RUB"},
    "visibleAmount": {"amount": "50000.00", "currency": "RUB"},
    "categoryAmounts": [
        {"id": 1, "name": "Кафе и рестораны", "externalId": "CAFE",
         "nationalAmount": {"amount": "12000.00", "currency": "RUB"},
         "visibleAmount": {"amount": "12000.00", "currency": "RUB"},
         "countOperations": 8, "countHiddenOperations": 0},
    ],
    "productAmounts": [],
}]}}


# ── parsers ───────────────────────────────────────────────────────────────────

def test_parse_operation_details():
    d = parse_operation_details(OP_DETAILS)
    assert d.uoh_id == "op-uuid-1"
    assert d.title == "Оплата" and d.state == "COMPLETED" and d.statement_available is True
    assert d.amount == Money(Decimal("-1234.56"), "RUB")
    assert d.fields[0].name == "Категория" and d.fields[0].value == "Кафе"
    assert d.fields[1].value == Money(Decimal("-1234.56"), "RUB")
    assert d.fields[2].value is None


def test_parse_card_info_keeps_only_last4_never_full_pan():
    cards = parse_card_info(CARD_INFO)
    assert len(cards) == 1
    c = cards[0]
    assert c.id == "12345" and c.last4 == "1111"
    # the full PAN must never survive into any field of the parsed object
    assert "4111111111111111" not in repr(c)
    assert c.limits.available == Money(Decimal("84250.17"), "RUB")
    assert c.limits.purchase == Money(Decimal("300000.00"), "RUB")
    assert c.credit is not None
    assert c.credit.limit == Money(Decimal("120000.00"), "RUB")
    assert c.credit.debt == Money(Decimal("15000.00"), "RUB")
    assert c.credit.min_payment_date == "2026-09-01"


def test_parse_pfm_amounts():
    a = parse_pfm_amounts(PFM)
    assert len(a.periods) == 1
    p = a.periods[0]
    assert p.income_type == "outcome"
    assert p.national_amount == Money(Decimal("50000.00"), "RUB")
    cat = p.categories[0]
    assert cat.name == "Кафе и рестораны" and cat.external_id == "CAFE"
    assert cat.national_amount == Money(Decimal("12000.00"), "RUB")
    assert cat.count_operations == 8


# ── resources (request construction + validation) ─────────────────────────────

def test_operation_details_sends_uohid():
    client = FakeClient(OP_DETAILS)
    d = asyncio.run(OperationsAPI(client).details("op-uuid-1"))
    assert client.calls == [(OPERATION_DETAILS_PATH, {"uohId": "op-uuid-1"})]
    assert d.uoh_id == "op-uuid-1"


def test_operation_details_rejects_bad_id():
    api = OperationsAPI(FakeClient(OP_DETAILS))
    for bad in ["", "has space", "x" * 200, None]:
        with pytest.raises((ValueError, TypeError)):
            asyncio.run(api.details(bad))  # type: ignore[arg-type]


def test_card_info_sends_string_ids_and_limits_helper():
    client = FakeClient(CARD_INFO)
    api = CardsAPI(client)
    cards = asyncio.run(api.info(12345))
    assert client.calls[-1] == (CARD_INFO_PATH, {"cardIds": ["12345"]})
    assert cards[0].last4 == "1111"
    limits = asyncio.run(api.limits(12345))
    assert limits is not None and limits.available == Money(Decimal("84250.17"), "RUB")


def test_card_info_rejects_bad_ids():
    api = CardsAPI(FakeClient(CARD_INFO))
    with pytest.raises(ValueError):
        asyncio.run(api.info())          # no ids
    with pytest.raises(ValueError):
        asyncio.run(api.info("abc"))     # non-numeric


def test_analytics_amounts_builds_request_and_parses():
    client = FakeClient(PFM)
    a = asyncio.run(AnalyticsAPI(client).amounts(
        from_=date(2026, 8, 1), to=date(2026, 8, 31), income_type="outcome"))
    path, body = client.calls[-1]
    assert path == PFM_AMOUNTS_PATH
    assert body["filter"]["from"] == "2026-08-01T00:00:00+03:00"
    assert body["filter"]["to"] == "2026-08-31T23:59:59+03:00"
    assert body["filter"]["incomeType"] == "outcome"
    assert body["filter"]["betweenOwnFilter"] == "on"
    assert body["display"]["showCategoryAmounts"] is True
    assert a.periods[0].categories[0].external_id == "CAFE"


def test_analytics_rejects_bad_args():
    api = AnalyticsAPI(FakeClient(PFM))
    with pytest.raises(ValueError):
        asyncio.run(api.amounts(from_=date(2026, 8, 1), to=date(2026, 8, 31), income_type="both"))
    with pytest.raises(ValueError):
        asyncio.run(api.amounts(from_=date(2026, 8, 31), to=date(2026, 8, 1)))  # from_ > to


def test_new_read_paths_are_in_allowlist():
    assert {OPERATION_DETAILS_PATH, CARD_INFO_PATH, PFM_AMOUNTS_PATH} <= READ_PATHS
