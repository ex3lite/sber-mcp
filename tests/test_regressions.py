"""Regressions for verified bug-hunt findings (A5, A8, A11, A12, A13, A20)."""

from decimal import Decimal
from http.cookiejar import Cookie

import pytest

from sber_unofficial.models import (
    Money,
    ParseError,
    _money,
    operation_sort_key,
    parse_operations,
    parse_products,
)
from sber_unofficial.resources import _transfer_resources
from sber_unofficial.session import _cookie_to_record


def _products(section: dict) -> dict:
    return {"body": {"sections": {"technicalSection": {"sectionProductData": section}}}}


def test_a5_one_malformed_optional_amount_does_not_discard_the_page():
    payload = {
        "success": True,
        "body": {
            "operations": [
                {
                    "uohId": "op-1",
                    "operationAmount": {"amount": "-12.50", "currencyCode": "RUB"},
                    "tips": {"amount": "—"},          # garbage optional field
                    "commission": {"amount": "oops"},
                },
                {"uohId": "op-2", "operationAmount": {"amount": "1.00", "currencyCode": "RUB"}},
            ]
        },
    }
    ops = parse_operations(payload)
    assert [op.id for op in ops] == ["op-1", "op-2"]
    assert ops[0].amount == Money(Decimal("-12.50"), "RUB")
    assert ops[0].tips is None and ops[0].commission is None


def test_a5_malformed_core_amount_still_raises():
    payload = {"success": True, "body": {"operations": [
        {"uohId": "op-1", "operationAmount": {"amount": "—"}},
    ]}}
    with pytest.raises(ParseError):
        parse_operations(payload)


def test_a8_non_list_product_data_raises_parseerror_not_typeerror():
    with pytest.raises(ParseError):
        parse_products(_products({"ctaccounts": {"data": 5}}))
    with pytest.raises(ParseError):
        parse_products(_products({"cardsInWallet": {"data": True}}))


def test_a11_mixed_format_dates_sort_without_error_and_in_order():
    iso_feb = "2026-02-01T00:00:00+03:00"
    iso_jan = "2026-01-31T00:00:00+03:00"
    unparseable = "31.01.2026T00:00:00.000"           # millisecond suffix -> raw fallback
    # No TypeError mixing aware ISO with the fallback, and newest-first is correct.
    ordered = sorted([iso_jan, unparseable, iso_feb], key=operation_sort_key, reverse=True)
    assert ordered[0] == iso_feb
    assert ordered[-1] == unparseable                  # unparseable sorts oldest


def test_a12_valueless_cookie_becomes_empty_string():
    cookie = Cookie(
        version=0, name="TS01", value=None, port=None, port_specified=False,
        domain="online.sberbank.ru", domain_specified=True, domain_initial_dot=False,
        path="/", path_specified=True, secure=True, expires=None, discard=True,
        comment=None, comment_url=None, rest={}, rfc2109=False,
    )
    assert _cookie_to_record(cookie).value == ""


def test_a13_transfer_resource_name_redacts_embedded_pan():
    references = {"fromResource": {"items": [
        {"value": "card:abc", "properties": {
            "type": "card", "name": "Карта 4111 1111 1111 1111", "currency": "RUB",
        }},
    ]}}
    (resource,) = _transfer_resources(references, "fromResource")
    assert "4111 1111 1111" not in resource.name
    assert resource.name.endswith("1111")


def test_a20_currency_null_falls_back_and_list_is_not_stringified():
    assert _money({"amount": "10", "currencyCode": None, "currency": "USD"}).currency == "USD"
    assert _money({"amount": "10", "currencyCode": ["RUB", "USD"]}).currency == ""
    assert _money({"amount": "10", "currencyCode": {"code": "EUR"}}).currency == "EUR"
