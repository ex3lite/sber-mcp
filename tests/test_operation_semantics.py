from decimal import Decimal

from sber_unofficial import Money, Operation
from sber_unofficial.models import parse_operations


def test_operation_amount_is_transaction_and_resource_billing_amount_is_balance_after():
    payload = {
        "success": True,
        "body": {
            "operations": [
                {
                    "uohId": "fixture-operation",
                    "date": "15.01.2030T12:00:00",
                    "correspondent": "Fixture merchant",
                    "operationAmount": {"amount": -12.34, "currencyCode": "RUB"},
                    "nationalAmount": {"amount": -12.34, "currencyCode": "RUB"},
                    "billingAmount": {
                        "id": "fixture-card",
                        "name": "Fixture card",
                        "amount": 98765.43,
                        "currencyCode": "RUB",
                    },
                    "state": {"category": "executed"},
                }
            ]
        },
    }

    operation = parse_operations(payload)[0]

    assert operation.amount == Money(Decimal("-12.34"), "RUB")
    assert operation.balance_after == Money(Decimal("98765.43"), "RUB")
    assert operation.balance_after_resource_id == "fixture-card"
    assert operation.balance_after_resource_name == "Fixture card"
    # Keep the raw API-named field for backwards compatibility.
    assert operation.billing_amount == operation.balance_after


def test_plain_billing_amount_is_not_guessed_to_be_a_balance():
    payload = {
        "success": True,
        "body": {
            "operations": [
                {
                    "uohId": "fixture-operation",
                    "billingAmount": {"amount": "10.50", "currencyCode": "RUB"},
                    "state": {},
                }
            ]
        },
    }

    operation = parse_operations(payload)[0]

    assert operation.billing_amount == Money(Decimal("10.50"), "RUB")
    assert operation.balance_after is None
    assert operation.balance_after_resource_id is None
    assert operation.balance_after_resource_name is None


def test_legacy_operation_constructor_keeps_its_positional_contract():
    legacy_arguments = (
        "fixture-operation", "", "", "", "", "", "", "", "", "", "",
        None, None, None, None, None, "", None, None, (), None, False,
    )

    operation = Operation(*legacy_arguments)

    assert operation.balance_after is None
    assert operation.balance_after_resource_id is None
    assert operation.balance_after_resource_name is None
