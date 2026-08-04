from __future__ import annotations

import asyncio
from dataclasses import asdict
from datetime import date
from decimal import Decimal

import pytest

from sber_unofficial import (
    Account,
    AccountsAPI,
    AsyncSberClient,
    BankAccount,
    BankCard,
    BankPortfolio,
    Card,
    CardsAPI,
    Products,
    TransferDraft,
)
from sber_unofficial.models import parse_products


def _account(id_: str, *, kind: str = "ctaccount") -> Account:
    return Account(id_, f"Account {id_}", id_[-4:], "active", False, False, None, kind)


def _card(id_: str, account_id: str | None = None) -> Card:
    return Card(
        id_,
        f"Card {id_}",
        id_[-4:],
        "debit",
        "active",
        False,
        False,
        False,
        None,
        None,
        account_id,
        None,
    )


def test_parser_keeps_both_account_kinds_and_links_only_unique_ctaccount():
    payload = {
        "body": {"sections": {"technicalSection": {"sectionProductData": {
            "ctaccounts": {"data": [
                {"id": 10, "number": "same", "name": "First"},
                {"id": 11, "number": "same", "name": "Duplicate"},
                {"id": 12, "number": "unique", "name": "Current"},
            ]},
            "accounts": {"data": [
                {"id": 20, "number": "saving", "name": "Savings"},
            ]},
            "cardsInWallet": {"data": [
                {"id": 30, "number": "0030", "isCTA": True, "cardAccount": "same"},
                {"id": 31, "number": "0031", "isCTA": True, "cardAccount": "unique"},
            ]},
        }}}},
    }

    accounts, cards = parse_products(payload)

    assert [account.kind for account in accounts] == [
        "ctaccount", "ctaccount", "ctaccount", "account"
    ]
    assert cards[0].account_id is None
    assert cards[1].account_id == "12"


def test_card_resolves_ctaccount_even_when_a_plain_account_shares_its_id():
    raw = Products(
        (_account("10"), _account("10", kind="account")),
        (_card("4004", "10"),),
    )
    portfolio = BankPortfolio(raw, object())

    ctaccount = portfolio.accounts[0]
    assert ctaccount.kind == "ctaccount"
    assert portfolio.cards[0].account is ctaccount
    assert ctaccount.cards == (portfolio.cards[0],)


def test_bound_products_have_relations_methods_and_safe_serialization():
    marker = object()

    class OperationsSpy:
        def __init__(self):
            self.calls = []

        async def list(self, **kwargs):
            self.calls.append(("list", kwargs))
            return [marker]

        def iter(self, **kwargs):
            self.calls.append(("iter", kwargs))

            async def generate():
                yield marker

            return generate()

    class CardsSpy:
        def __init__(self):
            self.calls = []

        async def rename(self, card_id, name):
            self.calls.append((card_id, name))

    class TransfersSpy:
        def __init__(self):
            self.calls = []
            self.prepared = object()

        async def start(self):
            draft = TransferDraft("pid", "me2meCreate", "transferRequisites", (), ())
            self.calls.append(("start", draft))
            return draft

        async def prepare(self, draft, **kwargs):
            self.calls.append(("prepare", draft, kwargs))
            return self.prepared

    class Client:
        operations = OperationsSpy()
        cards = CardsSpy()
        transfers = TransfersSpy()

    raw = Products(
        (_account("1001"), _account("2002", kind="account"), _account("3003")),
        (_card("4004", "1001"), _card("5005", "1001"), _card("6006")),
    )
    client = Client()
    portfolio = BankPortfolio(raw, client)

    assert isinstance(portfolio.cards[0], BankCard)
    assert isinstance(portfolio.cards[0], Card)
    assert isinstance(portfolio.accounts[0], BankAccount)
    assert isinstance(portfolio.accounts[0], Account)
    assert portfolio.raw is raw
    assert portfolio.cards[0].account is portfolio.accounts[0]
    assert portfolio.accounts[0].cards == portfolio.cards[:2]
    assert portfolio.accounts[1].cards == ()
    assert portfolio.cards[2].account is None
    assert portfolio.accounts[0].operation_resource == "ct-account:1001"
    assert portfolio.accounts[1].operation_resource == "account:2002"
    assert portfolio.cards[0].operation_resource == "card:4004"
    assert portfolio.accounts[0].transfer_resource == "transactionAccount:1001"
    assert portfolio.accounts[1].transfer_resource == "account:2002"
    assert portfolio.cards[0].transfer_resource == "card:4004"
    assert set(asdict(portfolio.cards[0])) == {
        "id", "name", "last4", "type", "state", "hidden", "arrested",
        "is_main", "balance", "balance_source", "account_id", "account_balance",
    }

    async def scenario():
        assert await portfolio.cards[0].operations(
            limit=10, from_=date(2026, 1, 1)
        ) == [marker]
        assert [item async for item in portfolio.accounts[0].iter_operations()] == [marker]
        await portfolio.cards[0].rename("Main")
        prepared = await portfolio.cards[0].transfer_to(
            portfolio.accounts[1],
            Decimal("10.50"),
            payment_purpose="Между своими продуктами",
        )
        assert prepared is client.transfers.prepared
        prepared = await portfolio.accounts[0].transfer_to(
            portfolio.cards[2],
            Decimal("1"),
        )
        assert prepared is client.transfers.prepared

        other = BankPortfolio(raw, Client())
        with pytest.raises(ValueError, match="разным клиентам"):
            await portfolio.cards[0].transfer_to(other.accounts[0], Decimal("1"))

    asyncio.run(scenario())
    assert client.operations.calls[0][1]["resource"] == "card:4004"
    assert client.operations.calls[1][1]["resource"] == "ct-account:1001"
    assert client.cards.calls == [("4004", "Main")]
    assert [call[0] for call in client.transfers.calls] == [
        "start", "prepare", "start", "prepare"
    ]
    assert client.transfers.calls[1][2] == {
        "source_id": "card:4004",
        "destination_id": "account:2002",
        "amount": Decimal("10.50"),
        "currency": "RUB",
        "payment_purpose": "Между своими продуктами",
    }
    assert client.transfers.calls[3][2]["source_id"] == "transactionAccount:1001"
    assert client.transfers.calls[3][2]["destination_id"] == "card:6006"


def test_client_and_resource_shortcuts_return_bound_snapshot():
    raw = Products((_account("1001"),), (_card("4004", "1001"),))

    class ProductsSpy:
        def __init__(self):
            self.force_updates = []

        async def get(self, *, force_update=False):
            self.force_updates.append(force_update)
            return raw

    client = object.__new__(AsyncSberClient)
    client.products = ProductsSpy()
    client.cards = CardsAPI(client)
    client.accounts = AccountsAPI(client)

    async def scenario():
        portfolio = await client.portfolio()
        cards = await client.cards.list(force_update=True)
        accounts = await client.accounts.list()
        assert isinstance(portfolio, BankPortfolio)
        assert isinstance(cards[0], BankCard)
        assert isinstance(accounts[0], BankAccount)

    asyncio.run(scenario())
    assert client.products.force_updates == [False, True, False]
