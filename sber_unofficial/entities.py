"""Client-bound bank products built from one products snapshot."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import fields
from datetime import date, datetime
from decimal import Decimal
from typing import Protocol

from .models import (
    Account,
    Card,
    Operation,
    PreparedTransfer,
    Products,
    TransferDraft,
)


class _OperationsAPI(Protocol):
    async def list(
        self,
        *,
        resource: str | None = None,
        limit: int = 30,
        from_: date | datetime | None = None,
        to: date | datetime | None = None,
        max_pages: int = 100,
    ) -> list[Operation]: ...

    def iter(
        self,
        *,
        resource: str | None = None,
        limit: int = 30,
        from_: date | datetime | None = None,
        to: date | datetime | None = None,
        max_pages: int = 100,
    ) -> AsyncIterator[Operation]: ...


class _CardsAPI(Protocol):
    async def rename(self, card_id: str | int, name: str) -> None: ...


class _TransfersAPI(Protocol):
    async def start(self) -> TransferDraft: ...

    async def prepare(
        self,
        draft: TransferDraft,
        *,
        source_id: str,
        destination_id: str,
        amount: Decimal,
        currency: str = "RUB",
        payment_purpose: str = "",
    ) -> PreparedTransfer: ...


class _Client(Protocol):
    operations: _OperationsAPI
    cards: _CardsAPI
    transfers: _TransfersAPI


class _ProductMethods:
    __slots__ = ()

    _client: _Client

    @property
    def operation_resource(self) -> str:
        raise NotImplementedError

    @property
    def transfer_resource(self) -> str:
        raise NotImplementedError

    async def operations(
        self,
        *,
        limit: int = 30,
        from_: date | datetime | None = None,
        to: date | datetime | None = None,
        max_pages: int = 100,
    ) -> list[Operation]:
        return await self._client.operations.list(
            resource=self.operation_resource,
            limit=limit,
            from_=from_,
            to=to,
            max_pages=max_pages,
        )

    def iter_operations(
        self,
        *,
        limit: int = 30,
        from_: date | datetime | None = None,
        to: date | datetime | None = None,
        max_pages: int = 100,
    ) -> AsyncIterator[Operation]:
        return self._client.operations.iter(
            resource=self.operation_resource,
            limit=limit,
            from_=from_,
            to=to,
            max_pages=max_pages,
        )

    async def transfer_to(
        self,
        destination: BankCard | BankAccount,
        amount: Decimal,
        *,
        currency: str = "RUB",
        payment_purpose: str = "",
    ) -> PreparedTransfer:
        """Prepare a transfer; moving money still requires an explicit confirm()."""
        if not isinstance(destination, (BankCard, BankAccount)):
            raise TypeError("destination должен быть BankCard или BankAccount")
        if self._client is not destination._client:
            raise ValueError("source и destination принадлежат разным клиентам")

        draft = await self._client.transfers.start()
        return await self._client.transfers.prepare(
            draft,
            source_id=self.transfer_resource,
            destination_id=destination.transfer_resource,
            amount=amount,
            currency=currency,
            payment_purpose=payment_purpose,
        )


class BankAccount(Account, _ProductMethods):
    """Account snapshot with operations and cards resolved in the same portfolio."""

    __slots__ = ("_client", "_portfolio")
    _portfolio: "BankPortfolio"

    def __init__(self, raw: Account, client: _Client, portfolio: BankPortfolio):
        Account.__init__(
            self,
            **{field.name: getattr(raw, field.name) for field in fields(Account)},
        )
        object.__setattr__(self, "_client", client)
        object.__setattr__(self, "_portfolio", portfolio)

    @property
    def operation_resource(self) -> str:
        if self.kind == "ctaccount":
            return f"ct-account:{self.id}"
        if self.kind == "account":
            return f"account:{self.id}"
        raise ValueError(f"неизвестный kind счёта: {self.kind!r}")

    @property
    def transfer_resource(self) -> str:
        if self.kind == "ctaccount":
            return f"transactionAccount:{self.id}"
        if self.kind == "account":
            return f"account:{self.id}"
        raise ValueError(f"неизвестный kind счёта: {self.kind!r}")

    @property
    def cards(self) -> tuple[BankCard, ...]:
        return self._portfolio._cards_by_account.get(id(self), ())


class BankCard(Card, _ProductMethods):
    """Card snapshot with card actions and an optional resolved account."""

    __slots__ = ("_client", "_portfolio")
    _portfolio: "BankPortfolio"

    def __init__(self, raw: Card, client: _Client, portfolio: BankPortfolio):
        Card.__init__(
            self,
            **{field.name: getattr(raw, field.name) for field in fields(Card)},
        )
        object.__setattr__(self, "_client", client)
        object.__setattr__(self, "_portfolio", portfolio)

    @property
    def operation_resource(self) -> str:
        return f"card:{self.id}"

    @property
    def transfer_resource(self) -> str:
        return f"card:{self.id}"

    @property
    def account(self) -> BankAccount | None:
        """Account resolved from this product snapshot, not proof of bank-side absence."""
        return (
            self._portfolio._accounts_by_id.get(self.account_id)
            if self.account_id
            else None
        )

    async def rename(self, name: str) -> None:
        await self._client.cards.rename(self.id, name)


class BankPortfolio:
    """One consistent products snapshot with navigable card/account relations."""

    __slots__ = (
        "_raw",
        "_accounts",
        "_cards",
        "_accounts_by_id",
        "_cards_by_account",
    )

    def __init__(self, raw: Products, client: _Client):
        if not isinstance(raw, Products):
            raise TypeError("raw должен быть Products")
        self._raw = raw
        self._accounts = tuple(BankAccount(item, client, self) for item in raw.accounts)
        self._cards = tuple(BankCard(item, client, self) for item in raw.cards)

        # Only ctaccount ids ever appear as card.account_id (see parse_products),
        # so bucket by ctaccount id alone; an account with a colliding id must not
        # count as a duplicate and erase the real relation.
        account_buckets: dict[str, list[BankAccount]] = {}
        for account in self._accounts:
            if account.id and account.kind == "ctaccount":
                account_buckets.setdefault(account.id, []).append(account)
        self._accounts_by_id = {
            account_id: items[0]
            for account_id, items in account_buckets.items()
            if len(items) == 1
        }

        cards_by_account: dict[int, list[BankCard]] = {
            id(account): [] for account in self._accounts
        }
        for card in self._cards:
            resolved = card.account
            if resolved is not None:
                cards_by_account[id(resolved)].append(card)
        self._cards_by_account = {
            account_id: tuple(items)
            for account_id, items in cards_by_account.items()
        }

    @property
    def raw(self) -> Products:
        return self._raw

    @property
    def accounts(self) -> tuple[BankAccount, ...]:
        return self._accounts

    @property
    def cards(self) -> tuple[BankCard, ...]:
        return self._cards

    def __repr__(self) -> str:
        return f"BankPortfolio(accounts={len(self.accounts)}, cards={len(self.cards)})"


__all__ = ["BankAccount", "BankCard", "BankPortfolio"]
