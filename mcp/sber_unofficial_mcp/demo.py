"""Offline demo portfolio — lets someone try the server without a bank account.

Every value here is invented. Nothing in this file came from a real account, and
demo mode never opens a socket: the tools run against these objects instead of a
client. That is the whole point — the first screen of the README should be
reproducible by a stranger who has no relationship with the bank at all.

The objects are the SDK's own models, so the tool serialisers (`_card_out`,
`_operation_out`, …) run unmodified and the demo cannot drift into a shape the
real path never produces.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from decimal import Decimal
from types import SimpleNamespace
from typing import Any

from sber_unofficial.entities import BankPortfolio
from sber_unofficial.models import (MOSCOW, Account, Card, Money, Operation,
                                    OperationsPage, Products, Resource)


def _rub(amount: str) -> Money:
    return Money(Decimal(amount), "RUB")


# Ids are deliberately unmistakable. A real product id is numeric, so anything
# that leaks a demo id into a bug report is obvious at a glance.
_ACCOUNT = Account(
    id="demo-account-1", name="Накопительный счёт", last4="7788",
    state="OPENED", hidden=False, arrested=False, balance=_rub("152340.00"),
    kind="ctaccount",
)

_CARDS = (
    Card(id="demo-card-1", name="Зарплатная", last4="4821", type="debit",
         state="ACTIVE", hidden=False, arrested=False, is_main=True,
         balance=_rub("84213.55"), balance_source="card",
         account_id="demo-account-1", account_balance=_rub("84213.55")),
    Card(id="demo-card-2", name="Для подписок", last4="1907", type="debit",
         state="ACTIVE", hidden=False, arrested=False, is_main=False,
         balance=_rub("3150.00"), balance_source="card",
         account_id="demo-account-1", account_balance=_rub("84213.55")),
)

_PRODUCTS = Products(accounts=(_ACCOUNT,), cards=_CARDS)


def _op(days_ago: int, hhmm: str, merchant: str, description: str,
        amount: str, *, card: str = "demo-card-1", income: bool = False) -> Operation:
    """One synthetic operation, dated relative to today.

    Relative rather than fixed: a demo whose newest transaction is months old
    reads as broken software rather than as sample data.
    """
    hour, minute = (int(part) for part in hhmm.split(":"))
    when = (datetime.now(MOSCOW) - timedelta(days=days_ago)).replace(
        hour=hour, minute=minute, second=0, microsecond=0)
    card_res = Resource(type="card", id=card)
    return Operation(
        id=f"demo-op-{days_ago}-{hhmm.replace(':', '')}",
        date=when.isoformat(),
        form="RUR", type="RUR_PAYMENT" if not income else "RUR_INCOME",
        classification_code="", creation_channel="DEMO",
        state="EXECUTED", state_name="Исполнено", state_description="",
        merchant=merchant, description=description,
        amount=_rub(amount), billing_amount=_rub(amount), national_amount=_rub(amount),
        commission=_rub("0.00"), tips=None, refusal_reason="",
        from_resource=None if income else card_res,
        to_resource=card_res if income else None,
        scope_card_ids=(card,), is_financial=True, is_hidden=False,
    )


# Newest first — the order the real operations feed returns.
def _operations() -> tuple[Operation, ...]:
    return (
        _op(0, "19:42", "Пятёрочка", "Покупка, продукты", "-1284.30"),
        _op(1, "08:15", "Яндекс Go", "Поездка", "-437.00"),
        _op(1, "20:03", "Кинотеатр Октябрь", "Билеты, 2 шт.", "-1100.00", card="demo-card-2"),
        _op(3, "12:30", "Аптека Вита", "Покупка", "-612.90"),
        _op(4, "11:00", "ООО «Ромашка»", "Зарплата за первую половину месяца", "62500.00", income=True),
        _op(6, "09:21", "Мосэнергосбыт", "Оплата электроэнергии", "-2340.15"),
        _op(8, "18:55", "Wildberries", "Покупка", "-3890.00", card="demo-card-2"),
        _op(11, "13:12", "Кофейня «Сурок»", "Покупка", "-410.00"),
    )


class _DemoOperations:
    """The read surface `sber_operations` / `sber_operations_page` actually use."""

    async def list(self, resource: str | None = None, limit: int = 30,
                   from_: Any = None, to: Any = None, max_pages: int = 3) -> list[Operation]:
        # ponytail: filters ignored — the demo has one small fixed feed and
        # honouring resource/date ranges here would only duplicate the parser.
        return list(_operations()[:limit])

    async def page(self, resource: str | None = None, offset: int = 0, limit: int = 30,
                   from_: Any = None, to: Any = None) -> OperationsPage:
        ops = _operations()
        chunk = ops[offset:offset + limit]
        nxt = offset + limit if offset + limit < len(ops) else None
        return OperationsPage(operations=tuple(chunk), next_offset=nxt)


class DemoClient:
    """Duck-typed stand-in for AsyncSberClient covering only the read paths.

    `bundle.antifraud_deviceprint is None` makes `_capabilities()` report writes
    as unavailable without a special case — the same answer the real client gives
    for a profile that cannot mutate.
    """

    def __init__(self) -> None:
        self.operations = _DemoOperations()
        self.bundle = SimpleNamespace(antifraud_deviceprint=None)

    async def portfolio(self, force_update: bool = False) -> BankPortfolio:
        return BankPortfolio(_PRODUCTS, self)          # type: ignore[arg-type]

    async def aclose(self) -> None:
        return None
