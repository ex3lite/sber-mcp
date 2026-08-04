"""Typed public models and offline response parsers.

Domain dataclasses, the products/operations parsers, and the private JSON
serialisation and atomic-write helpers used by the CLI and the offline HAR
parser. This is the package's canonical home for the domain model.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Iterable, Mapping
from zoneinfo import ZoneInfo


MOSCOW = ZoneInfo("Europe/Moscow")
PAN_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ \u00a0-]?){12,18}\d(?!\d)")


class ParseError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Money:
    amount: Decimal
    currency: str


@dataclass(frozen=True, slots=True)
class Account:
    id: str
    name: str
    last4: str
    state: str
    hidden: bool
    arrested: bool
    balance: Money | None
    kind: str = "ctaccount"


@dataclass(frozen=True, slots=True)
class Card:
    id: str
    name: str
    last4: str
    type: str
    state: str
    hidden: bool
    arrested: bool
    is_main: bool
    balance: Money | None
    balance_source: str | None
    account_id: str | None
    account_balance: Money | None


@dataclass(frozen=True, slots=True)
class Resource:
    type: str
    id: str


@dataclass(frozen=True, slots=True)
class Operation:
    id: str
    date: str
    form: str
    type: str
    classification_code: str
    creation_channel: str
    state: str
    state_name: str
    state_description: str
    merchant: str
    description: str
    amount: Money | None
    billing_amount: Money | None
    national_amount: Money | None
    commission: Money | None
    tips: Money | None
    refusal_reason: str
    from_resource: Resource | None
    to_resource: Resource | None
    scope_card_ids: tuple[str, ...]
    is_financial: bool | None
    is_hidden: bool
    balance_after: Money | None = None
    balance_after_resource_id: str | None = None
    balance_after_resource_name: str | None = None


@dataclass(frozen=True, slots=True)
class CardLedgerEntry:
    operation_id: str
    card_id: str
    direction: str
    amount: Money | None


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ParseError(f"{name}: ожидался JSON object")
    return value


def _optional_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _id(value: Any) -> str:
    return "" if value is None else str(value)


def _luhn(number: str) -> bool:
    total = 0
    parity = len(number) % 2
    for index, char in enumerate(number):
        digit = int(char)
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _text(value: Any) -> str:
    text = _id(value)

    def redact(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group())
        return f"•••• {digits[-4:]}" if _luhn(digits) else match.group()

    return PAN_CANDIDATE.sub(redact, text)


def _decimal(value: Any) -> Decimal:
    if isinstance(value, bool) or value is None:
        raise ParseError("денежная сумма отсутствует или имеет неверный тип")
    try:
        result = Decimal(str(value).replace(",", "."))
    except InvalidOperation as error:
        raise ParseError(f"неверная денежная сумма: {value!r}") from error
    if not result.is_finite():
        raise ParseError(f"нефинитная денежная сумма: {value!r}")
    return result


def _money(value: Any) -> Money | None:
    if not isinstance(value, Mapping) or value.get("amount") is None:
        return None
    # or-chain so an explicit currencyCode:null falls back instead of becoming "".
    currency: Any = value.get("currencyCode") or value.get("currency") or ""
    if isinstance(currency, Mapping):
        currency = currency.get("code", "")
    return Money(_decimal(value["amount"]), currency if isinstance(currency, str) else "")


def _soft_money(value: Any) -> Money | None:
    """Optional amount fields tolerate a malformed value instead of aborting the page."""
    try:
        return _money(value)
    except ParseError:
        return None


def _data_list(section: Any, name: str) -> list:
    """A product section's ``data`` must be a list; a scalar there is a hard error."""
    data = _optional_mapping(section).get("data")
    if data is None:
        return []
    if not isinstance(data, list):
        raise ParseError(f"{name}.data: ожидался массив")
    return data


def operation_sort_key(date: str) -> datetime:
    """Timezone-aware comparable key for ``Operation.date`` (ISO on success, raw on
    parse failure); unparseable dates sort oldest so one bad value can't reorder the rest."""
    try:
        moment = datetime.fromisoformat(date)
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=MOSCOW)


def _last4(value: Any) -> str:
    digits = re.sub(r"\D", "", str(value or ""))
    return digits[-4:]


def _resource(value: Any) -> Resource | None:
    if not isinstance(value, Mapping) or not value.get("id"):
        return None
    raw = _id(value["id"])
    resource_type, separator, resource_id = raw.partition(":")
    return Resource(resource_type if separator else "unknown", resource_id if separator else raw)


def _operation_date(value: Any) -> str:
    raw = str(value or "")
    try:
        return datetime.strptime(raw, "%d.%m.%YT%H:%M:%S").replace(tzinfo=MOSCOW).isoformat()
    except ValueError:
        return raw


def parse_products(payload: Mapping[str, Any]) -> tuple[list[Account], list[Card]]:
    """Parse the product response used by region.products.cards."""
    data: Mapping[str, Any] = payload
    for key in ("body", "sections", "technicalSection", "sectionProductData"):
        data = _optional_mapping(data.get(key))

    raw_accounts = [
        *(("ctaccount", item) for item in _data_list(data.get("ctaccounts"), "ctaccounts")),
        *(("ctaccount", item) for item in _data_list(data.get("sharingCtAccounts"), "sharingCtAccounts")),
        *(("account", item) for item in _data_list(data.get("accounts"), "accounts")),
    ]
    raw_cards = _data_list(data.get("cardsInWallet"), "cardsInWallet")

    accounts: list[Account] = []
    accounts_by_number: dict[str, list[tuple[str, Money | None]]] = {}
    for kind, item in raw_accounts:
        account = _mapping(item, "ctaccount")
        account_id = _id(account.get("id"))
        number = _id(account.get("number"))
        balance = _money(account.get("balance"))
        accounts.append(
            Account(
                id=account_id,
                name=_text(account.get("name")),
                last4=_last4(number),
                state=_text(account.get("state")),
                hidden=bool(account.get("hidden", False)),
                arrested=bool(account.get("arrested", False)),
                balance=balance,
                kind=kind,
            )
        )
        if kind == "ctaccount" and number:
            accounts_by_number.setdefault(number, []).append((account_id, balance))

    cards: list[Card] = []
    for item in raw_cards:
        card = _mapping(item, "card")
        candidates = (
            accounts_by_number.get(_id(card.get("cardAccount")), [])
            if card.get("isCTA")
            else []
        )
        parent = candidates[0] if len(candidates) == 1 else None
        balance_key = "availableTotalLimit" if parent else "availableLimit"
        balance = _money(card.get(balance_key))
        balance_source: str | None = balance_key if balance is not None else None
        cards.append(
            Card(
                id=_id(card.get("id")),
                name=_text(card.get("name")),
                last4=_last4(card.get("number")),
                type=_text(card.get("type")),
                state=_text(card.get("state")),
                hidden=bool(card.get("hidden", False)),
                arrested=bool(card.get("arrested", False)),
                is_main=bool(card.get("isMain", False)),
                balance=balance,
                balance_source=balance_source,
                account_id=parent[0] if parent else None,
                account_balance=parent[1] if parent else None,
            )
        )
    return accounts, cards


def parse_operations(payload: Mapping[str, Any], scopes: Iterable[str] = ()) -> list[Operation]:
    """Parse one operations/list response; the server's N+1 sentinel is kept for deduping."""
    body = payload.get("body")
    if body is None:
        return []
    raw_operations = _mapping(body, "body").get("operations") or []
    if not isinstance(raw_operations, list):
        raise ParseError("body.operations: ожидался массив")

    scope_cards = {
        resource.id
        for scope in scopes
        if (resource := _resource({"id": scope})) and resource.type == "card"
    }
    result: list[Operation] = []
    for item in raw_operations:
        raw = _mapping(item, "operation")
        raw_state = raw.get("state")
        state = raw_state if isinstance(raw_state, Mapping) else {}
        source = _resource(raw.get("fromResource"))
        destination = _resource(raw.get("toResource"))
        billing = raw.get("billingAmount")
        billing_amount = _soft_money(billing)
        resource_billing = isinstance(billing, Mapping) and ("id" in billing or "name" in billing)
        balance_after = (
            billing_amount
            if resource_billing
            else None
        )
        ba_res_id = None
        ba_res_name = None
        if resource_billing and isinstance(billing, Mapping):
            ba_res_id = _id(billing.get("id")) or None
            ba_res_name = _text(billing.get("name")) or None
        result.append(
            Operation(
                id=_id(raw.get("uohId")),
                date=_operation_date(raw.get("date")),
                form=_text(raw.get("form")),
                type=_text(raw.get("type")),
                classification_code=_id(raw.get("classificationCode")),
                creation_channel=_text(raw.get("creationChannel")),
                state=_text(state.get("category")),
                state_name=_text(state.get("name")),
                state_description=_text(state.get("description")),
                merchant=_text(raw.get("correspondent")).strip(),
                description=_text(raw.get("description")),
                amount=_money(raw.get("operationAmount")),
                billing_amount=billing_amount,
                national_amount=_soft_money(raw.get("nationalAmount")),
                commission=_soft_money(raw.get("commission")),
                tips=_soft_money(raw.get("tips")),
                refusal_reason=_text(raw.get("refusalReason")),
                from_resource=source,
                to_resource=destination,
                scope_card_ids=tuple(sorted(scope_cards)),
                is_financial=raw.get("isFinancial") if isinstance(raw.get("isFinancial"), bool) else None,
                is_hidden=bool(raw.get("isHidden", False)),
                balance_after=balance_after,
                balance_after_resource_id=ba_res_id,
                balance_after_resource_name=ba_res_name,
            )
        )
    return result


def _jsonable(value: Any) -> Any:
    if isinstance(value, Decimal):
        return str(value)
    if hasattr(value, "__dataclass_fields__"):
        return {key: _jsonable(item) for key, item in asdict(value).items()}
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def _write_private_json(path: Path, value: Any) -> None:
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            fd = -1
            json.dump(_jsonable(value), file, ensure_ascii=False, indent=2)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


@dataclass(frozen=True, slots=True)
class Products:
    accounts: tuple[Account, ...]
    cards: tuple[Card, ...]


@dataclass(frozen=True, slots=True)
class OperationsPage:
    operations: tuple[Operation, ...]
    next_offset: int | None


@dataclass(frozen=True, slots=True, repr=False)
class TransferResource:
    id: str
    kind: str
    name: str
    currency: str

    def __repr__(self) -> str:
        return f"TransferResource(id=<redacted>, kind={self.kind!r}, currency={self.currency!r})"


@dataclass(frozen=True, slots=True, repr=False)
class TransferDraft:
    pid: str
    flow: str
    state: str
    sources: tuple[TransferResource, ...]
    destinations: tuple[TransferResource, ...]

    def __repr__(self) -> str:
        return (
            f"TransferDraft(pid=<redacted>, flow={self.flow!r}, state={self.state!r}, "
            f"sources={len(self.sources)}, destinations={len(self.destinations)})"
        )


@dataclass(frozen=True, slots=True, repr=False)
class PreparedTransfer:
    pid: str
    flow: str
    state: str
    source_id: str
    destination_id: str
    amount: Money
    payment_purpose: str

    def __repr__(self) -> str:
        return (
            f"PreparedTransfer(pid=<redacted>, flow={self.flow!r}, state={self.state!r}, "
            f"amount=<redacted>, currency={self.amount.currency!r})"
        )


@dataclass(frozen=True, slots=True, repr=False)
class TransferResult:
    pid: str
    flow: str
    state: str
    document_id: str | None

    def __repr__(self) -> str:
        return (
            f"TransferResult(pid=<redacted>, flow={self.flow!r}, state={self.state!r}, "
            f"document_id={'<present>' if self.document_id is not None else None})"
        )


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


# ── operation details (POST /uoh-bh/v1/operation/details) ─────────────────────

@dataclass(frozen=True, slots=True)
class OperationDetailField:
    name: str
    type: str
    value: Money | str | None


@dataclass(frozen=True, slots=True)
class OperationDetail:
    uoh_id: str
    form: str
    title: str
    amount: Money | None
    state: str
    state_name: str
    state_description: str
    statement_available: bool
    fields: tuple[OperationDetailField, ...]


def parse_operation_details(payload: Mapping[str, Any]) -> OperationDetail:
    body = _mapping(payload.get("body"), "body")
    header = _optional_mapping(body.get("header"))
    state = _optional_mapping(body.get("state"))
    raw_fields = body.get("fields")
    fields: list[OperationDetailField] = []
    for item in raw_fields if isinstance(raw_fields, list) else []:
        field = _optional_mapping(item)
        raw_value = field.get("value")
        value: Money | str | None = _soft_money(raw_value)
        if value is None and raw_value is not None and not isinstance(raw_value, Mapping):
            value = _text(raw_value)
        fields.append(OperationDetailField(
            name=_text(field.get("name")), type=_text(field.get("type")), value=value))
    return OperationDetail(
        uoh_id=_id(body.get("uohId")),
        form=_text(body.get("form")),
        title=_text(header.get("title")),
        amount=_soft_money(header.get("operationAmount")),
        state=_text(state.get("category")),
        state_name=_text(state.get("name")),
        state_description=_text(state.get("description")),
        statement_available=bool(body.get("statementAvailable")),
        fields=tuple(fields),
    )


# ── card details / limits (POST /ufs-carddetail/rest/card/v1/cardInfo) ─────────

@dataclass(frozen=True, slots=True)
class CardLimits:
    purchase: Money | None
    available: Money | None
    available_total: Money | None


@dataclass(frozen=True, slots=True)
class CreditInfo:
    limit: Money | None
    own_sum: Money | None
    debt: Money | None
    min_payment: Money | None
    min_payment_date: str


@dataclass(frozen=True, slots=True)
class CardInfo:
    id: str
    name: str
    last4: str
    state: str
    card_holder: str
    pay_system_type: str
    expire_date: str
    limits: CardLimits
    credit: CreditInfo | None


def _credit_info(value: Any) -> CreditInfo | None:
    credit = _optional_mapping(value)
    if not credit:
        return None
    return CreditInfo(
        limit=_soft_money(credit.get("creditLimit")),
        own_sum=_soft_money(credit.get("creditOwnSum")),
        debt=_soft_money(credit.get("creditDebt")),
        min_payment=_soft_money(credit.get("creditMinPayment")),
        min_payment_date=_text(credit.get("creditMinPaymentDate")),
    )


def parse_card_info(payload: Mapping[str, Any]) -> list[CardInfo]:
    body = _mapping(payload.get("body"), "body")
    cards_raw = _optional_mapping(body.get("cardDetails")).get("cards")
    result: list[CardInfo] = []
    for item in cards_raw if isinstance(cards_raw, list) else []:
        card = _mapping(item, "card")
        limits = _optional_mapping(card.get("limits"))
        result.append(CardInfo(
            id=_id(card.get("id")),
            name=_text(card.get("name")),
            last4=_last4(card.get("number")),        # never store the full PAN
            state=_text(card.get("state")),
            card_holder=_text(card.get("cardHolder")),
            pay_system_type=_text(card.get("paySystemType")),
            expire_date=_text(card.get("expireDate")),
            limits=CardLimits(
                purchase=_soft_money(limits.get("purchaseLimit")),
                available=_soft_money(limits.get("availableLimit")),
                available_total=_soft_money(limits.get("availableTotalLimit")),
            ),
            credit=_credit_info(card.get("creditType")),
        ))
    return result


# ── PFM analytics (POST /pfpv_alf_mb/v1.00/alf/amounts) ────────────────────────

@dataclass(frozen=True, slots=True)
class CategoryAmount:
    id: str
    name: str
    external_id: str
    national_amount: Money | None
    visible_amount: Money | None
    count_operations: int


@dataclass(frozen=True, slots=True)
class PfmPeriod:
    from_: str
    to: str
    income_type: str
    national_amount: Money | None
    visible_amount: Money | None
    categories: tuple[CategoryAmount, ...]


@dataclass(frozen=True, slots=True)
class PfmAmounts:
    periods: tuple[PfmPeriod, ...]


def parse_pfm_amounts(payload: Mapping[str, Any]) -> PfmAmounts:
    body = _mapping(payload.get("body"), "body")
    amounts_raw = body.get("amounts")
    periods: list[PfmPeriod] = []
    for item in amounts_raw if isinstance(amounts_raw, list) else []:
        period = _mapping(item, "amounts[]")
        raw_categories = period.get("categoryAmounts")
        categories: list[CategoryAmount] = []
        for c in raw_categories if isinstance(raw_categories, list) else []:
            cat = _mapping(c, "categoryAmounts[]")
            categories.append(CategoryAmount(
                id=_id(cat.get("id")),
                name=_text(cat.get("name")),
                external_id=_text(cat.get("externalId")),
                national_amount=_soft_money(cat.get("nationalAmount")),
                visible_amount=_soft_money(cat.get("visibleAmount")),
                count_operations=_int(cat.get("countOperations")),
            ))
        periods.append(PfmPeriod(
            from_=_text(period.get("from")),
            to=_text(period.get("to")),
            income_type=_text(period.get("incomeType")),
            national_amount=_soft_money(period.get("nationalAmount")),
            visible_amount=_soft_money(period.get("visibleAmount")),
            categories=tuple(categories),
        ))
    return PfmAmounts(periods=tuple(periods))


__all__ = [
    "Account",
    "Card",
    "CardInfo",
    "CardLedgerEntry",
    "CardLimits",
    "CategoryAmount",
    "CreditInfo",
    "Money",
    "Operation",
    "OperationDetail",
    "OperationDetailField",
    "OperationsPage",
    "ParseError",
    "PfmAmounts",
    "PfmPeriod",
    "PreparedTransfer",
    "Products",
    "Resource",
    "TransferDraft",
    "TransferResource",
    "TransferResult",
    "parse_card_info",
    "parse_operation_details",
    "parse_operations",
    "parse_pfm_amounts",
    "parse_products",
]
