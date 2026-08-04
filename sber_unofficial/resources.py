"""Typed resource classes for observed SberBank Online web endpoints."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
import re
from typing import Any, AsyncContextManager, Mapping, Protocol

from ._http import (
    CARD_INFO_PATH,
    CHANGE_PRODUCT_NAME_PATH,
    CONFIRMATION_WORKFLOW_PATH,
    ME2ME_WORKFLOW_PATH,
    OPERATION_DETAILS_PATH,
    OPERATIONS_PATH,
    PFM_AMOUNTS_PATH,
    PRODUCTS_PATH,
    RESOURCE,
    _default_from,
    _iso_moscow,
    _request_datetime,
    _request_moment,
)

from .errors import (
    ApiError,
    ApiRejected,
    AuthenticationExpired,
    MutationUncertain,
    TransportError,
)
from .entities import BankAccount, BankCard, BankPortfolio
from .models import (
    CardInfo,
    CardLimits,
    Money,
    Operation,
    OperationDetail,
    OperationsPage,
    PfmAmounts,
    PreparedTransfer,
    Products,
    TransferDraft,
    TransferResource,
    TransferResult,
    _text,
    operation_sort_key,
    parse_card_info,
    parse_operation_details,
    parse_operations,
    parse_pfm_amounts,
    parse_products,
)
from .session import SberCredentials, SessionBundle


class _Client(Protocol):
    async def _post(self, path: str, payload: Mapping[str, Any]) -> Mapping[str, Any]: ...
    async def _mutate(
        self,
        path: str,
        payload: Mapping[str, Any],
        *,
        query: Mapping[str, str],
        page_id: str,
        workflow: bool = False,
    ) -> Mapping[str, Any]: ...
    def _mutation_sequence(self) -> AsyncContextManager[None]: ...
    async def _mutate_in_sequence(
        self,
        path: str,
        payload: Mapping[str, Any],
        *,
        query: Mapping[str, str],
        page_id: str,
        workflow: bool = False,
    ) -> Mapping[str, Any]: ...
    def export_session(self) -> SessionBundle: ...
    def export_credentials(self) -> SberCredentials: ...
    async def warm_up(self, *, force: bool = True) -> None: ...
    async def portfolio(self, *, force_update: bool = False) -> BankPortfolio: ...


class ProductsAPI:
    def __init__(self, client: _Client):
        self._client = client

    async def get(self, *, force_update: bool = False) -> Products:
        payload = await self._client._post(
            PRODUCTS_PATH,
            {"withData": True, "forceUpdate": bool(force_update)},
        )
        accounts, cards = parse_products(payload)
        return Products(tuple(accounts), tuple(cards))


class AccountsAPI:
    def __init__(self, client: _Client):
        self._client = client

    async def list(self, *, force_update: bool = False) -> tuple[BankAccount, ...]:
        return (await self._client.portfolio(force_update=force_update)).accounts


class OperationsAPI:
    def __init__(self, client: _Client):
        self._client = client

    async def page(
        self,
        *,
        resource: str | None = None,
        offset: int = 0,
        limit: int = 30,
        from_: date | datetime | None = None,
        to: date | datetime | None = None,
    ) -> OperationsPage:
        if resource is not None and not RESOURCE.fullmatch(resource):
            raise ValueError(
                "resource должен иметь вид card:<id>, ct-account:<id> или account:<id>"
            )
        if offset < 0 or not 1 <= limit <= 100:
            raise ValueError("offset >= 0, limit от 1 до 100")
        if from_ and to and _request_moment(from_) > _request_moment(to, end=True):
            raise ValueError("from_ должен быть не позже to")
        if from_ is None and to is None:
            from_ = _default_from()

        body: dict[str, Any] = {
            "paginationOffset": offset,
            "paginationSize": limit + 1,
            "showHidden": False,
            "showNotTransactionBonuses": True,
            "showOpenBanking": True,
        }
        if from_:
            body["from"] = _request_datetime(from_)
        if to:
            body["to"] = _request_datetime(to, end=True)
        if resource:
            body["usedResource"] = [resource]

        payload = await self._client._post(OPERATIONS_PATH, body)
        operations = parse_operations(payload, [resource] if resource else [])
        if any(not operation.id for operation in operations):
            raise ApiError("операция без обязательного uohId; история не может быть собрана без потерь")
        has_next = len(operations) > limit
        return OperationsPage(
            tuple(operations[:limit]),
            offset + limit if has_next else None,
        )

    async def iter(
        self,
        *,
        resource: str | None = None,
        limit: int = 30,
        from_: date | datetime | None = None,
        to: date | datetime | None = None,
        max_pages: int = 100,
    ) -> AsyncIterator[Operation]:
        if max_pages < 1:
            raise ValueError("max_pages должен быть >= 1")
        if from_ is None and to is None:
            from_ = _default_from()
        seen: set[str] = set()
        offset = 0
        for _ in range(max_pages):
            page = await self.page(
                resource=resource,
                offset=offset,
                limit=limit,
                from_=from_,
                to=to,
            )
            for operation in page.operations:
                if operation.id and operation.id not in seen:
                    seen.add(operation.id)
                    yield operation
            if page.next_offset is None:
                return
            offset = page.next_offset
        raise ApiError(f"достигнут защитный предел max_pages={max_pages}")

    async def list(
        self,
        *,
        resource: str | None = None,
        limit: int = 30,
        from_: date | datetime | None = None,
        to: date | datetime | None = None,
        max_pages: int = 100,
    ) -> list[Operation]:
        operations = [
            operation
            async for operation in self.iter(
                resource=resource,
                limit=limit,
                from_=from_,
                to=to,
                max_pages=max_pages,
            )
        ]
        return sorted(operations, key=lambda item: operation_sort_key(item.date), reverse=True)

    async def details(self, uoh_id: str) -> OperationDetail:
        """Full detail of one operation, addressed by its ``uohId`` (from ``list``/``page``)."""
        if not isinstance(uoh_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", uoh_id):
            raise ValueError("uoh_id: непустой идентификатор операции (uohId)")
        payload = await self._client._post(OPERATION_DETAILS_PATH, {"uohId": uoh_id})
        return parse_operation_details(payload)


class CardsAPI:
    def __init__(self, client: _Client):
        self._client = client

    async def list(self, *, force_update: bool = False) -> tuple[BankCard, ...]:
        return (await self._client.portfolio(force_update=force_update)).cards

    async def rename(self, card_id: str | int, name: str) -> None:
        product_id = _numeric_product_id(card_id)
        _validate_text(name, "name", allow_empty=False)
        if not _CARD_NAME.fullmatch(name):
            raise ValueError(
                "name: максимум 56 символов; разрешены буквы, цифры, пробел, '-', ',' и '.'"
            )
        try:
            await self._client._mutate(
                CHANGE_PRODUCT_NAME_PATH,
                {"id": product_id, "name": name, "type": "card"},
                query={},
                page_id=f"/app/cards/details/{product_id}",
            )
        except ApiRejected:
            raise
        except (ApiError, AuthenticationExpired, TransportError) as error:
            raise MutationUncertain(
                "результат переименования неизвестен; сначала перечитайте список карт"
            ) from error

    async def info(self, *card_ids: str | int) -> tuple[CardInfo, ...]:
        """Card details: limits (purchase/available/total), credit terms, expiry, holder."""
        if not card_ids:
            raise ValueError("нужен хотя бы один card_id")
        ids = [str(_numeric_product_id(c)) for c in card_ids]
        payload = await self._client._post(CARD_INFO_PATH, {"cardIds": ids})
        return tuple(parse_card_info(payload))

    async def limits(self, card_id: str | int) -> CardLimits | None:
        """Spending limits for one card (purchase / available / available-total)."""
        cards = await self.info(card_id)
        return cards[0].limits if cards else None


class AnalyticsAPI:
    """Personal-finance analytics: spending and income by category (PFM)."""

    def __init__(self, client: _Client):
        self._client = client

    async def amounts(
        self,
        *,
        from_: date | datetime,
        to: date | datetime,
        income_type: str = "outcome",
        between_own: bool = True,
        open_banking: bool = False,
        show_categories: bool = True,
        show_products: bool = True,
    ) -> PfmAmounts:
        """Category totals for a period. ``income_type`` is 'outcome' (spending) or 'income'."""
        if income_type not in ("income", "outcome"):
            raise ValueError("income_type: 'income' или 'outcome'")
        if _request_moment(from_) > _request_moment(to, end=True):
            raise ValueError("from_ должен быть не позже to")
        body: dict[str, Any] = {
            "filter": {
                "from": _iso_moscow(from_),
                "to": _iso_moscow(to, end=True),
                "incomeType": income_type,
                "betweenOwnFilter": "on" if between_own else "off",
                "openBankingFilter": "on" if open_banking else "off",
                "productFilters": [
                    {"type": "CARD", "filter": "custom"},
                    {"type": "CT_ACCOUNT", "filter": "custom"},
                    {"type": "MANUAL", "filter": "custom"},
                ],
            },
            "display": {
                "showCategoryAmounts": show_categories,
                "showProductAmounts": show_products,
            },
        }
        payload = await self._client._post(PFM_AMOUNTS_PATH, body)
        return parse_pfm_amounts(payload)


class TransfersAPI:
    """Captured transfer-between-own-resources workflow with explicit confirmation."""

    def __init__(self, client: _Client):
        self._client = client
        self._confirmation_attempts: set[str] = set()
        self._prepared_pids: set[str] = set()

    async def start(self) -> TransferDraft:
        payload = await self._client._mutate(
            ME2ME_WORKFLOW_PATH,
            {"document": {"action": "CREATE"}},
            query={"cmd": "START", "name": "me2meMain_v2"},
            page_id="/app/payments/self/workflow?action=CREATE",
            workflow=True,
        )
        body = _workflow_body(
            payload,
            result="SUCCESS",
            flow="me2meCreate",
            state="transferRequisites",
        )
        pid = _workflow_pid(body.get("pid"))
        output = _mapping(body.get("output"), "body.output")
        references = _mapping(output.get("references"), "body.output.references")
        return TransferDraft(
            pid=pid,
            flow="me2meCreate",
            state="transferRequisites",
            sources=_transfer_resources(references, "fromResource"),
            destinations=_transfer_resources(references, "toResource"),
        )

    async def prepare(
        self,
        draft: TransferDraft,
        *,
        source_id: str,
        destination_id: str,
        amount: Decimal,
        currency: str = "RUB",
        payment_purpose: str = "",
    ) -> PreparedTransfer:
        if not isinstance(draft, TransferDraft):
            raise TypeError("draft должен быть TransferDraft из transfers.start()")
        if (draft.flow, draft.state) != ("me2meCreate", "transferRequisites"):
            raise ValueError("draft находится не в состоянии transferRequisites")
        pid = _workflow_pid(draft.pid)
        # Re-preparing the same draft mutates the server-side workflow while the
        # returned PreparedTransfer keeps the old amount — the audit record would lie.
        if pid in self._prepared_pids:
            raise ValueError("этот draft уже подготавливался; создайте новый через transfers.start()")
        source = _selected_resource(source_id, draft.sources, "source_id")
        destination = _selected_resource(
            destination_id,
            draft.destinations,
            "destination_id",
        )
        if source.id == destination.id:
            raise ValueError("source_id и destination_id должны различаться")
        if not isinstance(amount, Decimal):
            raise TypeError("amount должен быть Decimal")
        if not amount.is_finite() or amount <= 0:
            raise ValueError("amount должен быть конечным положительным Decimal")
        sign, digits, exponent = amount.as_tuple()
        assert isinstance(exponent, int)   # finite (checked above): a real exponent, not 'n'/'N'/'F'
        if len(digits) > 18 or amount.adjusted() >= 15:
            raise ValueError("amount: максимум 15 цифр до запятой и 2 после")
        effective_exponent = exponent
        for digit in reversed(digits):
            if effective_exponent >= 0 or digit != 0:
                break
            effective_exponent += 1
        if effective_exponent < -2:
            raise ValueError("amount: максимум 15 цифр до запятой и 2 после")
        wire_amount = amount
        if exponent < -2:
            trim = effective_exponent - exponent
            wire_amount = Decimal((sign, digits[:-trim], effective_exponent))
        amount_text = format(wire_amount, "f")
        if not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency):
            raise ValueError("currency должен быть трёхбуквенным кодом в верхнем регистре")
        if any(item.currency and item.currency != currency for item in (source, destination)):
            raise ValueError("currency не совпадает с валютой выбранных ресурсов")
        _validate_text(payment_purpose, "payment_purpose", allow_empty=True)
        if len(payment_purpose) > 210:
            raise ValueError("payment_purpose: максимум 210 символов")

        payload = await self._client._mutate(
            ME2ME_WORKFLOW_PATH,
            {
                "fields": {
                    "transfer:me2me:fromResource": source.id,
                    "transfer:me2me:toResource": destination.id,
                    "transfer:me2me:sum": amount_text,
                    "transfer:me2me:sum:currency": currency,
                    "transfer:me2me:paymentPurpose": payment_purpose,
                },
                "document": {"flow": draft.flow, "state": draft.state},
            },
            query={"cmd": "EVENT", "name": "next", "pid": draft.pid},
            page_id=_transfer_page_id(draft.pid),
            workflow=True,
        )
        body = _workflow_body(
            payload,
            result="SUCCESS",
            pid=draft.pid,
            flow="me2meCreate",
            state="summary",
        )
        self._prepared_pids.add(pid)
        return PreparedTransfer(
            pid=draft.pid,
            flow=str(body["flow"]),
            state=str(body["state"]),
            source_id=source.id,
            destination_id=destination.id,
            amount=Money(amount, currency),
            payment_purpose=payment_purpose,
        )

    async def confirm(self, transfer: PreparedTransfer) -> TransferResult:
        if not isinstance(transfer, PreparedTransfer):
            raise TypeError("transfer должен быть результатом transfers.prepare()")
        if (transfer.flow, transfer.state) != ("me2meCreate", "summary"):
            raise ValueError("transfer находится не в состоянии summary")
        pid = _workflow_pid(transfer.pid)
        if pid in self._confirmation_attempts:
            raise ValueError("этот prepared transfer уже передавался в confirm()")
        self._confirmation_attempts.add(pid)
        page_id = _transfer_page_id(pid)
        try:
            async with self._client._mutation_sequence():
                enter = await self._client._mutate_in_sequence(
                    ME2ME_WORKFLOW_PATH,
                    {"document": {"flow": transfer.flow, "state": transfer.state}},
                    query={"cmd": "EVENT", "name": "summaryNext", "pid": pid},
                    page_id=page_id,
                    workflow=True,
                )
                enter_body = _workflow_body(enter, result="EXTERNAL_ENTER", pid=pid)
                _workflow_url(enter_body, CONFIRMATION_WORKFLOW_PATH)

                returned = await self._client._mutate_in_sequence(
                    CONFIRMATION_WORKFLOW_PATH,
                    {},
                    query={"cmd": "EVENT", "name": "on-enter", "pid": pid},
                    page_id=page_id,
                    workflow=True,
                )
                returned_body = _workflow_body(returned, result="EXTERNAL_RETURN", pid=pid)
                _workflow_url(returned_body, ME2ME_WORKFLOW_PATH)

                completed = await self._client._mutate_in_sequence(
                    ME2ME_WORKFLOW_PATH,
                    {},
                    query={"cmd": "EVENT", "name": "on-return", "pid": pid},
                    page_id=page_id,
                    workflow=True,
                )
                completed_body = _workflow_body(
                    completed,
                    result="SUCCESS",
                    pid=pid,
                    flow="me2meInfo",
                    state="showInfo",
                )
        except (ApiError, AuthenticationExpired, TransportError) as error:
            raise MutationUncertain(
                "результат подтверждения перевода неизвестен; не повторяйте его вслепую"
            ) from error

        output = completed_body.get("output")
        document = output.get("document") if isinstance(output, Mapping) else None
        document_id = document.get("srcDocumentId") if isinstance(document, Mapping) else None
        if (
            not isinstance(document_id, str)
            or not document_id
            or len(document_id) > 128
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in document_id)
        ):
            raise MutationUncertain("Сбер не подтвердил перевод идентификатором документа")
        if not _has_done_marker(output):
            raise MutationUncertain("Сбер не вернул финальный признак done")
        return TransferResult(
            pid=pid,
            flow="me2meInfo",
            state="showInfo",
            document_id=document_id,
        )


class SessionAPI:
    def __init__(self, client: _Client):
        self._client = client

    async def warm_up(self, *, force: bool = True) -> None:
        await self._client.warm_up(force=force)

    def export(self, path: Path | None = None) -> SessionBundle:
        bundle = self._client.export_session()
        if path is not None:
            bundle.save(path)
        return bundle

    def credentials(self) -> SberCredentials:
        """Return current rotated auth values without writing them to disk."""
        return self._client.export_credentials()


_TRANSFER_RESOURCE = re.compile(
    r"^(?:transactionAccount|card|account):[A-Za-z0-9_-]{1,128}$"
)
_WORKFLOW_PID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_CARD_NAME = re.compile(r"^[A-Za-zА-Яа-яЁё0-9 ,.\-]{1,56}$")


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ApiError(f"{name}: ожидался JSON object")
    return value


def _numeric_product_id(value: str | int) -> int:
    if isinstance(value, bool):
        raise TypeError("card_id должен быть положительным числовым ID")
    text = str(value)
    if not text.isdigit() or not 1 <= len(text) <= 16:
        raise ValueError("card_id должен быть положительным числовым ID")
    product_id = int(text)
    if not 0 < product_id <= 9_007_199_254_740_991:
        raise ValueError("card_id должен быть положительным JS-safe числовым ID")
    return product_id


def _validate_text(value: str, name: str, *, allow_empty: bool) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{name} должен быть строкой")
    if not allow_empty and not value.strip():
        raise ValueError(f"{name} не должен быть пустым")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError(f"{name} не должен содержать control characters")


def _workflow_pid(value: Any) -> str:
    if not isinstance(value, str) or not _WORKFLOW_PID.fullmatch(value):
        raise ApiError("workflow вернул некорректный pid")
    return value


def _workflow_body(
    payload: Mapping[str, Any],
    *,
    result: str,
    pid: str | None = None,
    flow: str | None = None,
    state: str | None = None,
) -> Mapping[str, Any]:
    body = _mapping(payload.get("body"), "body")
    expected = {"result": result, "pid": pid, "flow": flow, "state": state}
    for key, value in expected.items():
        if value is not None and body.get(key) != value:
            raise ApiError(f"workflow: ожидалось {key}={value!r}")
    return body


def _transfer_resources(
    references: Mapping[str, Any],
    name: str,
) -> tuple[TransferResource, ...]:
    reference = _mapping(references.get(name), f"references.{name}")
    items = reference.get("items")
    if not isinstance(items, list):
        raise ApiError(f"references.{name}.items: ожидался JSON array")
    result: list[TransferResource] = []
    for index, item in enumerate(items):
        item = _mapping(item, f"references.{name}.items[{index}]")
        resource_id = item.get("value")
        if not isinstance(resource_id, str) or not _TRANSFER_RESOURCE.fullmatch(resource_id):
            raise ApiError(f"references.{name}.items[{index}]: некорректный resource ID")
        properties = _mapping(
            item.get("properties"),
            f"references.{name}.items[{index}].properties",
        )
        result.append(TransferResource(
            id=resource_id,
            kind=str(properties.get("type") or ""),
            # _text redacts an embedded PAN, like every other server-supplied label.
            name=_text(properties.get("name") or item.get("title") or ""),
            currency=str(properties.get("currency") or ""),
        ))
    return tuple(result)


def _selected_resource(
    value: str,
    resources: tuple[TransferResource, ...],
    name: str,
) -> TransferResource:
    if not isinstance(value, str) or not _TRANSFER_RESOURCE.fullmatch(value):
        raise ValueError(f"{name} должен быть ID из transfers.start()")
    resource = next((item for item in resources if item.id == value), None)
    if resource is None:
        raise ValueError(f"{name} отсутствует в references ответа transfers.start()")
    return resource


def _transfer_page_id(pid: str) -> str:
    return f"/app/payments/self/workflow?action=CREATE&pid={_workflow_pid(pid)}"


def _workflow_url(body: Mapping[str, Any], expected_path: str) -> None:
    url = body.get("url")
    if url != expected_path:
        raise ApiError(f"workflow вернул неожиданный внешний путь вместо {expected_path}")


def _has_done_marker(output: Any) -> bool:
    if not isinstance(output, Mapping) or not isinstance(output.get("screens"), list):
        return False
    for screen in output["screens"]:
        if not isinstance(screen, Mapping) or not isinstance(screen.get("header"), list):
            continue
        for item in screen["header"]:
            properties = item.get("properties") if isinstance(item, Mapping) else None
            if isinstance(properties, Mapping) and properties.get("level") == "done":
                return True
    return False


__all__ = [
    "AccountsAPI",
    "CardsAPI",
    "OperationsAPI",
    "ProductsAPI",
    "SessionAPI",
    "TransfersAPI",
]
