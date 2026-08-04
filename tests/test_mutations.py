from __future__ import annotations

import asyncio
from decimal import Decimal
from http.cookiejar import CookieJar
from urllib.parse import parse_qs, urlsplit

import pytest

from sber_client import (
    CHANGE_PRODUCT_NAME_PATH,
    CONFIRMATION_WORKFLOW_PATH,
    ME2ME_WORKFLOW_PATH,
)
from sber_unofficial import (
    ApiRejected,
    AsyncSberClient,
    BrowserProfile,
    CookieRecord,
    MissingSession,
    MutationUncertain,
    SessionBundle,
    TransportError,
)


PID = "fixture-workflow-pid"
DEVICEPRINT = "version=fixture&opaque=value"
ANTIFRAUD_DEVICEPRINT = "version%3Dfixture%26opaque%3Dvalue"
SOURCE = "transactionAccount:source-1"
CARD_SOURCE = "card:source-card"
DESTINATION = "account:destination-1"


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self.payload = payload
        self.status_code = status_code
        self.headers = {"content-type": "application/json"}
        self.text = ""

    def json(self):
        return self.payload


class MutationTransport:
    def __init__(self, state: SessionBundle, responses):
        self.jar = state.to_seed().cookies
        self.responses = list(responses)
        self.calls = []
        self.closed = False

    async def post(self, url, *, json, accept_encoding, headers=None):
        self.calls.append((url, dict(json), accept_encoding, dict(headers or {})))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return FakeResponse(response) if not isinstance(response, FakeResponse) else response

    def cookie_jar(self) -> CookieJar:
        return self.jar

    async def aclose(self):
        self.closed = True


def bundle(
    *,
    deviceprint: str | None = DEVICEPRINT,
    antifraud_deviceprint: str | None = ANTIFRAUD_DEVICEPRINT,
) -> SessionBundle:
    return SessionBundle(
        api_base="https://web-node2.online.sberbank.ru",
        web_base="https://web2.online.sberbank.ru",
        cookies=(CookieRecord(
            name="UFS-TOKEN",
            value="fixture-secret",
            domain=".online.sberbank.ru",
            secure=True,
            http_only=True,
            host_only=False,
        ),),
        browser=BrowserProfile((
            ("user-agent", "Fixture Chrome"),
            ("x-requested-with", "XMLHttpRequest"),
        )),
        deviceprint=deviceprint,
        antifraud_deviceprint=antifraud_deviceprint,
    )


def start_response():
    def item(resource_id, kind):
        return {
            "value": resource_id,
            "title": "Fixture product",
            "properties": {"type": kind, "name": "Fixture product", "currency": "RUB"},
        }

    return {
        "success": True,
        "body": {
            "result": "SUCCESS",
            "pid": PID,
            "flow": "me2meCreate",
            "state": "transferRequisites",
            "output": {
                "references": {
                    "fromResource": {
                        "items": [item(SOURCE, "payAccount"), item(CARD_SOURCE, "card")]
                    },
                    "toResource": {
                        "items": [item(DESTINATION, "account"), item(SOURCE, "payAccount")]
                    },
                }
            },
        },
    }


def workflow_response(result, *, flow=None, state=None, url=None, output=None):
    body = {"result": result, "pid": PID}
    if flow is not None:
        body["flow"] = flow
    if state is not None:
        body["state"] = state
    if url is not None:
        body["url"] = url
    if output is not None:
        body["output"] = output
    return {"success": True, "body": body}


def test_card_rename_matches_captured_contract_and_requires_deviceprint():
    async def scenario():
        state = bundle()
        transport = MutationTransport(state, [{"success": True}])
        async with AsyncSberClient(state, transport=transport) as client:
            assert await client.cards.rename("1234567890123456", "Новая карта") is None

        assert len(transport.calls) == 1
        url, body, encoding, headers = transport.calls[0]
        assert url == f"{state.api_base}{CHANGE_PRODUCT_NAME_PATH}"
        assert body == {"id": 1234567890123456, "name": "Новая карта", "type": "card"}
        assert encoding == "gzip, deflate, br, zstd"
        assert headers == {
            "RSA-Antifraud-Device-Print": ANTIFRAUD_DEVICEPRINT,
            "RSA-Antifraud-Page-Id": "/app/cards/details/1234567890123456",
        }

        no_profile = bundle(antifraud_deviceprint=None)
        unused = MutationTransport(no_profile, [{"success": True}])
        client = AsyncSberClient(no_profile, transport=unused)
        with pytest.raises(MissingSession, match="antifraud_deviceprint"):
            await client.cards.rename(1, "Valid")
        assert unused.calls == []
        await client.aclose()

    asyncio.run(scenario())


def test_card_rename_reproduces_frontend_name_validation_before_network():
    async def scenario():
        state = bundle()
        transport = MutationTransport(state, [])
        client = AsyncSberClient(state, transport=transport)
        for invalid in ("", "   ", "a" * 57, "name/with/slash", "name_with_underscore"):
            with pytest.raises(ValueError):
                await client.cards.rename(1, invalid)
        with pytest.raises(ValueError, match="JS-safe"):
            await client.cards.rename(9_007_199_254_740_992, "Valid")
        assert transport.calls == []
        await client.aclose()

    asyncio.run(scenario())


def test_card_rename_preserves_definite_business_rejection_fields():
    async def scenario():
        state = bundle()
        transport = MutationTransport(state, [{
            "success": False,
            "error": {
                "code": "5",
                "title": "Fixture title",
                "text": "Fixture text",
                "uuid": "fixture-request-id",
                "system": "fixture-system",
            },
        }])
        client = AsyncSberClient(state, transport=transport)
        with pytest.raises(ApiRejected) as caught:
            await client.cards.rename(1, "Valid")
        assert caught.value.code == "5"
        assert caught.value.title == "Fixture title"
        assert caught.value.text == "Fixture text"
        assert caught.value.uuid == "fixture-request-id"
        assert caught.value.system == "fixture-system"
        assert "Fixture text" not in str(caught.value)
        assert len(transport.calls) == 1
        await client.aclose()

    asyncio.run(scenario())


def test_transfer_prepare_and_confirm_match_captured_five_request_workflow():
    async def scenario():
        state = bundle()
        responses = [
            start_response(),
            workflow_response("SUCCESS", flow="me2meCreate", state="summary"),
            workflow_response("EXTERNAL_ENTER", url=CONFIRMATION_WORKFLOW_PATH),
            workflow_response("EXTERNAL_RETURN", url=ME2ME_WORKFLOW_PATH),
            workflow_response(
                "SUCCESS",
                flow="me2meInfo",
                state="showInfo",
                output={
                    "document": {"srcDocumentId": "fixture-document"},
                    "screens": [{"header": [{"properties": {"level": "done"}}]}],
                },
            ),
        ]
        transport = MutationTransport(state, responses)
        async with AsyncSberClient(state, transport=transport) as client:
            draft = await client.transfers.start()
            assert [item.id for item in draft.sources] == [SOURCE, CARD_SOURCE]
            assert [item.id for item in draft.destinations] == [DESTINATION, SOURCE]

            prepared = await client.transfers.prepare(
                draft,
                source_id=SOURCE,
                destination_id=DESTINATION,
                amount=Decimal("10.50"),
            )
            result = await client.transfers.confirm(prepared)

        assert PID not in repr(draft)
        assert SOURCE not in repr(draft) and DESTINATION not in repr(draft)
        assert "10.50" not in repr(prepared)
        assert "fixture-document" not in repr(result)
        assert result.document_id == "fixture-document"
        assert (result.pid, result.flow, result.state) == (PID, "me2meInfo", "showInfo")
        assert len(transport.calls) == 5

        expected = [
            (ME2ME_WORKFLOW_PATH, {"cmd": ["START"], "name": ["me2meMain_v2"]}),
            (ME2ME_WORKFLOW_PATH, {"cmd": ["EVENT"], "name": ["next"], "pid": [PID]}),
            (ME2ME_WORKFLOW_PATH, {"cmd": ["EVENT"], "name": ["summaryNext"], "pid": [PID]}),
            (CONFIRMATION_WORKFLOW_PATH, {"cmd": ["EVENT"], "name": ["on-enter"], "pid": [PID]}),
            (ME2ME_WORKFLOW_PATH, {"cmd": ["EVENT"], "name": ["on-return"], "pid": [PID]}),
        ]
        for call, (path, query) in zip(transport.calls, expected, strict=True):
            url, _, _, headers = call
            parsed = urlsplit(url)
            assert parsed.path == path
            assert parse_qs(parsed.query) == query
            assert headers["RSA-Antifraud-Device-Print"] == ANTIFRAUD_DEVICEPRINT
            assert headers["X-Workflow-Options"] == "3.0"

        assert transport.calls[0][1] == {"document": {"action": "CREATE"}}
        assert transport.calls[0][3]["RSA-Antifraud-Page-Id"] == (
            "/app/payments/self/workflow?action=CREATE"
        )
        assert transport.calls[1][1] == {
            "fields": {
                "transfer:me2me:fromResource": SOURCE,
                "transfer:me2me:toResource": DESTINATION,
                "transfer:me2me:sum": "10.50",
                "transfer:me2me:sum:currency": "RUB",
                "transfer:me2me:paymentPurpose": "",
            },
            "document": {"flow": "me2meCreate", "state": "transferRequisites"},
        }
        page_id = f"/app/payments/self/workflow?action=CREATE&pid={PID}"
        assert all(call[3]["RSA-Antifraud-Page-Id"] == page_id for call in transport.calls[1:])
        assert transport.calls[2][1] == {
            "document": {"flow": "me2meCreate", "state": "summary"}
        }
        assert transport.calls[3][1] == transport.calls[4][1] == {}

    asyncio.run(scenario())


def test_transfer_prepare_accepts_card_reference_returned_by_start():
    async def scenario():
        state = bundle()
        transport = MutationTransport(state, [
            start_response(),
            workflow_response("SUCCESS", flow="me2meCreate", state="summary"),
        ])
        client = AsyncSberClient(state, transport=transport)
        draft = await client.transfers.start()
        prepared = await client.transfers.prepare(
            draft,
            source_id=CARD_SOURCE,
            destination_id=DESTINATION,
            amount=Decimal("25"),
        )

        assert prepared.source_id == CARD_SOURCE
        assert prepared.destination_id == DESTINATION
        assert transport.calls[1][1]["fields"]["transfer:me2me:fromResource"] == (
            CARD_SOURCE
        )
        assert len(transport.calls) == 2
        await client.aclose()

    asyncio.run(scenario())


def test_transfer_validation_uses_only_start_references_before_network():
    async def scenario():
        state = bundle()
        transport = MutationTransport(state, [start_response()])
        client = AsyncSberClient(state, transport=transport)
        draft = await client.transfers.start()

        invalid = (
            {"source_id": "account:not-in-start", "amount": Decimal("1")},
            {"source_id": SOURCE, "amount": Decimal("0")},
            {"source_id": SOURCE, "amount": Decimal("-1")},
            {"source_id": SOURCE, "amount": Decimal("NaN")},
            {"source_id": SOURCE, "amount": Decimal("0.001")},
            {"source_id": SOURCE, "amount": Decimal("1e16")},
            {"source_id": SOURCE, "amount": Decimal("1e100000000")},
            {"source_id": SOURCE, "amount": 1.0},
        )
        for case in invalid:
            with pytest.raises((TypeError, ValueError)):
                await client.transfers.prepare(
                    draft,
                    source_id=case["source_id"],
                    destination_id=DESTINATION,
                    amount=case["amount"],
                )
        assert len(transport.calls) == 1

        with pytest.raises(ValueError, match="должны различаться"):
            await client.transfers.prepare(
                draft,
                source_id=SOURCE,
                destination_id=SOURCE,
                amount=Decimal("1"),
            )
        assert len(transport.calls) == 1

        with pytest.raises(ValueError, match="mutation allowlist"):
            await client._mutate(
                "/not-observed",
                {},
                query={},
                page_id="/app/test",
            )
        assert len(transport.calls) == 1
        await client.aclose()

    asyncio.run(scenario())


def test_mutations_never_reauthenticate_or_replay_and_confirm_failure_is_uncertain():
    async def scenario():
        state = bundle()
        rejected = MutationTransport(state, [FakeResponse({}, 401)])
        client = AsyncSberClient(state, transport=rejected)
        client._pin_provider = "fixture-pin"

        async def forbidden_reauth():
            raise AssertionError("mutation must not reauthenticate and replay")

        client._reauthenticate_profile = forbidden_reauth
        with pytest.raises(MutationUncertain, match="переименования"):
            await client.cards.rename(1, "Valid")
        assert len(rejected.calls) == 1
        await client.aclose()

        responses = [
            start_response(),
            workflow_response("SUCCESS", flow="me2meCreate", state="summary"),
            TransportError("connection reset after send"),
        ]
        transport = MutationTransport(state, responses)
        client = AsyncSberClient(state, transport=transport)
        draft = await client.transfers.start()
        prepared = await client.transfers.prepare(
            draft,
            source_id=SOURCE,
            destination_id=DESTINATION,
            amount=Decimal("1"),
        )
        with pytest.raises(MutationUncertain, match="не повторяйте"):
            await client.transfers.confirm(prepared)
        assert len(transport.calls) == 3
        await client.aclose()

    asyncio.run(scenario())


def test_confirm_is_one_shot_and_holds_the_write_lock_for_all_three_posts():
    class PausingTransport(MutationTransport):
        def __init__(self, state, responses):
            super().__init__(state, responses)
            self.after_summary_next = asyncio.Event()
            self.release_summary_next = asyncio.Event()

        async def post(self, url, *, json, accept_encoding, headers=None):
            response = await super().post(
                url,
                json=json,
                accept_encoding=accept_encoding,
                headers=headers,
            )
            if len(self.calls) == 3:
                self.after_summary_next.set()
                await self.release_summary_next.wait()
            return response

    async def scenario():
        state = bundle()
        responses = [
            start_response(),
            workflow_response("SUCCESS", flow="me2meCreate", state="summary"),
            workflow_response("EXTERNAL_ENTER", url=CONFIRMATION_WORKFLOW_PATH),
            workflow_response("EXTERNAL_RETURN", url=ME2ME_WORKFLOW_PATH),
            workflow_response(
                "SUCCESS",
                flow="me2meInfo",
                state="showInfo",
                output={
                    "document": {"srcDocumentId": "fixture-document"},
                    "screens": [{"header": [{"properties": {"level": "done"}}]}],
                },
            ),
            {"success": True},
        ]
        transport = PausingTransport(state, responses)
        client = AsyncSberClient(state, transport=transport)
        draft = await client.transfers.start()
        prepared = await client.transfers.prepare(
            draft,
            source_id=SOURCE,
            destination_id=DESTINATION,
            amount=Decimal("1"),
        )

        confirmed = asyncio.create_task(client.transfers.confirm(prepared))
        await transport.after_summary_next.wait()
        rename_started = asyncio.Event()

        async def rename():
            rename_started.set()
            await client.cards.rename(1, "Valid")

        renamed = asyncio.create_task(rename())
        await rename_started.wait()
        assert not renamed.done()
        transport.release_summary_next.set()
        result, _ = await asyncio.gather(confirmed, renamed)

        assert result.document_id == "fixture-document"
        assert urlsplit(transport.calls[-1][0]).path == CHANGE_PRODUCT_NAME_PATH
        assert all(
            urlsplit(call[0]).path != CHANGE_PRODUCT_NAME_PATH
            for call in transport.calls[:5]
        )
        before = len(transport.calls)
        with pytest.raises(ValueError, match="уже передавался"):
            await client.transfers.confirm(prepared)
        assert len(transport.calls) == before
        await client.aclose()

    asyncio.run(scenario())


def test_confirm_fails_closed_on_absolute_transition_and_otp_branch():
    async def prepare_client(responses):
        state = bundle()
        transport = MutationTransport(state, responses)
        client = AsyncSberClient(state, transport=transport)
        draft = await client.transfers.start()
        prepared = await client.transfers.prepare(
            draft,
            source_id=SOURCE,
            destination_id=DESTINATION,
            amount=Decimal("1"),
        )
        return client, transport, prepared

    async def scenario():
        client, transport, prepared = await prepare_client([
            start_response(),
            workflow_response("SUCCESS", flow="me2meCreate", state="summary"),
            workflow_response(
                "EXTERNAL_ENTER",
                url=f"https://web-node2.online.sberbank.ru{CONFIRMATION_WORKFLOW_PATH}",
            ),
        ])
        with pytest.raises(MutationUncertain):
            await client.transfers.confirm(prepared)
        assert len(transport.calls) == 3
        await client.aclose()

        client, transport, prepared = await prepare_client([
            start_response(),
            workflow_response("SUCCESS", flow="me2meCreate", state="summary"),
            workflow_response("EXTERNAL_ENTER", url=CONFIRMATION_WORKFLOW_PATH),
            workflow_response("SUCCESS", flow="otp", state="confirm"),
        ])
        with pytest.raises(MutationUncertain):
            await client.transfers.confirm(prepared)
        assert len(transport.calls) == 4
        assert all("name=on-return" not in call[0] for call in transport.calls)
        await client.aclose()

    asyncio.run(scenario())


def test_confirm_requires_done_marker_and_post_response_save_failure_is_uncertain():
    async def scenario():
        state = bundle()
        transport = MutationTransport(state, [{"success": True}])
        client = AsyncSberClient(state, transport=transport)

        def fail_save():
            raise OSError("disk failure")

        client._save_rotated_session = fail_save
        with pytest.raises(MutationUncertain, match="сессию"):
            await client.cards.rename(1, "Valid")
        assert len(transport.calls) == 1
        await client.aclose()

        responses = [
            start_response(),
            workflow_response("SUCCESS", flow="me2meCreate", state="summary"),
            workflow_response("EXTERNAL_ENTER", url=CONFIRMATION_WORKFLOW_PATH),
            workflow_response("EXTERNAL_RETURN", url=ME2ME_WORKFLOW_PATH),
            workflow_response(
                "SUCCESS",
                flow="me2meInfo",
                state="showInfo",
                output={"document": {"srcDocumentId": "fixture-document"}},
            ),
        ]
        transport = MutationTransport(state, responses)
        client = AsyncSberClient(state, transport=transport)
        draft = await client.transfers.start()
        prepared = await client.transfers.prepare(
            draft,
            source_id=SOURCE,
            destination_id=DESTINATION,
            amount=Decimal("1"),
        )
        with pytest.raises(MutationUncertain, match="done"):
            await client.transfers.confirm(prepared)
        assert len(transport.calls) == 5
        await client.aclose()

    asyncio.run(scenario())


def test_cancellation_after_mutation_send_begins_is_reported_as_uncertain():
    class CancelledTransport(MutationTransport):
        def __init__(self, state):
            super().__init__(state, [])
            self.started = asyncio.Event()
            self.never = asyncio.Event()

        async def post(self, url, *, json, accept_encoding, headers=None):
            self.calls.append((url, dict(json), accept_encoding, dict(headers or {})))
            self.started.set()
            await self.never.wait()
            raise AssertionError("unreachable")

    async def scenario():
        state = bundle()
        transport = CancelledTransport(state)
        client = AsyncSberClient(state, transport=transport)
        renamed = asyncio.create_task(client.cards.rename(1, "Valid"))
        await transport.started.wait()
        renamed.cancel()
        with pytest.raises(MutationUncertain, match="отменена после начала отправки"):
            await renamed
        assert len(transport.calls) == 1
        await client.aclose()

    asyncio.run(scenario())


def test_prepare_rejects_a_reused_draft():
    # Re-preparing one draft with a new amount silently re-commits the server-side
    # workflow while the first PreparedTransfer keeps the old amount (A7).
    async def scenario():
        state = bundle()
        responses = [
            start_response(),
            workflow_response("SUCCESS", flow="me2meCreate", state="summary"),
        ]
        transport = MutationTransport(state, responses)
        async with AsyncSberClient(state, transport=transport) as client:
            draft = await client.transfers.start()
            await client.transfers.prepare(
                draft, source_id=SOURCE, destination_id=DESTINATION, amount=Decimal("10.50")
            )
            with pytest.raises(ValueError, match="уже подготавливался"):
                await client.transfers.prepare(
                    draft, source_id=SOURCE, destination_id=DESTINATION, amount=Decimal("5000.00")
                )
        # start + first prepare only; the rejected second prepare never reached the wire.
        assert len(transport.calls) == 2

    asyncio.run(scenario())
