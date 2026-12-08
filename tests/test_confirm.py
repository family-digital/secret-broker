"""Confirmation by the person: before a call that a secret's `confirm` setting covers, the broker
asks through MCP elicitation and makes the call only if the person allows it.

Each test runs both ways the SDK asks: "legacy" (an elicitation request in the middle of the
call, protocol versions before 2026-07-28) and "auto" (the 2026-07-28 InputRequiredResult round).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import anyio
import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp_types import ElicitResult, InputRequiredResult

from secret_broker import callers
from secret_broker.broker import Answer, BrokerError
from secret_broker.http_auth import new_token
from secret_broker.redact import forms
from secret_broker.server import build
from tests.test_mcp_server import serving

MODES = ["legacy", "auto"]


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Person:
    """An elicitation callback that gives the same answer to every question and keeps the
    questions it was shown."""

    def __init__(
        self,
        action: str = "accept",
        content: dict[str, Any] | None = None,
        delay: float = 0.0,
        before: Callable[[], None] | None = None,
    ) -> None:
        self.action = action
        self.content = {"allow": True} if content is None and action == "accept" else content
        self.delay = delay
        self.before = before
        self.asked: list[str] = []

    async def __call__(self, context: Any, params: Any) -> ElicitResult:
        self.asked.append(params.message)
        if self.before is not None:
            self.before()
        if self.delay:
            await anyio.sleep(self.delay)
        return ElicitResult(action=self.action, content=self.content)  # type: ignore[arg-type]


def confirming(make_broker, backend, confirm: str = "writes", **extra: Any):  # type: ignore[no-untyped-def]
    """A broker whose API_TOKEN asks the person (by default before any write) and whose
    HMAC_KEY and NEW_WEBHOOK_SECRET ask before every use."""
    host = f"api.example.test:{backend.port}"
    return make_broker(
        clock=Clock(),
        secrets={
            "API_TOKEN": {
                "hosts": [host],
                "methods": ["GET", "POST"],
                "placements": ["header:X-Api-Key"],
                "confirm": confirm,
            },
            "HMAC_KEY": {"hosts": [], "sign": ["hmac-sha256"], "confirm": "always"},
            "NEW_WEBHOOK_SECRET": {
                "hosts": [host],
                "placements": ["header:X-Api-Key"],
                "allow_generate": True,
                "confirm": "writes",
            },
        },
        **extra,
    )


def post(backend, path: str = "/echo") -> dict[str, Any]:  # type: ignore[no-untyped-def]
    return {
        "method": "POST",
        "url": backend.url(path),
        "headers": {"X-Api-Key": "{{secret:API_TOKEN}}", "Content-Type": "text/plain"},
        "body": "hello",
    }


def last_audit(setup) -> dict[str, Any]:  # type: ignore[no-untyped-def]
    return json.loads(setup.audit_file.read_text().splitlines()[-1])


def sent_with_key(backend, before: int, value: str) -> int:  # type: ignore[no-untyped-def]
    return sum(1 for r in backend.seen[before:] if r["headers"].get("x-api-key") == value)


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
async def test_an_allowed_call_is_made_after_the_person_sees_what_it_does(
    make_broker, backend, values, mode
) -> None:
    setup = confirming(make_broker, backend)
    person = Person()
    before = len(backend.seen)
    async with Client(build(setup.broker), mode=mode, elicitation_callback=person) as client:
        result = await client.call_tool("http_request", post(backend))
    assert not result.is_error, result.content
    assert sent_with_key(backend, before, values["API_TOKEN"]) == 1
    [message] = person.asked
    for shown in (
        "Tool: http_request",
        f"POST https://api.example.test:{backend.port}/echo",
        "API_TOKEN in header:X-Api-Key",
        "hello",
        "Values are never shown",
    ):
        assert shown in message
    assert not any(form in message.encode() for form in forms(values["API_TOKEN"]))
    assert last_audit(setup)["outcome"] == "ok"


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("action", "content", "reason"),
    [
        ("decline", None, "confirm-declined"),
        ("cancel", None, "confirm-cancelled"),
        ("accept", {"allow": False}, "confirm-declined"),
        ("accept", {"allow": "true"}, "confirm-invalid"),  # a string is not a yes
        ("accept", {"other": True}, "confirm-invalid"),
    ],
)
async def test_anything_but_allow_refuses_the_call(
    make_broker, backend, mode, action, content, reason
) -> None:
    setup = confirming(make_broker, backend)
    before = len(backend.seen)
    person = Person(action, content)
    async with Client(build(setup.broker), mode=mode, elicitation_callback=person) as client:
        result = await client.call_tool("http_request", post(backend))
    assert result.is_error
    assert len(person.asked) == 1
    assert len(backend.seen) == before
    assert last_audit(setup)["reason"] == reason
    assert last_audit(setup)["outcome"] == "refused"


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
async def test_a_client_that_cannot_ask_gets_a_refusal(make_broker, backend, mode) -> None:
    setup = confirming(make_broker, backend)
    before = len(backend.seen)
    async with Client(build(setup.broker), mode=mode) as client:  # no elicitation support
        result = await client.call_tool("http_request", post(backend))
    assert result.is_error
    assert "cannot ask" in result.content[0].text
    assert len(backend.seen) == before
    assert last_audit(setup)["reason"] == "confirm-unsupported"


@pytest.mark.anyio
async def test_no_answer_in_time_refuses_the_call(make_broker, backend) -> None:
    """In the middle of the call: the broker waits confirm_timeout_seconds, no longer."""
    setup = confirming(make_broker, backend, confirm_timeout_seconds=1)
    before = len(backend.seen)
    person = Person(delay=10)
    async with Client(build(setup.broker), mode="legacy", elicitation_callback=person) as client:
        with anyio.fail_after(8):
            result = await client.call_tool("http_request", post(backend))
    assert result.is_error
    assert len(backend.seen) == before
    assert last_audit(setup)["reason"] == "confirm-timeout"


@pytest.mark.anyio
async def test_an_answer_given_too_late_refuses_the_call(make_broker, backend) -> None:
    """As a round: an answer that comes back after confirm_timeout_seconds does not count."""
    setup = confirming(make_broker, backend)
    clock = setup.broker.clock
    before = len(backend.seen)

    def wait() -> None:
        clock.now += setup.broker.policy.confirm_timeout_seconds + 1

    person = Person(before=wait)
    async with Client(build(setup.broker), mode="auto", elicitation_callback=person) as client:
        result = await client.call_tool("http_request", post(backend))
    assert result.is_error
    assert len(backend.seen) == before
    assert last_audit(setup)["reason"] == "confirm-timeout"


@pytest.mark.anyio
async def test_an_answer_counts_once(make_broker, backend, values) -> None:
    """A caller that keeps an accepted answer and its state cannot send them again to repeat the
    call without asking."""
    setup = confirming(make_broker, backend)
    arguments = post(backend)
    before = len(backend.seen)
    # A callback, so the client says it can ask; the test drives the rounds itself.
    async with Client(build(setup.broker), mode="auto", elicitation_callback=Person()) as client:
        await client.list_tools()
        asked = await client.session.call_tool("http_request", arguments, allow_input_required=True)
        assert isinstance(asked, InputRequiredResult)
        allow = {"confirm": ElicitResult(action="accept", content={"allow": True})}
        results = [
            await client.session.call_tool(
                "http_request",
                arguments,
                input_responses=allow,  # type: ignore[arg-type]
                request_state=asked.request_state,
                allow_input_required=True,
            )
            for _ in range(2)
        ]
    assert not results[0].is_error  # type: ignore[union-attr]
    assert results[1].is_error  # type: ignore[union-attr]
    assert sent_with_key(backend, before, values["API_TOKEN"]) == 1
    assert last_audit(setup)["reason"] == "confirm-reused"


@pytest.mark.anyio
async def test_an_answer_is_for_the_call_it_was_given_for(make_broker, backend) -> None:
    """The state of one call's question, with an allow, does not let a different call through:
    the SDK binds the state to the arguments, and the broker to the question it asked."""
    setup = confirming(make_broker, backend)
    before = len(backend.seen)
    # A callback, so the client says it can ask; the test drives the rounds itself.
    async with Client(build(setup.broker), mode="auto", elicitation_callback=Person()) as client:
        await client.list_tools()
        asked = await client.session.call_tool(
            "http_request", post(backend), allow_input_required=True
        )
        assert isinstance(asked, InputRequiredResult)
        other = {**post(backend), "body": "something else"}
        allow = {"confirm": ElicitResult(action="accept", content={"allow": True})}
        try:
            result = await client.session.call_tool(
                "http_request",
                other,
                input_responses=allow,  # type: ignore[arg-type]
                request_state=asked.request_state,
                allow_input_required=True,
            )
        except Exception:  # the SDK refuses the state outright
            result = None
    assert result is None or isinstance(result, InputRequiredResult) or result.is_error
    assert len(backend.seen) == before


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
async def test_writes_asks_before_a_write_only(make_broker, backend, mode) -> None:
    setup = confirming(make_broker, backend)
    person = Person()
    async with Client(build(setup.broker), mode=mode, elicitation_callback=person) as client:
        read = await client.call_tool(
            "http_request",
            {
                "method": "GET",
                "url": backend.url("/echo"),
                "headers": {"X-Api-Key": "{{secret:API_TOKEN}}"},
            },
        )
        assert person.asked == []
        write = await client.call_tool("http_request", post(backend))
    assert not read.is_error and not write.is_error
    assert len(person.asked) == 1


@pytest.mark.anyio
async def test_always_asks_before_a_read_too(make_broker, backend) -> None:
    setup = confirming(make_broker, backend, confirm="always")
    person = Person(action="decline")
    before = len(backend.seen)
    async with Client(build(setup.broker), elicitation_callback=person) as client:
        result = await client.call_tool(
            "http_request",
            {
                "method": "GET",
                "url": backend.url("/echo"),
                "headers": {"X-Api-Key": "{{secret:API_TOKEN}}"},
            },
        )
    assert result.is_error and len(person.asked) == 1
    assert len(backend.seen) == before


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
async def test_sign_asks_the_person(make_broker, backend, mode) -> None:
    setup = confirming(make_broker, backend)
    arguments = {"secret": "HMAC_KEY", "algorithm": "hmac-sha256", "message": "payload"}
    refuser, allower = Person(action="decline"), Person()
    async with Client(build(setup.broker), mode=mode, elicitation_callback=refuser) as client:
        refused = await client.call_tool("sign", arguments)
    async with Client(build(setup.broker), mode=mode, elicitation_callback=allower) as client:
        signed = await client.call_tool("sign", arguments)
    assert refused.is_error and "signature" not in str(refused.structured_content)
    assert not signed.is_error and signed.structured_content["signature"]
    [message] = allower.asked
    assert "Tool: sign" in message and "HMAC_KEY" in message and "payload" in message


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
async def test_generate_secret_asks_the_person(make_broker, backend, mode) -> None:
    setup = confirming(make_broker, backend)
    arguments = {"name": "NEW_WEBHOOK_SECRET"}
    async with Client(
        build(setup.broker), mode=mode, elicitation_callback=Person(action="decline")
    ) as client:
        refused = await client.call_tool("generate_secret", arguments)
    assert refused.is_error
    assert "NEW_WEBHOOK_SECRET" not in setup.store.values
    async with Client(build(setup.broker), mode=mode, elicitation_callback=Person()) as client:
        made = await client.call_tool("generate_secret", arguments)
    assert not made.is_error, made.content
    assert "NEW_WEBHOOK_SECRET" in setup.store.values


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
async def test_a_confirmed_request_does_not_follow_a_redirect(
    make_broker, backend, values, mode
) -> None:
    """The person allowed one request; a redirect would send the secret somewhere they did not
    see, so it is reported, not followed."""
    setup = confirming(make_broker, backend)
    before = len(backend.seen)
    async with Client(build(setup.broker), mode=mode, elicitation_callback=Person()) as client:
        result = await client.call_tool(
            "http_request", post(backend, "/redirect?to=/echo&code=307")
        )
    assert not result.is_error, result.content
    assert "confirmed this request" in result.structured_content["redirect_not_followed"]
    assert [r["path"] for r in backend.seen[before:]] == ["/redirect"]


def test_the_broker_never_makes_an_unconfirmed_call(make_broker, backend) -> None:
    """The broker itself refuses a call that needs confirmation without an answer for exactly
    that call, whatever calls it."""
    setup = confirming(make_broker, backend)
    a = post(backend)
    before = len(backend.seen)
    with pytest.raises(BrokerError, match="confirm"):
        setup.broker.http_request(a["method"], a["url"], a["headers"], a["body"])
    assert last_audit(setup)["reason"] == "confirm-required"
    question = setup.broker.question_for_http(a["method"], a["url"], a["headers"], a["body"])
    assert question is not None
    allowed = Answer("accept", question.digest())
    with pytest.raises(BrokerError):
        setup.broker.http_request(
            a["method"], a["url"], a["headers"], "other", confirmation=allowed
        )
    assert last_audit(setup)["reason"] == "confirm-mismatch"
    assert len(backend.seen) == before
    setup.broker.http_request(a["method"], a["url"], a["headers"], a["body"], confirmation=allowed)
    assert len(backend.seen) == before + 1


# Over HTTP, with a caller per token ---------------------------------------------------------------


def http_client(url: str, token: str, person: Person | None = None):  # type: ignore[no-untyped-def]
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
    kwargs: dict[str, Any] = {"elicitation_callback": person} if person else {}
    return http, Client(streamable_http_client(url, http_client=http), **kwargs)


@pytest.mark.anyio
async def test_an_http_caller_is_asked_about_by_name(make_broker, backend, tmp_path) -> None:
    """Over HTTP each caller's calls are confirmed like the stdio session's, and the person sees
    which caller asks."""
    setup = confirming(make_broker, backend)
    tokens = tmp_path / "http-tokens.json"
    ci, laptop = new_token(tokens, "ci", None), new_token(tokens, "laptop", None)
    allows, declines = Person(), Person(action="decline")
    before = len(backend.seen)
    with serving(setup.broker, tokens) as url:
        results = []
        for token, person in ((ci, allows), (laptop, declines)):
            http, client = http_client(url, token, person)
            async with http, client:
                results.append(await client.call_tool("http_request", post(backend)))
    assert not results[0].is_error and results[1].is_error
    assert "Caller: ci" in allows.asked[0] and "Caller: laptop" in declines.asked[0]
    assert len(backend.seen) == before + 1
    lines = [json.loads(line) for line in setup.audit_file.read_text().splitlines()]
    assert [(line["caller"], line["outcome"]) for line in lines[-2:]] == [
        ("ci", "ok"),
        ("laptop", "refused"),
    ]


@pytest.mark.anyio
async def test_one_callers_answer_does_not_let_another_callers_call_through(
    make_broker, backend, tmp_path
) -> None:
    """A caller that gets hold of another caller's question state and an allow cannot use them:
    the question names the caller, so the answer is for that caller's call only."""
    setup = confirming(make_broker, backend)
    tokens = tmp_path / "http-tokens.json"
    first, second = new_token(tokens, "first", None), new_token(tokens, "second", None)
    arguments = post(backend)
    before = len(backend.seen)
    allow = {"confirm": ElicitResult(action="accept", content={"allow": True})}
    with serving(setup.broker, tokens) as url:
        http, client = http_client(url, first, Person())
        async with http, client:
            await client.list_tools()
            asked = await client.session.call_tool(
                "http_request", arguments, allow_input_required=True
            )
        assert isinstance(asked, InputRequiredResult)
        http, client = http_client(url, second, Person())
        async with http, client:
            await client.list_tools()
            try:
                result = await client.session.call_tool(
                    "http_request",
                    arguments,
                    input_responses=allow,  # type: ignore[arg-type]
                    request_state=asked.request_state,
                    allow_input_required=True,
                )
            except Exception:  # the SDK refuses the state outright
                result = None
    assert result is None or isinstance(result, InputRequiredResult) or result.is_error
    assert len(backend.seen) == before


@pytest.mark.anyio
async def test_a_caller_is_not_asked_about_a_secret_it_may_not_use(make_broker, backend) -> None:
    """The person is asked only about calls the caller may make: a caller limited to other
    secrets is refused first, in the same words as for an unknown secret."""
    setup = confirming(make_broker, backend)
    person = Person()
    reset = callers.current.set(callers.Caller("ci", frozenset({"HMAC_KEY"})))
    try:
        async with Client(build(setup.broker), elicitation_callback=person) as client:
            result = await client.call_tool("http_request", post(backend))
    finally:
        callers.current.reset(reset)
    assert result.is_error and "available to this caller" in result.content[0].text
    assert person.asked == []
    assert last_audit(setup)["reason"] == "caller-not-allowed"
