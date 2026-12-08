"""Confirmation by the person, through MCP elicitation.

Before a call that a secret's `confirm` setting covers, the broker asks the person through the MCP
client: the client shows the question (tool, method, host, path, secret names; never a value) and
returns the person's answer. The model has no tool to answer it. Anything but an explicit "allow"
refuses the call: a decline, a cancel, no answer in time, an answer that does not fit, or a client
that cannot ask.

Two ways to ask, by the protocol version the client speaks:

- before 2026-07-28, an `elicitation/create` request to the client in the middle of the call,
  waited for at most `confirm_timeout_seconds`;
- from 2026-07-28, an `InputRequiredResult`: the call returns the question, and the client calls
  again with the answer and the state the broker gave it. The SDK seals that state (AES-GCM, a key
  made for this process) and binds it to the tool and its arguments; the broker adds the time it
  asked and a one-time number, so an answer counts once and only within the timeout.

Just before a question goes to the client, `asking` runs: the server writes the audit line
`confirm-asked` there, so a question that never gets an answer is on record too.

What this does not do: it trusts the MCP client to show the question to a person and report their
answer. A client can be set to answer by itself (Claude Code's `Elicitation` hooks can), and an
agent that can run its own MCP client against the broker can accept its own calls. See the threat
model, limit 4.
"""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Awaitable, Callable
from typing import Any

import anyio
from mcp.server.elicitation import render_elicitation_schema
from mcp_types import ElicitRequest, ElicitRequestFormParams, ElicitResult, InputRequiredResult
from mcp_types.version import is_version_at_least
from pydantic import BaseModel, Field, ValidationError

from secret_broker.broker import Answer, Question

# The first protocol revision that asks through InputRequiredResult instead of a request to the
# client in the middle of the call.
INPUT_REQUIRED_VERSION = "2026-07-28"
KEY = "confirm"


class Approval(BaseModel):
    allow: bool = Field(
        title="Allow this call",
        description="Choose yes to let secret-broker make this one call.",
    )


SCHEMA = render_elicitation_schema(Approval)


def can_ask(ctx: Any) -> bool:
    """Whether the client said it can show a form. A bare `elicitation: {}` (from before modes
    existed) counts as forms; URL mode alone does not."""
    try:
        capabilities = ctx.client_capabilities
    except (AttributeError, ValueError):
        return False
    elicitation = capabilities.elicitation if capabilities is not None else None
    return elicitation is not None and (elicitation.form is not None or elicitation.url is None)


def answer_from(result: Any, question: Question) -> Answer:
    """The person's answer, from the client's ElicitResult. Only `allow: true` (a real boolean)
    in an accepted form allows the call."""
    if not isinstance(result, ElicitResult):
        return Answer("invalid")
    if result.action == "decline":
        return Answer("decline")
    if result.action == "cancel":
        return Answer("cancel")
    try:
        approval = Approval.model_validate(result.content or {}, strict=True)
    except ValidationError:
        return Answer("invalid")
    return Answer("accept", question.digest()) if approval.allow is True else Answer("decline")


async def _nothing() -> None:
    return None


class Confirmations:
    """Asks the person, by whichever way the client speaks. One per server."""

    def __init__(self, timeout: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.timeout = timeout
        self.clock = clock
        self._used: dict[str, float] = {}  # one-time numbers already answered, and when

    async def ask(
        self,
        ctx: Any,
        question: Question,
        asking: Callable[[], Awaitable[None]] = _nothing,
    ) -> Answer | InputRequiredResult:
        """The person's answer, or (from 2026-07-28) the question to return. `asking` runs just
        before a question goes to the client, and not when none does (a client that cannot ask,
        or one that calls again with its answer); if it raises, nothing is asked."""
        if ctx is None or not can_ask(ctx):
            return Answer("unsupported")
        version = ctx.protocol_version
        if version is not None and is_version_at_least(version, INPUT_REQUIRED_VERSION):
            return await self._round(ctx, question, asking)
        return await self._ask_now(ctx, question, asking)

    async def _ask_now(
        self, ctx: Any, question: Question, asking: Callable[[], Awaitable[None]]
    ) -> Answer:
        """Before 2026-07-28: ask the client in the middle of the call, and wait."""
        try:
            session = ctx.request_context.session
            if not session.can_send_request:
                return Answer("unsupported")
        except Exception:  # never its text
            return Answer("failed")
        await asking()
        try:
            with anyio.fail_after(self.timeout):
                result = await session.elicit_form(
                    message=question.text(),
                    requested_schema=SCHEMA,
                    related_request_id=ctx.request_id,
                )
        except TimeoutError:
            return Answer("timeout")
        except Exception:  # the client refused or failed; never its text
            return Answer("failed")
        return answer_from(result, question)

    async def _round(
        self, ctx: Any, question: Question, asking: Callable[[], Awaitable[None]]
    ) -> Answer | InputRequiredResult:
        """From 2026-07-28: return the question, and read the answer when the client calls again
        with it and the state this broker gave."""
        digest = question.digest()
        state = _state(ctx.request_state)
        response = (ctx.input_responses or {}).get(KEY)
        if state is None or state.get("q") != digest or response is None:
            await asking()
            return self._question(question)
        now = self.clock()
        self._used = {n: t for n, t in self._used.items() if now - t <= 2 * self.timeout + 60}
        nonce = state.get("n")
        if not isinstance(nonce, str) or nonce in self._used:
            return Answer("reused")
        self._used[nonce] = now
        asked = state.get("t")
        if not isinstance(asked, int | float) or now - asked > self.timeout:
            return Answer("timeout")
        return answer_from(response, question)

    def _question(self, question: Question) -> InputRequiredResult:
        state = {"v": 1, "q": question.digest(), "t": self.clock(), "n": secrets.token_urlsafe(16)}
        return InputRequiredResult(
            input_requests={
                KEY: ElicitRequest(
                    params=ElicitRequestFormParams(message=question.text(), requested_schema=SCHEMA)
                )
            },
            request_state=json.dumps(state),
        )


def _state(text: str | None) -> dict[str, Any] | None:
    if not text:
        return None
    try:
        state = json.loads(text)
    except ValueError:
        return None
    return state if isinstance(state, dict) and state.get("v") == 1 else None
