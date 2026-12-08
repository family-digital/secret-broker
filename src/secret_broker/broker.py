"""What the tools do, apart from MCP: checks, substitution, the request, redaction, audit.

Every public method returns data that holds no stored value, and raises BrokerError with a message
that holds none. A refusal happens before any value is read from a store.
"""

from __future__ import annotations

import base64
import binascii
import collections
import hashlib
import hmac
import http.client
import json
import math
import re
import secrets as random
import socket
import ssl
import string
import threading
import time
import zlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, quote_plus, unquote_plus, urljoin, urlsplit

from secret_broker import callers, net, tls_probe
from secret_broker.audit import Audit, AuditError
from secret_broker.policy import (
    BROKER_SETS,
    HEADER_NAME,
    HOST,
    METHODS,
    NEVER_RETURNED,
    NEVER_SENT,
    PathError,
    Policy,
    SecretPolicy,
    normalise_path,
    parse_rate,
)
from secret_broker.redact import EMPTY, Redactor
from secret_broker.stores import StoreError, Stores

PLACEHOLDER = re.compile(r"\{\{secret:([A-Za-z_][A-Za-z0-9_]{0,63})\}\}")
# Anything that looks like the start of a placeholder; one that is not well formed is refused
# rather than sent as literal text.
LOOSE = re.compile(r"\{\{\s*secret\s*:", re.IGNORECASE)
REDIRECTS = {301, 302, 303, 307, 308}
# The parameter some frameworks (Rails, Laravel, Symfony, Express's method-override) read as the
# method, in a query, a form or a JSON body.
METHOD_PARAMETER = re.compile(r"(?<![A-Za-z0-9_])_method(?![A-Za-z0-9_])", re.IGNORECASE)
DEFAULT_RESPONSE_HEADERS = frozenset(
    {
        "cache-control",
        "content-language",
        "content-length",
        "content-type",
        "date",
        "etag",
        "last-modified",
        "link",
        "location",
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
        "request-id",
        "retry-after",
        "www-authenticate",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "x-request-id",
    }
)
TEXT_TYPES = re.compile(
    r"^(text/|application/([a-z.+-]*\+)?(json|xml|javascript|x-www-form-urlencoded))"
)
# Content types and leading bytes of compressed data, which redaction cannot look inside.
COMPRESSED_TYPES = re.compile(
    r"^application/(x-)?(gzip|gzip-compressed|zip|zip-compressed|bzip2?|xz|lzma|lzip|zstd|"
    r"compress|7z-compressed|rar-compressed|vnd\.rar|brotli)\b"
)
COMPRESSED_MAGIC = re.compile(
    rb"^(?:\x1f\x8b"  # gzip
    rb"|PK\x03\x04|PK\x05\x06|PK\x07\x08"  # zip
    rb"|BZh[1-9]1AY&SY"  # bzip2
    rb"|\xfd7zXZ\x00"  # xz
    rb"|\x28\xb5\x2f\xfd"  # zstd
    rb"|7z\xbc\xaf\x27\x1c"  # 7z
    rb"|Rar!\x1a\x07"  # rar
    rb"|\x1f\x9d"  # compress
    rb"|\x04\x22\x4d\x18|\x02\x21\x4c\x18"  # lz4: frame, legacy
    rb"|\xff\x06\x00\x00sNaPpY)"  # snappy, framed
)
MAX_MESSAGE_BYTES = 1024 * 1024
MIN_VALUE_LENGTH = 8
BASE64_STANDARD = re.compile(r"[A-Za-z0-9+/]*={0,2}")
BASE64_URLSAFE = re.compile(r"[A-Za-z0-9_-]*={0,2}")


class BrokerError(Exception):
    """A tool call failed or was refused. The message holds no stored value."""


class Refused(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _AuditDown(Exception):
    """Audit lines are waiting and the log still cannot be written."""


MAX_UNWRITTEN = 1000


def _unlogged(written: bool) -> str:
    if written:
        return ""
    return (
        " (and its audit line could not be written: the broker sends nothing more until the "
        "audit log can be written)"
    )


@dataclass(frozen=True)
class Question:
    """What the person is asked before a call that a secret's `confirm` setting covers: the tool,
    the request and the secret names. Never a value."""

    tool: str
    lines: tuple[str, ...]
    # The whole call, for the digest: what the person is shown may be cut short.
    binding: str = ""
    # Who asks: "stdio", or the HTTP caller's name. Part of the digest, so an answer given to
    # one caller's question never lets another caller's call through.
    caller: str = ""
    # For the audit line written when the question is asked (not part of the digest).
    secrets: tuple[str, ...] = ()
    host: str | None = None
    method: str | None = None

    def text(self) -> str:
        return "\n".join(
            (
                "The agent asks secret-broker to make this call with your secrets.",
                "",
                f"Caller: {shown(self.caller or 'unknown', 64)}",
                f"Tool: {self.tool}",
                *self.lines,
                "",
                "Allow it only if you expected it. Values are never shown.",
            )
        )

    def digest(self) -> str:
        whole = json.dumps([self.text(), self.binding])
        return hashlib.sha256(whole.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Answer:
    """The person's answer to a Question, as the MCP client reported it.

    outcome: accept, decline, cancel, timeout, unsupported (the client cannot ask), invalid,
    failed or reused. An accept carries the digest of the question it answers.
    """

    outcome: str
    digest: str = ""


# A call that needed the person's confirmation and was not made: the audit reason code and the
# message, by the answer's outcome.
NOT_CONFIRMED = {
    "decline": (
        "confirm-declined",
        "the person declined this call; do not repeat it unless they ask you to",
    ),
    "cancel": (
        "confirm-cancelled",
        "the person closed the confirmation without allowing this call",
    ),
    "unsupported": (
        "confirm-unsupported",
        "this call needs the person's confirmation, and the MCP client cannot ask for it (it "
        "does not support elicitation); nothing was sent",
    ),
    "invalid": (
        "confirm-invalid",
        "the confirmation's answer was not valid, so the call was not made",
    ),
    "failed": (
        "confirm-failed",
        "the confirmation could not be asked, so the call was not made",
    ),
    "reused": (
        "confirm-reused",
        "that confirmation was already used; make the call again to be asked again",
    ),
    # The call was cancelled, or the client went away, while the question was open.
    "gone": (
        "confirm-cancelled",
        "the call was cancelled, or the client went away, before the person answered; nothing "
        "was sent",
    ),
}


def shown(text: str, limit: int = 300) -> str:
    """Text the agent wrote, made safe to show the person: unprintable characters (including
    direction overrides) escaped, and cut to `limit` characters."""
    clean = "".join(
        c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text
    )
    return clean if len(clean) <= limit else clean[: limit - 3] + "..."


@dataclass
class _HttpPlan:
    """An http_request that has passed every policy check, before any value is read."""

    method: str
    host: str
    port: int
    path: str
    query: list[str]
    headers: dict[str, str]
    body: str | None
    names: list[str]
    secrets: dict[str, SecretPolicy]
    question: Question | None


class _Call:
    """What the audit log and the error path need to know about the call in progress."""

    def __init__(self) -> None:
        self.caller: str | None = None
        self.secrets: list[str] = []
        self.host: str | None = None
        self.method: str | None = None
        self.status: int | None = None
        self.redactor: Redactor = EMPTY
        # Values an output held that the call did not send: that output is withheld.
        self.withheld: set[str] = set()


class Broker:
    def __init__(
        self,
        policy: Policy,
        stores: Stores,
        audit: Audit,
        resolver: net.Resolver = net.system_resolver,
        clock: Callable[[], float] = time.monotonic,
        default_caller: callers.Caller | None = callers.STDIO,
    ) -> None:
        self.policy = policy
        self.stores = stores
        self.audit = audit
        self.resolver = resolver
        self.clock = clock
        # Who a call without `callers.current` comes from: the stdio session, or, over HTTP,
        # nobody (such a call is refused).
        self.default_caller = default_caller
        self._lock = threading.Lock()
        self._generate_lock = threading.Lock()
        # Recent calls, by secret name, or by ("no-secret", caller) for calls that send none.
        self._recent: dict[Any, collections.deque[float]] = collections.defaultdict(
            collections.deque
        )
        self._usage: dict[str, dict[str, Any]] = collections.defaultdict(
            lambda: {"calls": 0, "refused": 0, "last_used": None}
        )
        self._unwritten: list[dict[str, Any]] = []  # audit lines waiting for the log
        self._lost = 0  # and lines beyond MAX_UNWRITTEN, counted

    # Shared machinery ------------------------------------------------------------------------

    @contextmanager
    def _call(self, tool: str) -> Iterator[_Call]:
        call = _Call()
        try:
            call.caller = self._caller().name
            self._write_unwritten()
            yield call
        except _AuditDown as err:
            self._keep(self._entry(call, tool, "refused", reason="audit-unavailable"))
            raise BrokerError(str(err)) from None
        except Refused as err:
            self._count(call.secrets, refused=True)
            message = self._message(call, err.message)
            written = self._record(call, tool, "refused", reason=err.code)
            raise BrokerError(message + _unlogged(written)) from None
        except net.AddressRefused as err:
            self._count(call.secrets, refused=True)
            message = self._message(call, str(err))
            written = self._record(call, tool, "refused", reason=err.code)
            raise BrokerError(message + _unlogged(written)) from None
        except BrokerError:
            raise
        except Exception as err:  # every other failure, described without its own text
            message = self._message(call, describe(err))
            written = self._record(call, tool, "error", reason=type(err).__name__)
            raise BrokerError(message + _unlogged(written)) from None
        else:
            self._count(call.secrets, refused=False)
            reason = "foreign-value" if call.withheld else None
            if not self._record(call, tool, "ok", status=call.status, reason=reason):
                done = f"the backend answered {call.status}" if call.status else "it was done"
                raise BrokerError(
                    f"the {tool} call went through ({done}), but its audit line could not be "
                    "written, so its result is withheld: do not repeat the call. The broker "
                    "sends nothing more until the audit log can be written."
                )

    @staticmethod
    def _where(call: _Call) -> dict[str, Any]:
        return {
            "caller": call.caller,
            "secrets": sorted(set(call.secrets) | call.withheld),
            "host": call.host,
            "method": call.method,
        }

    # The audit line of a call ----------------------------------------------------------------

    def _entry(self, call: _Call, tool: str, outcome: str, **fields: Any) -> dict[str, Any]:
        """The call's audit line. Its fields go through the call's redactor, like the answer: a
        field that came from a backend (a redirect's host) can never put a value in the log."""
        entry: dict[str, Any] = call.redactor.any({**self._where(call), **fields})  # type: ignore[assignment]
        entry.update(tool=tool, outcome=outcome, when=datetime.now(UTC))
        return entry

    def _record(self, call: _Call, tool: str, outcome: str, **fields: Any) -> bool:
        """Write the call's audit line. If the log cannot be written, keep the line for later
        and return False: the broker then refuses every call until the line is written."""
        entry = self._entry(call, tool, outcome, **fields)
        try:
            self.audit.record(**entry)
        except (OSError, AuditError):
            self._keep(entry)
            return False
        return True

    def _keep(self, entry: dict[str, Any]) -> None:
        with self._lock:
            if len(self._unwritten) < MAX_UNWRITTEN:
                self._unwritten.append(entry)
            else:
                self._lost += 1

    def _write_unwritten(self) -> None:
        """Before any call: write the lines kept while the log could not be written. Fails
        closed: while they cannot be written, no call goes ahead."""
        with self._lock:
            waiting, self._unwritten = self._unwritten, []
            lost, self._lost = self._lost, 0
        if lost:
            waiting.append(
                {"tool": "audit", "outcome": "error", "reason": "lines-lost", "lost": lost}
            )
        for index, entry in enumerate(waiting):
            try:
                self.audit.record(**entry)
            except (OSError, AuditError) as err:
                with self._lock:
                    self._unwritten[:0] = waiting[index:]
                raise _AuditDown(
                    f"the audit log cannot be written ({type(err).__name__}), so the broker "
                    f"sends nothing until it can; {len(waiting) - index} line(s) wait to be "
                    "written"
                ) from None

    def _count(self, names: list[str], refused: bool) -> None:
        now = datetime.now(UTC).isoformat(timespec="seconds")
        with self._lock:
            for name in names:
                if name not in self.policy.secrets:  # never a row for a caller's made-up name
                    continue
                usage = self._usage[name]
                usage["refused" if refused else "calls"] += 1
                if not refused:
                    usage["last_used"] = now

    def _caller(self) -> callers.Caller:
        caller = callers.current.get() or self.default_caller
        if caller is None:
            raise Refused("no-caller", "the call came with no caller")
        return caller

    def _message(self, call: _Call, text: str) -> str:
        """An error message for the caller, redacted; withheld if it held a value the call did
        not send, since a redacted copy would tell the caller which text matched (limit 7)."""
        held = call.redactor.names_in(text.encode("utf-8", errors="surrogatepass"))
        foreign = held - set(call.secrets)
        if not foreign:
            return call.redactor.text(text)
        call.withheld |= foreign
        for name in foreign:
            self._try_rate(self.policy.secrets[name])
        return "the error message held a stored value this call did not send, so it is withheld"

    def _withhold(self, call: _Call, redactor: Redactor) -> set[str]:
        """The values an output held (as redaction found them) that the call did not send.

        Such an output is withheld whole by the caller of this method: a redacted copy would show
        which text matched, so one echo of many guesses would test them all. Each such output
        takes one call from that secret's rate limit, and past the limit the call is refused.
        """
        foreign = redactor.matched - set(call.secrets)
        if not foreign:
            return foreign
        call.withheld |= foreign
        over = sorted(name for name in foreign if not self._try_rate(self.policy.secrets[name]))
        if over:
            raise Refused(
                "rate-limit",
                f"{self._shown(set(over))} is over its rate limit: the answer held its stored "
                "value, which this call did not send",
            )
        return foreign

    def _redactor(self, watched: dict[str, str]) -> Redactor:
        """The redactor for this call's answers. A secret the caller may not use is replaced by
        [REDACTED], without its name: the caller is not told it exists (as in list_secrets, a
        refusal or a withheld answer's note)."""
        caller = self._caller()
        return Redactor(watched, unnamed=[n for n in watched if not caller.may_use(n)])

    def _shown(self, names: set[str]) -> str:
        """The secrets named to the caller: only those it may use; a caller limited to some
        secrets is not told the others' names."""
        caller = callers.current.get() or self.default_caller
        mine = sorted(n for n in names if caller is not None and caller.may_use(n))
        if len(mine) < len(names):
            mine.append("another stored value")
        return ", ".join(mine)

    def _secret(self, name: str) -> SecretPolicy:
        caller = self._caller()
        secret = self.policy.secrets.get(name)
        if secret is None or not caller.may_use(name):
            # A caller limited to some secrets learns nothing about the others, not even that
            # they exist; the audit log tells the two cases apart.
            message = (
                f"the policy has no secret named {name}"
                if caller.secrets is None
                else f"no secret named {name} is available to this caller"
            )
            raise Refused("unknown-secret" if secret is None else "caller-not-allowed", message)
        return secret

    def _take_rate(self, secret: SecretPolicy) -> None:
        if not self._try_rate(secret):
            raise Refused(
                "rate-limit", f"{secret.name} is over its rate limit ({secret.rate_limit})"
            )

    def _take_no_secret_rate(self) -> None:
        """A call that sends no secret takes one from its caller's `no_secret_rate_limit`. Its
        answer is still checked for every stored value, so without a limit an agent could test
        guesses at an echoing host for free, one "no" after another (threat model, limit 7)."""
        limit = self.policy.no_secret_rate_limit
        if not self._try(("no-secret", self._caller().name), parse_rate(limit)):
            raise Refused(
                "rate-limit",
                f"calls that send no secret are over their rate limit ({limit}) for this "
                "caller; wait before the next one (a person can change no_secret_rate_limit in "
                "the policy)",
            )

    def _try_rate(self, secret: SecretPolicy) -> bool:
        """Take one call from the secret's rate limit; False if none is left."""
        return self._try(secret.name, secret.rate())

    def _try(self, key: Any, rate: tuple[int, int] | None) -> bool:
        """Take one call from the limit kept under `key`; False if none is left."""
        if rate is None:
            return True
        count, window = rate
        now = self.clock()
        with self._lock:
            recent = self._recent[key]
            while recent and recent[0] <= now - window:
                recent.popleft()
            if len(recent) >= count:
                return False
            recent.append(now)
            return True

    def _load(self, secret: SecretPolicy) -> str:
        value = self.stores.for_secret(secret).get(secret)
        if value is None:
            raise Refused(
                "no-value",
                f"{secret.name} has no value yet: set it with `secret-broker set {secret.name}`",
            )
        if len(value) < MIN_VALUE_LENGTH:
            raise Refused("short-value", f"{secret.name}'s value is too short to use safely")
        return value

    def _watch(self, values: dict[str, str]) -> dict[str, str]:
        """The values to redact from an answer: those sent, and every other value the policy
        names. Any host may hold any of them and send it back: a value written to one host by one
        request can be read back from the same or another host by a later request, and a key
        shared with a partner (a webhook secret) may be in the partner's answers.

        Every value is read afresh for each call, never cached (decision of 2026-12-08), and one
        that cannot be read, or is shorter than MIN_VALUE_LENGTH, stops the call before anything
        is sent: redacting a short value would make each answer test thousands of guesses."""
        watched = dict(values)
        for secret in self.policy.secrets.values():
            if secret.name in watched:
                continue
            # A secret the caller may not use is not named to it: it is "another stored value".
            who = self._shown({secret.name})
            try:
                value = self.stores.for_secret(secret).get(secret)
            except StoreError:
                raise Refused(
                    "redaction",
                    f"{who} could not be read, so the answer could not be checked for it",
                ) from None
            if not value:
                continue
            if len(value) < MIN_VALUE_LENGTH:
                whose = f"{who}'s stored value" if who == secret.name else who
                raise Refused(
                    "short-value",
                    f"{whose} is shorter than {MIN_VALUE_LENGTH} characters, so answers cannot "
                    "be checked for it without letting a caller test guesses; a person must "
                    "replace it, or take it out of the policy",
                )
            watched[secret.name] = value
        return watched

    def asked(self, question: Question) -> None:
        """Put a question on record just before the person is asked it: an audit line with outcome
        `asked` and reason `confirm-asked`. The call's own line follows when an answer comes; a
        question no answer ever comes for (the client never calls again with it, or goes away)
        is on record all the same. A question that cannot be put on record is not asked."""
        call = _Call()
        call.caller = question.caller or None
        call.secrets = list(question.secrets)
        call.host, call.method = question.host, question.method
        try:
            self._write_unwritten()
            self.audit.record(**self._entry(call, question.tool, "asked", reason="confirm-asked"))
        except (_AuditDown, OSError, AuditError):
            self._keep(self._entry(call, question.tool, "refused", reason="audit-unavailable"))
            raise BrokerError(
                "the audit log cannot be written, so the person was not asked and nothing was "
                "sent; the broker sends nothing until the audit log can be written"
            ) from None

    def _confirmed(self, question: Question | None, answer: Answer | None) -> None:
        """Refuse a call that needed the person's confirmation and did not get it for exactly
        this question. Runs after the policy checks and before any value is read."""
        if question is None:
            return
        if answer is None:
            raise Refused(
                "confirm-required",
                "this call needs the person's confirmation, which the broker asks for through "
                "the MCP client; none was given",
            )
        if answer.outcome == "accept":
            if hmac.compare_digest(answer.digest, question.digest()):
                return
            raise Refused("confirm-mismatch", "the confirmation given was for another call")
        if answer.outcome == "timeout":
            seconds = round(self.policy.confirm_timeout_seconds)
            raise Refused(
                "confirm-timeout",
                f"the person did not answer within {seconds} seconds, so the call was not made",
            )
        code, reason = NOT_CONFIRMED.get(answer.outcome, NOT_CONFIRMED["invalid"])
        raise Refused(code, reason)

    # list_secrets ----------------------------------------------------------------------------

    def list_secrets(self) -> dict[str, Any]:
        with self._call("list_secrets"):
            caller = self._caller()
            with self._lock:
                usage = {name: dict(u) for name, u in self._usage.items()}
            return {
                "placeholder": "{{secret:NAME}}",
                "secrets": [
                    {
                        "name": s.name,
                        "description": s.description,
                        "hosts": list(s.hosts),
                        "methods": list(s.methods),
                        "placements": list(s.placements),
                        "paths": list(s.paths),
                        "sign": list(s.sign),
                        "allow_generate": s.allow_generate,
                        "confirm": s.confirm,
                        "rate_limit": s.rate_limit,
                        "store": s.store or self.policy.store.default,
                        "usage": usage.get(s.name, {"calls": 0, "refused": 0, "last_used": None}),
                    }
                    for s in self.policy.secrets.values()
                    if caller.may_use(s.name)
                ],
                "hosts_without_secrets": list(self.policy.allowed_hosts),
                "no_secret_rate_limit": self.policy.no_secret_rate_limit,
            }

    # http_request ----------------------------------------------------------------------------

    def http_request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        follow_redirects: bool = True,
        confirmation: Answer | None = None,
    ) -> dict[str, Any]:
        """Send the request. A request that a secret's `confirm` setting covers is sent only with
        the person's `confirmation` of exactly this request (see question_for_http)."""
        with self._call("http_request") as call:
            plan = self._plan_http(call, method, url, headers, body)
            self._confirmed(plan.question, confirmation)
            method, host, port = plan.method, plan.host, plan.port
            headers, body, query, names, secrets = (
                plan.headers,
                plan.body,
                plan.query,
                plan.names,
                plan.secrets,
            )
            addresses = net.resolve_checked(self.policy, host, port, self.resolver)
            for secret in secrets.values():
                self._take_rate(secret)
            if not secrets:
                self._take_no_secret_rate()

            values = {n: self._load(s) for n, s in secrets.items()}
            redactor = self._redactor(self._watch(values))
            call.redactor = redactor
            content_type = next((v for k, v in headers.items() if k.lower() == "content-type"), "")

            def fill(text: str, encode: Callable[[str], str]) -> str:
                return PLACEHOLDER.sub(lambda m: encode(values[m.group(1)]), text)

            path = fill(plan.path, lambda v: quote(v, safe=""))
            filled_query = []
            for pair in query:
                key, sep, value = pair.partition("=")
                filled_query.append(key + sep + fill(value, lambda v: quote(v, safe="")))
            target = path + ("?" + "&".join(filled_query) if filled_query else "")
            sent_headers = []
            for key, value in headers.items():
                filled = fill(value, lambda v: v)
                if any(c in filled for c in "\r\n\0"):
                    # Not naming the header: once the values are loaded, a message repeating
                    # the caller's text would be redacted, which would confirm a guess.
                    raise Refused("header", "a header value would hold a line break")
                sent_headers.append((key, filled))
            data = None
            if body is not None:
                if "json" in content_type.lower():
                    data = fill(body, lambda v: json.dumps(v)[1:-1])
                elif "x-www-form-urlencoded" in content_type.lower():
                    data = fill(body, quote_plus)
                else:
                    data = fill(body, lambda v: v)
            payload = data.encode("utf-8") if data is not None else None

            # What a redirect sends again: every header, and the body when the hop keeps it.
            in_headers = {n for v in headers.values() for n in self._placeholders(v)}
            in_body = set(self._placeholders(body)) if body is not None else set()
            redirects: list[dict[str, Any]] = []
            refused_redirect = None
            refused_location = None
            current_url = url
            context = net.tls_context(self.policy)
            limit = self.policy.max_response_bytes
            while True:
                raw = net.send(
                    method,
                    host,
                    port,
                    target,
                    sent_headers,
                    payload,
                    addresses,
                    context,
                    self.policy.timeout_seconds,
                    limit + redactor.longest,
                )
                call.status = raw.status
                location = next((v for k, v in raw.headers if k.lower() == "location"), None)
                if not (follow_redirects and raw.status in REDIRECTS and location):
                    break
                if plan.question is not None:
                    refused_redirect = (
                        "the person confirmed this request, not the one it redirects to; call the "
                        "new location to be asked about it"
                    )
                    refused_location = location
                    break
                if len(redirects) >= self.policy.max_redirects:
                    refused_redirect = "too many redirects"
                    break
                next_url = urljoin(current_url, location)
                try:
                    # Before anything is resolved or sent: a Location holding a stored value is
                    # not followed (its host would go to the DNS resolver and the audit log, its
                    # path or query to the server, where the policy never placed the value).
                    self._check_location(redactor, location, next_url)
                    hop = self._redirect(next_url, raw.status, method, payload, secrets)
                    # Every hop that sends a secret again takes one call from its rate limit.
                    for name in sorted(in_headers | (in_body if hop[4] is not None else set())):
                        self._take_rate(secrets[name])
                except (Refused, net.AddressRefused) as err:
                    refused_redirect = getattr(err, "message", None) or str(err)
                    refused_location = location
                    break
                redirects.append({"status": raw.status, "location": redactor.wire(location)})
                current_url = next_url
                host, port, method, target, payload, addresses = hop
                call.host = host  # checked above: it holds no stored value

            result = self._response(raw, redactor, limit)
            result["secrets_used"] = names
            result["redirects"] = redirects
            if refused_redirect:
                # The reason never repeats the host as parsed (lowercased, so a value in it
                # would escape the exact-match redaction); the Location is shown as sent.
                result["redirect_not_followed"] = redactor.text(refused_redirect)
                result["redirect_location"] = redactor.wire(refused_location or "")
            result = redactor.any(result)  # type: ignore[assignment]
            foreign = self._withhold(call, redactor)
            if foreign:
                return {
                    "status": result["status"],
                    "reason": "",
                    "headers": {},
                    "tls": result["tls"],
                    "body": None,
                    "body_withheld": withheld_note("answer", self._shown(foreign)),
                    "secrets_used": names,
                    "redirects": [],
                }
            return result

    @staticmethod
    def _check_location(redactor: Redactor, location: str, url: str) -> None:
        """Refuse a redirect whose Location holds a stored value, or whose host is not a plain
        host name or address (a value could hide there in an encoding redaction does not know)."""
        host = (urlsplit(url).hostname or "").lower()
        texts = (redactor.wire_bytes(location), url.encode("utf-8", "surrogatepass"), host.encode())
        if any(redactor.names_in(text) for text in texts):
            raise Refused("redirect", "the redirect URL holds a stored value")
        if not (HOST.match(host) and not host.startswith("*")) and not net.is_address(host):
            raise Refused("redirect", "the redirect's host is not a plain host name or address")

    def question_for_http(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
    ) -> Question | None:
        """What to ask the person before this request, or None when no secret it uses asks for
        confirmation (or the policy refuses it anyway, which http_request then reports). Reads no
        value and sends nothing."""
        try:
            return self._plan_http(_Call(), method, url, headers, body).question
        except Refused:
            return None

    def _plan_http(
        self,
        call: _Call,
        method: str,
        url: str,
        headers: dict[str, str] | None,
        body: str | None,
    ) -> _HttpPlan:
        """Every policy check of a request, before any address is resolved or value read."""
        method = method.upper()
        call.method = method
        if method not in METHODS:
            raise Refused("method", f"method {method} is not one the broker sends")
        headers = dict(headers or {})
        parts = urlsplit(url)
        if parts.scheme.lower() != "https":
            raise Refused("scheme", "only https URLs are allowed")
        if LOOSE.search(parts.netloc) or "@" in parts.netloc:
            raise Refused("url", "the host part of the URL may hold only a host name and port")
        try:
            host, port = (parts.hostname or "").lower(), parts.port or 443
        except ValueError:
            raise Refused("url", "the URL's port is not a number") from None
        call.host = host
        if not host:
            raise Refused("url", "the URL has no host")
        if LOOSE.search(parts.fragment):
            raise Refused("placement", "a secret cannot be placed in the URL's fragment")

        uses: list[tuple[str, str]] = []
        uses += [(n, "path") for n in self._placeholders(parts.path)]
        query = parts.query.split("&") if parts.query else []
        for pair in query:
            key, _, value = pair.partition("=")
            if LOOSE.search(key):
                raise Refused("placement", "a secret cannot be placed in a query parameter's name")
            uses += [(n, f"query:{unquote_plus(key)}") for n in self._placeholders(value)]
        for pair in query:
            if ";" in pair and LOOSE.search(pair):
                raise Refused(
                    "placement",
                    "a query parameter that holds a secret cannot hold ';' (some servers "
                    "split the query there, which would move the secret to another parameter)",
                )
        for key, value in headers.items():
            if not isinstance(value, str) or not HEADER_NAME.match(key) or LOOSE.search(key):
                raise Refused("header", "a header name is not valid, or holds a placeholder")
            lower = key.lower()
            if lower in BROKER_SETS:
                raise Refused("header", f"the broker sets the {key} header itself")
            if lower in NEVER_SENT:
                raise Refused("header", f"the {key} header is never sent: {NEVER_SENT[lower]}")
            if not self.policy.allows_request_header(key):
                raise Refused(
                    "header",
                    f"the policy does not let a request send the {key} header (a person can add "
                    "it to the policy's request_headers)",
                )
            uses += [(n, f"header:{key}") for n in self._placeholders(value)]
        if body is not None:
            uses += [(n, "body") for n in self._placeholders(body)]

        names = sorted({n for n, _ in uses})
        call.secrets = names
        if names and (
            any(METHOD_PARAMETER.search(unquote_plus(p.partition("=")[0])) for p in query)
            or (body is not None and METHOD_PARAMETER.search(body))
        ):
            raise Refused(
                "method-override",
                "a request that uses a secret cannot name _method in its query or body, which "
                "some frameworks read as the method to run",
            )
        secrets = {n: self._secret(n) for n in names}
        for name, placement in uses:
            secret = secrets[name]
            if not secret.allows_host(host, port):
                raise Refused("host-not-allowed", f"{name} may not be sent to {host}:{port}")
            if method not in secret.methods:
                raise Refused("method-not-allowed", f"{name} may not be sent with {method}")
            if not secret.allows_placement(placement):
                raise Refused("placement", f"{name} may not be placed in {placement}")
        if not names and not self.policy.any_host_allowed(host, port):
            raise Refused("host-not-allowed", f"{host}:{port} is not in the policy")
        path = parts.path or "/"
        if any(s.paths for s in secrets.values()):
            path = self._checked_path(path, secrets.values())

        question = None
        if any(s.confirms("http_request", method) for s in secrets.values()):
            where = f"https://{host}" + ("" if port == 443 else f":{port}")
            target = path + (f"?{parts.query}" if parts.query else "")
            lines = [
                f"Request: {method} {shown(where + target)}",
                "Secrets: " + ", ".join(f"{n} in {p}" for n, p in sorted(set(uses))),
            ]
            if body is not None:
                lines.append(
                    f"Body, as the agent wrote it ({len(body.encode('utf-8'))} bytes): "
                    + shown(body)
                )
            binding = json.dumps([method, url, headers, body], sort_keys=True)
            question = Question(
                "http_request",
                tuple(lines),
                binding,
                self._caller().name,
                secrets=tuple(names),
                host=host,
                method=method,
            )
        return _HttpPlan(method, host, port, path, query, headers, body, names, secrets, question)

    @staticmethod
    def _checked_path(path: str, secrets: Any) -> str:
        """The request path in normal form, if every secret's paths allow it. The reasons never
        repeat the path: a redirect's path can hold a value the backend echoed."""
        try:
            normal, segments = normalise_path(path, PLACEHOLDER)
        except PathError as err:
            raise Refused("path", f"{err}; write the path in its plain form") from None
        for secret in secrets:
            if not secret.allows_path(segments):
                raise Refused(
                    "path-not-allowed",
                    f"{secret.name} may not be sent to this path; its paths are "
                    + ", ".join(secret.paths),
                )
        return normal

    @staticmethod
    def _placeholders(text: str) -> list[str]:
        names = PLACEHOLDER.findall(text)
        if len(LOOSE.findall(text)) != len(names):
            raise Refused("placeholder", "a placeholder is not well formed: use {{secret:NAME}}")
        return names

    def _redirect(
        self,
        url: str,
        status: int,
        method: str,
        payload: bytes | None,
        secrets: dict[str, SecretPolicy],
    ) -> tuple[str, int, str, str, bytes | None, list[str]]:
        parts = urlsplit(url)
        if parts.scheme.lower() != "https":
            raise Refused("redirect", "the redirect is not to an https URL")
        if "@" in parts.netloc:
            raise Refused("redirect", "the redirect URL holds credentials")
        try:
            host, port = (parts.hostname or "").lower(), parts.port or 443
        except ValueError:
            raise Refused("redirect", "the redirect URL's port is not a number") from None
        if status == 303 or (status in (301, 302) and method == "POST"):
            method, payload = "GET", None
        for secret in secrets.values():
            if not secret.allows_host(host, port):
                raise Refused(
                    "redirect", f"the redirect goes to a host where {secret.name} may not go"
                )
            if method not in secret.methods:
                raise Refused(
                    "redirect", f"the redirect needs {method}, which {secret.name} may not use"
                )
        if not secrets and not self.policy.any_host_allowed(host, port):
            raise Refused("redirect", "the redirect goes to a host that is not in the policy")
        path = parts.path or "/"
        if any(s.paths for s in secrets.values()):
            # Each hop's path is checked like the first request's. The reasons never repeat the
            # path, which the backend wrote and which may hold a value it echoed.
            try:
                path, segments = normalise_path(path)
            except PathError:
                raise Refused(
                    "redirect", "the redirect's path is one that servers read differently"
                ) from None
            for secret in secrets.values():
                if not secret.allows_path(segments):
                    raise Refused(
                        "redirect", f"the redirect goes to a path where {secret.name} may not go"
                    )
        try:
            addresses = net.resolve_checked(self.policy, host, port, self.resolver)
        except net.AddressRefused:
            raise Refused(
                "redirect", "the redirect goes to a host with a private or local address"
            ) from None
        target = path + (f"?{parts.query}" if parts.query else "")
        return host, port, method, target, payload, addresses

    def _response(self, raw: net.RawResponse, redactor: Redactor, limit: int) -> dict[str, Any]:
        wanted = DEFAULT_RESPONSE_HEADERS | set(self.policy.response_headers)
        headers: dict[str, str] = {}
        for key, value in raw.headers:
            lower = key.lower()
            if lower in NEVER_RETURNED or lower not in wanted:
                continue
            value = redactor.wire(value)
            headers[lower] = f"{headers[lower]}, {value}" if lower in headers else value
        result: dict[str, Any] = {
            "status": raw.status,
            "reason": redactor.wire(raw.reason),
            "headers": headers,
            "tls": {"version": raw.tls_version, "cipher": raw.cipher, "group": raw.group},
        }
        withheld = compressed(raw.headers, raw.body)
        if withheld:
            result["body"] = None
            result["body_withheld"] = f"the body is {withheld}, so it could not be checked"
            return result
        body = redactor.bytes_limited(raw.body, limit)
        result["truncated"] = raw.truncated or len(raw.body) > limit
        content_type = headers.get("content-type", "")
        try:
            result["body"] = body.decode("utf-8")
        except UnicodeDecodeError:
            if TEXT_TYPES.match(content_type.lower()) or result["truncated"]:
                result["body"] = body.decode("utf-8", errors="replace")
            else:
                result["body"] = None
                result["body_base64"] = base64.b64encode(body).decode("ascii")
        return result

    # sign ------------------------------------------------------------------------------------

    def sign(
        self,
        secret: str,
        algorithm: str,
        message: str,
        message_encoding: str = "utf-8",
        output_encoding: str = "hex",
        confirmation: Answer | None = None,
    ) -> dict[str, Any]:
        with self._call("sign") as call:
            # Only a name the policy holds reaches the usage table and the audit line (R11).
            call.secrets = [secret] if secret in self.policy.secrets else []
            policy, algorithm, data, question = self._plan_sign(
                secret, algorithm, message, message_encoding, output_encoding
            )
            self._confirmed(question, confirmation)
            self._take_rate(policy)
            value = self._load(policy)
            call.redactor = Redactor({secret: value})
            signature, public_key = make_signature(algorithm, value, policy.key_encoding, data)
            del value
            result: dict[str, Any] = {
                "secret": secret,
                "algorithm": algorithm,
                "signature": encode_output(signature, output_encoding),
                "encoding": output_encoding,
            }
            if public_key is not None:
                result["public_key"] = base64.b64encode(public_key).decode("ascii")
            return call.redactor.any(result)  # type: ignore[return-value]

    def question_for_sign(
        self,
        secret: str,
        algorithm: str,
        message: str,
        message_encoding: str = "utf-8",
        output_encoding: str = "hex",
    ) -> Question | None:
        """What to ask the person before this signature, or None (see question_for_http)."""
        try:
            return self._plan_sign(secret, algorithm, message, message_encoding, output_encoding)[3]
        except Refused:
            return None

    def _plan_sign(
        self,
        secret: str,
        algorithm: str,
        message: str,
        message_encoding: str,
        output_encoding: str,
    ) -> tuple[SecretPolicy, str, bytes, Question | None]:
        policy = self._secret(secret)
        algorithm = algorithm.lower()
        if algorithm not in policy.sign:
            raise Refused("sign-not-allowed", f"{secret} may not sign with {algorithm}")
        data = decode_input(message, message_encoding)
        if len(data) > MAX_MESSAGE_BYTES:
            raise Refused("too-large", "the message is larger than 1 MiB")
        if output_encoding not in ("hex", "base64", "base64url"):
            raise Refused("encoding", "output_encoding should be hex, base64 or base64url")
        question = None
        if policy.confirms("sign"):
            question = Question(
                "sign",
                (
                    f"Secret: {secret}, signing with {algorithm}",
                    f"Message, as the agent wrote it ({len(data)} bytes, {message_encoding}): "
                    + shown(message),
                    f"SHA-256 of the message: {hashlib.sha256(data).hexdigest()}",
                ),
                json.dumps([secret, algorithm, message, message_encoding]),
                self._caller().name,
                secrets=(secret,),
            )
        return policy, algorithm, data, question

    # generate_secret -------------------------------------------------------------------------

    def generate_secret(
        self,
        name: str,
        length: int = 32,
        alphabet: str = "base64url",
        confirmation: Answer | None = None,
    ) -> dict[str, Any]:
        with self._call("generate_secret") as call, self._generate_lock:
            call.secrets = [name] if name in self.policy.secrets else []
            policy, question = self._plan_generate(name, length, alphabet)
            self._confirmed(question, confirmation)
            store = self.stores.for_secret(policy)
            if not store.writable:
                raise Refused("read-only-store", f"{name}'s store ({store.kind}) is read-only")
            if store.get(policy) is not None:
                raise Refused(
                    "exists",
                    f"{name} already has a value; replace it deliberately with `secret-broker set`",
                )
            value = new_value(length, alphabet)
            store.set(name, value)
            del value
            return {
                "name": name,
                "created": True,
                "store": store.kind,
                "bytes_of_randomness": length,
                "alphabet": alphabet,
            }

    def question_for_generate(
        self, name: str, length: int = 32, alphabet: str = "base64url"
    ) -> Question | None:
        """What to ask the person before creating this value, or None (see question_for_http)."""
        try:
            return self._plan_generate(name, length, alphabet)[1]
        except Refused:
            return None

    def _plan_generate(
        self, name: str, length: int, alphabet: str
    ) -> tuple[SecretPolicy, Question | None]:
        policy = self._secret(name)
        if not policy.allow_generate:
            raise Refused(
                "generate-not-allowed", f"the policy does not let the broker generate {name}"
            )
        if not 16 <= length <= 128:
            raise Refused("length", "length should be 16 to 128 bytes of randomness")
        if alphabet not in ("base64url", "hex", "alphanumeric"):
            raise Refused("alphabet", "alphabet should be base64url, hex or alphanumeric")
        question = None
        if policy.confirms("generate_secret"):
            question = Question(
                "generate_secret",
                (
                    f"Secret: {name}: a new random value ({length} bytes of randomness, "
                    f"{alphabet}) goes into its store, where no one sees it",
                ),
                json.dumps([name, length, alphabet]),
                self._caller().name,
                secrets=(name,),
            )
        return policy, question

    # tls_info --------------------------------------------------------------------------------

    def tls_info(self, host: str, port: int = 443) -> dict[str, Any]:
        with self._call("tls_info") as call:
            host = host.strip().lower().rstrip(".")
            call.host = host
            m = HOST.match(host)
            if not m or m["port"] or host.startswith("*."):
                raise Refused("host", "give a host name, and the port separately")
            if not 0 < port < 65536:
                raise Refused("port", "the port should be 1 to 65535")
            if not self.policy.any_host_allowed(host, port):
                raise Refused("host-not-allowed", f"{host}:{port} is not in the policy")
            addresses = net.resolve_checked(self.policy, host, port, self.resolver)
            self._take_no_secret_rate()
            # The server's answer (certificate names, error text) is redacted like any other;
            # the host is the caller's own text and is returned as given, never run through
            # redaction, which would tell the caller whether it was a stored value.
            redactor = self._redactor(self._watch({}))
            call.redactor = redactor
            timeout = self.policy.timeout_seconds
            result: dict[str, Any] = {"host": host, "port": port, "address": addresses[0]}
            try:
                probe: dict[str, Any] = tls_probe.probe(host, addresses[0], port, timeout).as_dict()
            except Exception as err:  # the probe is best effort: described, never passed through
                probe = {"error": describe(err)}
            answer = {
                "probe": redactor.any(probe),
                "handshake": redactor.any(
                    handshake(host, port, addresses, net.tls_context(self.policy), timeout)
                ),
            }
            foreign = self._withhold(call, redactor)
            if foreign:
                result["withheld"] = withheld_note("server's answer", self._shown(foreign))
                return result
            return result | answer


def handshake(
    host: str, port: int, addresses: list[str], context: ssl.SSLContext, timeout: float
) -> dict[str, Any]:
    """The broker's own TLS handshake with the host: what it negotiated and the certificate."""
    try:
        sock = net.connect_tls(host, port, addresses, context, timeout)
    except ssl.SSLCertVerificationError as err:
        return {"verified": False, "error": f"certificate not accepted: {err.verify_message}"}
    except (OSError, ssl.SSLError) as err:
        return {"verified": False, "error": describe(err)}
    with sock:
        group = getattr(sock, "group", None)
        cipher = sock.cipher()
        out: dict[str, Any] = {
            "verified": True,
            "version": sock.version(),
            "cipher": cipher[0] if cipher else None,
            "group": group() if callable(group) else None,
            "client_openssl": ssl.OPENSSL_VERSION,
        }
        der = sock.getpeercert(binary_form=True)
    if der:
        out["certificate"] = certificate_summary(der)
    return out


def certificate_summary(der: bytes) -> dict[str, Any]:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

    cert = x509.load_der_x509_certificate(der)
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_type = f"RSA-{key.key_size}"
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type = f"EC-{key.curve.name}"
    elif isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
        key_type = type(key).__name__.replace("PublicKey", "")
    else:
        key_type = type(key).__name__.replace("PublicKey", "")
    oid = cert.signature_algorithm_oid.dotted_string
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "public_key": key_type,
        "signature_algorithm": SIGNATURE_OIDS.get(oid, oid),
    }


SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",  # leak-check: allow-pattern (an OID, not an address)
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}


def withheld_note(what: str, names: str) -> str:
    return (
        f"the {what} held the stored value of {names}, which this call did not send; it is "
        "withheld whole, since a redacted copy would show which text matched"
    )


def compressed(headers: list[tuple[str, str]], body: bytes) -> str | None:
    """Why a body cannot be checked for values, or None when it can.

    Every Content-Encoding header and every token in it must be identity; the transfer coding must
    be absent or exactly chunked (the only one http.client decodes); and the body must not be a
    compressed file by its content type or its first bytes.
    """
    codings = [
        token.strip().lower()
        for key, value in headers
        if key.lower() == "content-encoding"
        for token in value.split(",")
    ]
    if any(c not in ("", "identity") for c in codings):
        return "compressed (its Content-Encoding is not identity)"  # the server's text not repeated
    transfer = [
        token.strip().lower()
        for key, value in headers
        if key.lower() == "transfer-encoding"
        for token in value.split(",")
    ]
    if transfer and transfer != ["chunked"]:
        return "sent with a transfer coding the broker does not decode"
    content_type = next((v for k, v in headers if k.lower() == "content-type"), "")
    if (
        COMPRESSED_TYPES.match(content_type.strip().lower())
        or COMPRESSED_MAGIC.match(body)
        or zlib_stream(body)
    ):
        return "a compressed file"
    return None


def zlib_stream(body: bytes) -> bool:
    """Whether the body starts with a zlib stream (RFC 1950): a valid two-byte header, then deflate
    data that decodes without error to some output, whether or not it reaches its end (a stream
    cut short still hides what it holds). Text that happens to start with a valid header (such as
    "x^" or "80") almost never decodes: 1 of 3,000 random 8-word sentences did, none longer. A
    stream that needs a preset dictionary fails to decode, and is not recognized."""
    if len(body) < 3 or body[0] & 0x0F != 8 or body[0] >> 4 > 7 or int.from_bytes(body[:2]) % 31:
        return False
    try:
        return bool(zlib.decompressobj().decompress(body, 1 << 20))  # at most 1 MiB out
    except zlib.error:
        return False


def describe(err: BaseException) -> str:
    """A description of a failure that does not repeat the exception's own text."""
    if isinstance(err, ssl.SSLCertVerificationError):
        return f"the server's certificate was not accepted: {err.verify_message}"
    if isinstance(err, ssl.SSLError):
        return f"TLS failed ({err.reason or type(err).__name__})"
    if isinstance(err, TimeoutError | socket.timeout):
        return "the connection timed out"
    if isinstance(err, socket.gaierror):
        return "the host name did not resolve"
    if isinstance(err, ConnectionRefusedError):
        return "the connection was refused"
    if isinstance(err, OSError):
        return f"the connection failed ({err.strerror or type(err).__name__})"
    if isinstance(err, http.client.HTTPException):
        return f"the server's answer was not valid HTTP ({type(err).__name__})"
    if isinstance(err, StoreError):
        return str(err)
    if isinstance(err, tls_probe.ProbeError):
        return str(err)
    return f"unexpected error ({type(err).__name__})"


def decode_input(message: str, encoding: str) -> bytes:
    try:
        if encoding == "utf-8":
            return message.encode("utf-8")
        if encoding == "base64":
            return base64.b64decode(message, validate=True)
        if encoding == "base64url":
            if not BASE64_URLSAFE.fullmatch(message):  # never drop a character silently
                raise ValueError(encoding)
            data = message.rstrip("=")
            return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
        if encoding == "hex":
            return binascii.unhexlify(message)
    except (ValueError, binascii.Error):
        raise Refused("encoding", f"the message is not valid {encoding}") from None
    raise Refused("encoding", "message_encoding should be utf-8, base64, base64url or hex")


def encode_output(data: bytes, encoding: str) -> str:
    if encoding == "hex":
        return data.hex()
    if encoding == "base64":
        return base64.b64encode(data).decode("ascii")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def base64_either(text: str) -> bytes:
    """Standard or URL-safe base64 (not both in one text), padded or not; anything else is a
    ValueError, never a character dropped."""
    if BASE64_URLSAFE.fullmatch(text):
        text = text.replace("-", "+").replace("_", "/")
    elif not BASE64_STANDARD.fullmatch(text):
        raise ValueError("not base64")
    data = text.rstrip("=")
    return base64.b64decode(data + "=" * (-len(data) % 4), validate=True)


def key_bytes(value: str, key_encoding: str) -> bytes:
    try:
        if key_encoding == "base64":
            return base64_either("".join(value.split()))  # a key may be wrapped over lines
        if key_encoding == "hex":
            return binascii.unhexlify(value.strip())
    except (ValueError, binascii.Error):
        raise Refused("key", f"the stored key is not valid {key_encoding}") from None
    return value.encode("utf-8")


def make_signature(
    algorithm: str, value: str, key_encoding: str, data: bytes
) -> tuple[bytes, bytes | None]:
    """The signature or MAC, and for a signature the public key (raw bytes)."""
    if algorithm in ("hmac-sha256", "hmac-sha512"):
        digest = hashlib.sha256 if algorithm == "hmac-sha256" else hashlib.sha512
        return hmac.new(key_bytes(value, key_encoding), data, digest).digest(), None

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    kinds = {"ed25519": ed25519.Ed25519PrivateKey, "ml-dsa-65": mldsa.MLDSA65PrivateKey}
    kind = kinds[algorithm]
    try:
        if value.lstrip().startswith("-----BEGIN"):
            key = serialization.load_pem_private_key(value.encode("ascii"), password=None)
        else:
            if key_encoding == "utf-8":
                raise Refused("key", f"store a PEM key for {algorithm}, or set key_encoding")
            seed = key_bytes(value, key_encoding)
            key = (
                ed25519.Ed25519PrivateKey.from_private_bytes(seed)
                if algorithm == "ed25519"
                else mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
            )
    except Refused:
        raise
    except (ValueError, TypeError):
        raise Refused("key", f"the stored value is not a {algorithm} private key") from None
    if not isinstance(key, kind):
        raise Refused("key", f"the stored value is not a {algorithm} private key")
    return key.sign(data), key.public_key().public_bytes_raw()


def new_value(length: int, alphabet: str) -> str:
    raw = random.token_bytes(length)
    if alphabet == "hex":
        return raw.hex()
    if alphabet == "base64url":
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    characters = string.ascii_letters + string.digits
    count = math.ceil(length * 8 / math.log2(len(characters)))
    return "".join(random.choice(characters) for _ in range(count))
