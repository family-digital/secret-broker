"""Each HTTP caller has its own token, is limited to its own secrets, and is named in the audit
log; tokens are kept as hashes, revoked at once, and never written anywhere."""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
import stat
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from secret_broker import callers, config
from secret_broker.broker import Broker, BrokerError
from secret_broker.http_auth import (
    BearerAuth,
    TokenError,
    TokenFile,
    migrate,
    new_token,
    revoke,
)
from secret_broker.redact import forms
from secret_broker.stores import StoreError
from tests.conftest import POSIX_MODES
from tests.test_mcp_server import cli, serving, write_home

LIMITED = callers.Caller("ci", frozenset({"API_TOKEN"}))


@contextmanager
def calling_as(caller: callers.Caller) -> Iterator[None]:
    reset = callers.current.set(caller)
    try:
        yield
    finally:
        callers.current.reset(reset)


def audit_lines(path: Path) -> list[dict]:  # type: ignore[type-arg]
    return [json.loads(line) for line in path.read_text().splitlines()]


# The broker, for a caller ------------------------------------------------------------------------


def test_a_caller_is_refused_other_secrets_before_anything_is_sent(setup, values) -> None:
    backend = setup.backend
    sent = len(backend.seen)
    calls = [
        lambda: setup.broker.http_request("GET", backend.url("/echo?key={{secret:QUERY_KEY}}")),
        lambda: setup.broker.http_request(
            "POST",
            backend.url("/echo"),
            headers={"X-Api-Key": "{{secret:API_TOKEN}}", "Content-Type": "application/json"},
            body='{"p": "{{secret:BODY_PASS}}"}',
        ),
        lambda: setup.broker.sign("HMAC_KEY", "hmac-sha256", "hello"),
        lambda: setup.broker.generate_secret("NEW_WEBHOOK_SECRET"),
    ]
    with calling_as(LIMITED):
        for call in calls:
            with pytest.raises(BrokerError, match="is available to this caller"):
                call()
    assert len(backend.seen) == sent
    assert "NEW_WEBHOOK_SECRET" not in setup.store.values
    lines = audit_lines(setup.audit_file)
    assert [(line["caller"], line["reason"]) for line in lines] == [
        ("ci", "caller-not-allowed")
    ] * 4


def test_a_caller_sees_and_uses_only_its_own_secrets(setup) -> None:
    with calling_as(LIMITED):
        listed = setup.broker.list_secrets()
        result = setup.broker.http_request(
            "GET", setup.backend.url("/echo"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
        )
        with pytest.raises(BrokerError) as unknown:
            setup.broker.sign("NOPE_KEY", "hmac-sha256", "hello")
        with pytest.raises(BrokerError) as other:
            setup.broker.sign("HMAC_KEY", "hmac-sha256", "hello")
    assert [s["name"] for s in listed["secrets"]] == ["API_TOKEN"]
    assert result["status"] == 200
    # a name that does not exist and another caller's name read alike
    assert str(unknown.value).replace("NOPE_KEY", "X") == str(other.value).replace("HMAC_KEY", "X")
    assert [line["reason"] for line in audit_lines(setup.audit_file)[-2:]] == [
        "unknown-secret",
        "caller-not-allowed",
    ]


def test_over_http_a_call_without_a_caller_is_refused(setup) -> None:
    setup.broker.default_caller = None
    with pytest.raises(BrokerError, match="no caller"):
        setup.broker.list_secrets()
    assert audit_lines(setup.audit_file)[-1]["reason"] == "no-caller"


# The token file ----------------------------------------------------------------------------------


def test_the_token_file_keeps_hashes_only(tmp_path) -> None:
    path = tmp_path / config.TOKENS_FILE
    token = new_token(path, "ci", ["QUERY_KEY", "API_TOKEN", "API_TOKEN"])
    text = path.read_text()
    assert token not in text
    assert not POSIX_MODES or stat.S_IMODE(path.stat().st_mode) == 0o600
    entry = json.loads(text)["tokens"]["ci"]
    assert entry["sha256"] == hashlib.sha256(token.encode()).hexdigest()
    assert entry["secrets"] == ["API_TOKEN", "QUERY_KEY"]
    tokens = TokenFile(path)
    assert tokens.match(token.encode()) == callers.Caller(
        "ci", frozenset({"API_TOKEN", "QUERY_KEY"})
    )
    assert tokens.match(token.encode() + b"x") is None
    assert tokens.match(entry["sha256"].encode()) is None  # the hash is not a token


@pytest.mark.parametrize(
    ("name", "names", "message"),
    [
        ("two words", ["API_TOKEN"], "a caller's name"),
        ("-ci", ["API_TOKEN"], "a caller's name"),
        ("stdio", ["API_TOKEN"], "local caller"),
        ("cli", None, "local caller"),
        ("ci", [], "at least one secret"),
        ("ci", ["not-a-name"], "not a secret's name"),
    ],
)
def test_names_and_secret_lists_are_checked(tmp_path, name, names, message) -> None:
    with pytest.raises(TokenError, match=message):
        new_token(tmp_path / config.TOKENS_FILE, name, names)


def test_a_name_is_not_reused_while_its_token_lives(tmp_path) -> None:
    path = tmp_path / config.TOKENS_FILE
    first = new_token(path, "ci", None)
    with pytest.raises(TokenError, match="exists"):
        new_token(path, "ci", None)
    assert revoke(path, "ci") and not revoke(path, "ci")
    second = new_token(path, "ci", None)
    assert TokenFile(path).match(first.encode()) is None
    assert TokenFile(path).match(second.encode()) == callers.Caller("ci")


def test_a_damaged_token_file_refuses_every_caller(tmp_path, capsys) -> None:
    path = tmp_path / config.TOKENS_FILE
    token = new_token(path, "ci", None)
    tokens = TokenFile(path)
    assert tokens.match(token.encode()) is not None
    path.write_text('{"format": "something else"}\n')
    assert tokens.match(token.encode()) is None
    assert "every HTTP caller is refused" in capsys.readouterr().err
    path.unlink()
    assert tokens.match(token.encode()) is None


def test_the_one_token_of_earlier_versions_keeps_working_as_default(tmp_path) -> None:
    token = secrets.token_urlsafe(32)
    (tmp_path / config.TOKEN_FILE).write_text(hashlib.sha256(token.encode()).hexdigest() + "\n")
    done = cli(tmp_path, "token", "list")
    assert done.returncode == 0, done.stderr
    assert "moved the bearer token" in done.stderr
    assert "default" in done.stdout and "* (every secret)" in done.stdout
    assert not (tmp_path / config.TOKEN_FILE).exists()
    assert TokenFile(tmp_path / config.TOKENS_FILE).match(token.encode()) == callers.Caller(
        "default"
    )
    assert migrate(tmp_path) is None


def test_token_commands(tmp_path, backend, pki) -> None:
    home = write_home(tmp_path, backend, pki)
    done = cli(home, "token", "new", "--name", "ci", "--secrets", "API_TOKEN, NOT_YET")
    assert done.returncode == 0, done.stderr
    token = done.stdout.strip()
    assert len(token) >= 43 and token not in done.stderr
    assert "not in the policy (yet): NOT_YET" in done.stderr
    assert cli(home, "token", "new", "--name", "ci", "--all-secrets").returncode == 2
    assert cli(home, "token", "new", "--name", "other").returncode == 2  # which secrets?
    listed = cli(home, "token", "list")
    assert listed.stdout.split("\n")[1].split()[:2] == ["ci", "API_TOKEN,NOT_YET"]
    assert listed.stdout.split("\n")[1].split()[-1] == "never"
    assert token not in listed.stdout + listed.stderr
    assert cli(home, "token", "revoke", "ci").returncode == 0
    assert cli(home, "token", "revoke", "ci").returncode == 2
    log = (home / config.AUDIT_FILE).read_text()
    assert token not in log
    assert [
        (line["tool"], line["caller"], line["token_name"], line.get("secrets"))
        for line in audit_lines(home / config.AUDIT_FILE)
    ] == [
        ("token new", "cli", "ci", ["API_TOKEN", "NOT_YET"]),
        ("token revoke", "cli", "ci", None),
    ]
    assert cli(home, "audit", "verify").returncode == 0


def test_a_new_token_is_shown_even_when_its_audit_line_cannot_be_written(tmp_path) -> None:
    (tmp_path / config.AUDIT_FILE).mkdir()  # an audit path that cannot be written
    done = cli(tmp_path, "token", "new", "--name", "ci", "--all-secrets")
    assert done.returncode == 1
    assert "audit line could not be written" in done.stderr
    token = done.stdout.strip()
    assert TokenFile(tmp_path / config.TOKENS_FILE).match(token.encode()) == callers.Caller("ci")


def test_token_list_survives_a_hand_edited_time(tmp_path) -> None:
    path = tmp_path / config.TOKENS_FILE
    new_token(path, "ci", None)
    new_token(path, "laptop", None)
    doc = json.loads(path.read_text())
    doc["tokens"]["ci"]["created"] = "last tuesday"
    doc["tokens"]["laptop"]["created"] = "2026-12-01T00:00:00"  # no zone
    path.write_text(json.dumps(doc))
    done = cli(tmp_path, "token", "list")
    assert done.returncode == 0, done.stderr
    assert "last tuesday" in done.stdout and "2026-12-01T00:00:00" in done.stdout


# Over HTTP, end to end ---------------------------------------------------------------------------


def status_for(url: str, token: str) -> int:
    request = urllib.request.Request(url, method="POST", data=b"{}")
    request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as err:
        return err.code


@pytest.mark.anyio
async def test_two_http_callers_get_their_own_secrets_and_names(
    setup, tmp_path, caplog, capsys
) -> None:
    caplog.set_level(logging.DEBUG)
    tokens = tmp_path / config.TOKENS_FILE
    limited = new_token(tokens, "ci", ["API_TOKEN"])
    full = new_token(tokens, "laptop", None)
    calls = [
        ("list_secrets", {}),
        (
            "http_request",
            {"method": "GET", "url": setup.backend.url("/echo?key={{secret:QUERY_KEY}}")},
        ),
        ("sign", {"secret": "HMAC_KEY", "algorithm": "hmac-sha256", "message": "hello"}),
        ("generate_secret", {"name": "NEW_WEBHOOK_SECRET"}),
    ]

    async def session(url: str, token: str) -> list:  # type: ignore[type-arg]
        headers = {"Authorization": f"Bearer {token}"}
        async with (
            httpx2.AsyncClient(headers=headers) as http,
            Client(streamable_http_client(url, http_client=http)) as client,
        ):
            return [await client.call_tool(name, arguments) for name, arguments in calls]

    with serving(setup.broker, tokens) as url:
        ci = await session(url, limited)
        laptop = await session(url, full)

    assert [s["name"] for s in ci[0].structured_content["secrets"]] == ["API_TOKEN"]
    assert [r.is_error for r in ci] == [False, True, True, True]
    assert all("available to this caller" in r.content[0].text for r in ci[1:])
    assert len(laptop[0].structured_content["secrets"]) == 5
    assert not any(r.is_error for r in laptop), [r.content for r in laptop]

    lines = audit_lines(setup.audit_file)
    assert [line["caller"] for line in lines] == ["ci"] * 4 + ["laptop"] * 4
    assert [line["outcome"] for line in lines] == ["ok"] + ["refused"] * 3 + ["ok"] * 4

    captured = capsys.readouterr()
    texts = [setup.audit_file.read_text(), caplog.text, captured.out, captured.err]
    texts += [json.dumps([c.model_dump(mode="json") for r in ci + laptop for c in r.content])]
    for token in (limited, full):
        assert all(token not in text for text in texts)

    listed = cli(tmp_path, "token", "list").stdout
    assert "never" not in listed  # both were used, after their tokens were made


async def call_as(url: str, token: str, name: str, arguments: dict) -> str:  # type: ignore[type-arg]
    """One tool call over HTTP with the caller's token: the whole result as the caller sees it."""
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http,
        Client(streamable_http_client(url, http_client=http)) as client,
    ):
        result = await client.call_tool(name, arguments)
    return json.dumps(
        [result.is_error, result.structured_content, [c.model_dump() for c in result.content]]
    )


@pytest.mark.anyio
async def test_a_caller_is_never_told_the_name_of_a_secret_it_may_not_use(
    setup, values, tmp_path, monkeypatch
) -> None:
    """Was a gap: list_secrets and refusals hide another caller's secrets, but an answer that
    held one's value marked it [REDACTED:QUERY_KEY], and a stored value that could not be read,
    or was too short, was refused by name. A caller limited to other secrets now sees [REDACTED]
    and "another stored value"; a caller that may use the secret still sees its name."""
    tokens = tmp_path / config.TOKENS_FILE
    ci, laptop = new_token(tokens, "ci", ["API_TOKEN"]), new_token(tokens, "laptop", None)
    hidden = values["QUERY_KEY"]
    # No secret sent; the answer echoes QUERY_KEY's value in many forms (the caller knows it,
    # or guesses it).
    echo = {
        "method": "GET",
        "url": setup.backend.url("/echo-encodings", host="other.example.test"),
        "headers": {"X-Api-Key": hidden},
    }
    send = {
        "method": "GET",
        "url": setup.backend.url("/echo"),
        "headers": {"X-Api-Key": "{{secret:API_TOKEN}}"},
    }
    seen: dict[str, list[str]] = {"ci": [], "laptop": []}

    async def both(arguments: dict) -> None:  # type: ignore[type-arg]
        for name, token in (("ci", ci), ("laptop", laptop)):
            seen[name].append(await call_as(url, token, "http_request", arguments))

    with serving(setup.broker, tokens) as url:
        # The markers themselves, with the answer's withholding switched off (defence in depth:
        # an answer that holds an unsent value is withheld whole before any marker shows).
        with monkeypatch.context() as patch:
            patch.setattr(Broker, "_withhold", lambda self, call, redactor: set())
            await both(echo)
        await both(echo)  # withheld, as it is
        setup.store.values["QUERY_KEY"] = "short"  # a value too short to watch for
        await both(send)

        def unreadable(secret):  # type: ignore[no-untyped-def]
            if secret.name == "QUERY_KEY":
                raise StoreError("the test's store could not be read")
            return setup.store.values.get(secret.name)

        monkeypatch.setattr(setup.store, "get", unreadable)
        await both(send)

    marked, withheld, short, unread = seen["ci"]
    assert "[REDACTED]" in marked and json.loads(marked)[1]["headers"]["x-request-id"]
    assert "another stored value" in withheld
    assert "another stored value is shorter than 8" in short
    assert "another stored value could not be read" in unread
    for text in seen["ci"]:
        assert "QUERY_KEY" not in text
        assert all(form not in text.encode() for form in forms(hidden) if len(form) > 4)
    marked, withheld, short, unread = seen["laptop"]
    assert "[REDACTED:QUERY_KEY]" in marked and "[REDACTED]" not in marked
    assert "QUERY_KEY" in withheld and "QUERY_KEY's stored value is shorter" in short
    assert "QUERY_KEY could not be read" in unread


def test_a_revoked_token_gets_401_at_its_next_request(setup, tmp_path) -> None:
    tokens = tmp_path / config.TOKENS_FILE
    kept, gone = new_token(tokens, "kept", None), new_token(tokens, "gone", None)
    with serving(setup.broker, tokens) as url:
        assert status_for(url, gone) != 401
        revoke(tokens, "gone")
        assert status_for(url, gone) == 401
        assert status_for(url, kept) != 401
        later = new_token(tokens, "later", ["API_TOKEN"])  # and a new one works without a restart
        assert status_for(url, later) != 401


@pytest.mark.anyio
async def test_a_rotated_token_stops_working_without_a_restart(tmp_path) -> None:
    """Was a gap (review of 2026-12-08, R15): the hash was read once at start, so a running
    broker kept accepting a token after it was replaced. The token file is read again whenever
    it changes."""
    path = tmp_path / config.TOKENS_FILE
    old = new_token(path, "ci", None)
    reached: list[str] = []

    async def app(scope, receive, send):  # type: ignore[no-untyped-def]
        reached.append(callers.current_name() or "")

    async def send(message):  # type: ignore[no-untyped-def]
        pass

    async def receive():  # type: ignore[no-untyped-def]
        return {"type": "http.request"}

    def scope(token: str) -> dict:  # type: ignore[type-arg]
        return {"type": "http", "headers": [(b"authorization", f"Bearer {token}".encode())]}

    auth = BearerAuth(app, TokenFile(path))  # as `serve --http` builds it
    await auth(scope(old), receive, send)
    assert reached == ["ci"]
    revoke(path, "ci")  # the operator replaces a leaked token while the broker runs
    new = new_token(path, "ci", None)
    await auth(scope(old), receive, send)
    assert reached == ["ci"]
    await auth(scope(new), receive, send)
    assert reached == ["ci", "ci"]
    assert callers.current.get() is None  # the caller does not outlive its request
