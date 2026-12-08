"""Attempts to break the broker's promise, from the review of 2026-12-03.

Each test is one way a stored value could reach the caller, or a rule could be bypassed. A test
that failed before its fix says so in its docstring; the others show a path that was already
closed. See docs/threat-model.md for the limits that remain.
"""

from __future__ import annotations

import base64
import contextlib
import gzip
import json
import secrets
import threading
import time
import tomllib
import urllib.parse
from typing import Any

import pytest

from secret_broker import net
from secret_broker import policy as policy_module
from secret_broker.broker import BrokerError
from secret_broker.http_auth import BearerAuth, TokenFile
from secret_broker.policy import PolicyError
from secret_broker.redact import Redactor, forms
from secret_broker.stores import StoreError


def leaked(result: Any, value: str) -> bool:
    """Whether any known encoding of value is in the result, or value is in its binary body
    (plain or gzip-compressed)."""
    text = json.dumps(result)
    for form in forms(value):
        try:
            if form.decode("utf-8") in text:
                return True
        except UnicodeDecodeError:
            continue  # raw bytes: looked for in the binary body below
    data = base64.b64decode(result.get("body_base64") or "")
    with contextlib.suppress(OSError, EOFError):
        data += gzip.decompress(data)
    return any(form in data for form in forms(value))


# Redaction ---------------------------------------------------------------------------------------


def test_a_value_written_to_one_host_and_read_from_another_is_redacted(setup, values) -> None:
    """Was a hole: only values allowed for the answering host were redacted, so a value written
    through one host (an allowed body placement) and read back through another host the policy
    lets the agent call came back in clear. Since 2026-12-08 such an answer is withheld whole
    (it holds a value the call did not send; see test_review_findings.py, R5)."""
    backend = setup.backend
    tag = secrets.token_hex(4)
    setup.broker.http_request(
        "POST",
        backend.url(f"/store?id={tag}"),
        headers={"Content-Type": "text/plain"},
        body="{{secret:BODY_PASS}}",
    )
    result = setup.broker.http_request(
        "GET", backend.url(f"/fetch?id={tag}", host="other.example.test")
    )
    assert any(r["body"] == values["BODY_PASS"] for r in backend.seen)  # the backend got it
    assert result["body"] is None
    assert "BODY_PASS" in result["body_withheld"]
    assert not leaked(result, values["BODY_PASS"])


def test_a_value_served_base64_decoded_is_redacted(setup, values) -> None:
    """Was a hole: a value that is itself base64 could come back decoded (an API that takes
    base64 content and serves the bytes), which no listed encoding matched."""
    result = setup.broker.http_request(
        "GET", setup.backend.url("/decoded"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    decoded = base64.urlsafe_b64decode(values["API_TOKEN"] + "=" * (-len(values["API_TOKEN"]) % 4))
    returned = base64.b64decode(result.get("body_base64") or "") or (result["body"] or "").encode()
    assert decoded not in returned
    assert b"[REDACTED:API_TOKEN]" in returned


def test_json_with_html_safe_escapes_is_redacted(setup, values) -> None:
    """Was a hole: Go's JSON encoder writes &, < and > as \\u0026, \\u003c and \\u003e."""
    result = setup.broker.http_request(
        "GET", setup.backend.url("/go-json?key={{secret:QUERY_KEY}}")
    )
    assert "&" in values["QUERY_KEY"]
    assert "[REDACTED:QUERY_KEY]" in result["body"]
    assert not leaked(result, values["QUERY_KEY"])


@pytest.mark.parametrize(
    "path",
    [
        "/te-gzip",  # Transfer-Encoding: gzip, which http.client does not decode
        "/two-encodings",  # Content-Encoding: identity, then Content-Encoding: gzip
        "/gzip-file",  # Content-Type: application/gzip, no Content-Encoding
    ],
)
def test_compressed_bodies_are_withheld_however_they_are_labelled(setup, values, path) -> None:
    """Were holes: only the first Content-Encoding header was read, Transfer-Encoding was not
    read at all, and a compressed file served as the content was returned as base64."""
    result = setup.broker.http_request(
        "GET", setup.backend.url(path), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    assert result["body"] is None
    assert "body_base64" not in result
    assert result["body_withheld"]
    assert not leaked(result, values["API_TOKEN"])


NON_ASCII = "p\u00e4ssw\u00f6rd-"  # a value a person might choose, with letters outside ASCII


def test_a_non_ascii_value_echoed_in_a_header_is_redacted(setup, values) -> None:
    """Was a hole: http.client decodes header values as ISO-8859-1, so a value's UTF-8 bytes
    echoed in a header came back as different characters that exact redaction did not match."""
    value = NON_ASCII + secrets.token_hex(6)
    setup.store.values["BODY_PASS"] = value
    result = setup.broker.http_request(
        "POST",
        setup.backend.url("/body-in-header"),
        headers={"Content-Type": "text/plain"},
        body="{{secret:BODY_PASS}}",
    )
    assert result["headers"]["x-request-id"] == "[REDACTED:BODY_PASS]"
    mojibake = value.encode("utf-8").decode("latin-1")
    assert mojibake not in json.dumps(result, ensure_ascii=False)


def test_a_non_ascii_value_echoed_in_iso_8859_1_is_redacted(setup, values) -> None:
    """Was a hole: a backend that writes text in ISO-8859-1 sends other bytes than UTF-8."""
    value = NON_ASCII + secrets.token_hex(6)
    setup.store.values["BODY_PASS"] = value
    result = setup.broker.http_request(
        "POST",
        setup.backend.url("/body-latin-1"),
        headers={"Content-Type": "text/plain"},
        body="{{secret:BODY_PASS}}",
    )
    returned = base64.b64decode(result.get("body_base64") or "") or result["body"].encode()
    assert value.encode("latin-1") not in returned
    assert b"[REDACTED:BODY_PASS]" in returned


def test_a_value_split_across_chunks_is_joined_before_redaction(setup, values) -> None:
    """Closed: http.client joins chunks before the broker redacts the body."""
    result = setup.broker.http_request(
        "GET", setup.backend.url("/chunked-split"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    assert result["body"] == "value: [REDACTED:API_TOKEN]\n"


def test_a_redirect_to_a_private_address_is_not_followed(make_broker, backend) -> None:
    """Closed: every hop is resolved and checked like the first request."""
    setup = make_broker(
        allowed_hosts=[f"other.example.test:{backend.port}", f"public.example.test:{backend.port}"]
    )
    to = backend.url("/echo", host="public.example.test")  # resolves to 192.0.2.10 in the tests
    result = setup.broker.http_request("GET", backend.url(f"/redirect?to={to}"))
    assert result["status"] == 302
    assert "private or local address" in result["redirect_not_followed"]


def test_a_refused_redirect_does_not_return_the_host_lowercased(setup, values) -> None:
    """Was a hole: the refusal named the redirect's host after urlsplit had lowercased it, and
    redaction is exact, so a value echoed into the host of a Location came back lowercased."""
    value = values["API_TOKEN"]
    assert value.lower() != value
    result = setup.broker.http_request(
        "GET",
        setup.backend.url("/redirect-secret-host"),
        headers={"X-Api-Key": "{{secret:API_TOKEN}}"},
    )
    assert result["status"] == 302
    assert "redirect_not_followed" in result
    text = json.dumps(result)
    assert value.lower() not in text.lower().replace("[redacted:api_token]", "")
    assert not leaked(result, value)


# Placement ---------------------------------------------------------------------------------------


def test_a_semicolon_cannot_move_a_secret_to_another_query_parameter(setup) -> None:
    """Was a hole: some servers split a query on ';' as well as '&', so
    ?key=x;q={{secret:...}} passed as the allowed `key` but reached such a server as `q`."""
    with pytest.raises(BrokerError, match="query"):
        setup.broker.http_request("GET", setup.backend.url("/echo?key=x;q={{secret:QUERY_KEY}}"))


@pytest.mark.parametrize(
    "url",
    [
        "https://api.example.test:{port}/a/{{{{secret:API_TOKEN}}}}",  # path not allowed
        "https://{{{{secret:API_TOKEN}}}}.example.test:{port}/",  # host
        "https://u:{{{{secret:API_TOKEN}}}}@api.example.test:{port}/",  # userinfo
        "https://api.example.test:{port}/#{{{{secret:API_TOKEN}}}}",  # fragment
        "https://api.example.test:{port}/?{{{{secret:API_TOKEN}}}}=1",  # parameter name
        "https://api.example.test:{port}/?key={{{{ secret:API_TOKEN }}}}",  # loose spelling
    ],
)
def test_placements_outside_the_policy_are_refused(setup, url) -> None:
    """Closed: every place a placeholder could be written but is not allowed is refused."""
    with pytest.raises(BrokerError):
        setup.broker.http_request("GET", url.format(port=setup.backend.port))


def test_a_header_value_cannot_add_a_header(setup) -> None:
    """Closed: a value holding a line break is refused before anything is sent."""
    setup.store.values["API_TOKEN"] = "abcdefgh\r\nX-Injected: 1"
    before = len(setup.backend.seen)
    with pytest.raises(BrokerError, match="line break"):
        setup.broker.http_request(
            "GET", setup.backend.url("/echo"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
        )
    assert len(setup.backend.seen) == before


# Addresses ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    [
        "::7f00:1",  # IPv4-compatible IPv6 (deprecated) holding 127.0.0.1
        "::a9fe:a9fe",  # the same, holding the metadata address
        "fec0::1",  # IPv6 site-local (deprecated), which Python calls global
    ],
)
def test_ipv6_forms_of_private_addresses_are_refused(address) -> None:
    """Was a hole (defence in depth): Python counts these as global addresses."""
    policy = policy_module.parse({"allowed_hosts": ["api.example.test"]})
    with pytest.raises(net.AddressRefused):
        net.resolve_checked(policy, "api.example.test", 443, lambda h, p: [address])


def test_dns_answers_are_checked_once_and_pinned(make_broker, backend) -> None:
    """Closed: the broker resolves once, checks every address and connects to a checked one; a
    second, different answer (rebinding) is never asked for."""
    calls: list[str] = []

    def rebinding(host: str, port: int) -> list[str]:
        calls.append(host)
        return ["127.0.0.1"] if len(calls) == 1 else ["169.254.169.254"]

    setup = make_broker()
    setup.broker.resolver = rebinding
    result = setup.broker.http_request("GET", backend.url("/echo", host="other.example.test"))
    assert result["status"] == 200
    assert calls == ["other.example.test"]


# generate_secret, the HTTP transport, the policy -------------------------------------------------


def test_generate_secret_never_replaces_a_value_under_concurrency(setup) -> None:
    """Was a hole: two calls at once could both find no value and both write, so the second
    replaced a value the first had already created."""
    store = setup.store
    real_get = store.get

    def slow_get(secret):  # type: ignore[no-untyped-def]
        found = real_get(secret)
        time.sleep(0.05)
        return found

    store.get = slow_get  # type: ignore[method-assign]
    writes: list[str] = []
    real_set = store.set

    def counting_set(name: str, value: str) -> None:
        writes.append(name)
        real_set(name, value)

    store.set = counting_set  # type: ignore[method-assign]
    outcomes: list[str] = []

    def call() -> None:
        try:
            setup.broker.generate_secret("NEW_WEBHOOK_SECRET")
            outcomes.append("created")
        except BrokerError:
            outcomes.append("refused")

    threads = [threading.Thread(target=call) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(outcomes) == ["created", "refused", "refused", "refused"]
    assert writes == ["NEW_WEBHOOK_SECRET"]


@pytest.mark.anyio
@pytest.mark.parametrize("kind", ["websocket", "something-else"])
async def test_the_http_transport_refuses_every_scope_but_http_and_lifespan(kind, tmp_path) -> None:
    """Was a gap (no route used it yet): the bearer check looked only at `http` scopes, so a
    WebSocket scope reached the app without a token."""
    reached: list[str] = []

    async def app(scope, receive, send):  # type: ignore[no-untyped-def]
        reached.append(scope["type"])

    sent: list[dict[str, Any]] = []

    async def send(message):  # type: ignore[no-untyped-def]
        sent.append(message)

    async def receive():  # type: ignore[no-untyped-def]
        return {"type": "websocket.connect"}

    auth = BearerAuth(app, TokenFile(tmp_path / "http-tokens.json"))
    await auth({"type": kind, "headers": []}, receive, send)
    assert reached == []
    await auth({"type": "lifespan"}, receive, send)
    assert reached == ["lifespan"]


def test_the_file_stores_key_entry_cannot_be_a_secret_name() -> None:
    """Was a gap: the encrypted file store keeps its key in the keychain under a name that a
    policy could also declare, and `secret-broker set` would then overwrite the file's key."""
    with pytest.raises(policy_module.PolicyError, match="reserved"):
        policy_module.parse({"secrets": {"__secret_broker_file_key__": {"hosts": []}}})


def test_redaction_is_exact_and_whole_value_only() -> None:
    """Documented limit (threat model, side channels): redaction confirms a whole guess, never a
    part of a value, so it cannot be used to learn a random value piece by piece."""
    value = "k" + secrets.token_urlsafe(20)
    redactor = Redactor({"T": value})
    for n in range(1, len(value)):
        assert "REDACTED" not in redactor.text(value[:n] + "#")


def test_an_answer_is_checked_for_every_secret_in_the_policy(make_broker, backend) -> None:
    """The broker reads every value the policy names to check an answer, including values that
    may not go to the answering host; one it cannot read stops the call rather than letting an
    unchecked answer through."""
    setup = make_broker(
        secrets={"ELSEWHERE": {"hosts": ["unrelated.example.test"], "store": "file"}}
    )

    class Unreadable:
        kind = "file"
        writable = False

        def get(self, secret):  # type: ignore[no-untyped-def]
            raise StoreError("the store could not be read (test)")

    setup.broker.stores._open["file"] = Unreadable()  # type: ignore[assignment]
    with pytest.raises(BrokerError, match="ELSEWHERE could not be read"):
        setup.broker.http_request("GET", backend.url("/echo", host="other.example.test"))


# Request headers ---------------------------------------------------------------------------------


def test_range_requests_cannot_read_a_stored_value_back_in_pieces(setup, values) -> None:
    """Was a hole (review R1): any header the broker did not set was forwarded, so a value
    written through an allowed body placement could be read back with `Range: bytes=i-j`, a few
    bytes at a time; no piece matches a form of the value, so every piece came back in clear."""
    backend = setup.backend
    tag = secrets.token_hex(4)
    setup.broker.http_request(
        "POST",
        backend.url(f"/store?id={tag}"),
        headers={"Content-Type": "text/plain"},
        body="{{secret:BODY_PASS}}",
    )
    before = len(backend.seen)
    pieces = []
    for start in range(0, len(values["BODY_PASS"]), 4):
        with contextlib.suppress(BrokerError):
            answer = setup.broker.http_request(
                "GET",
                backend.url(f"/fetch?id={tag}", host="other.example.test"),
                headers={"Range": f"bytes={start}-{start + 3}"},
            )
            pieces.append(answer["body"])
    assert "".join(pieces) != values["BODY_PASS"]
    assert len(backend.seen) == before


@pytest.mark.parametrize("header", ["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"])
@pytest.mark.parametrize(
    ("method", "url", "headers"),
    [
        ("POST", "/echo", {"X-Api-Key": "{{secret:API_TOKEN}}"}),  # GET and POST only
        ("GET", "/echo?key={{secret:QUERY_KEY}}", {}),  # GET only
    ],
    ids=["post-secret", "get-only-secret"],
)
def test_a_secret_cannot_be_sent_with_a_method_override_header(
    setup, header, method, url, headers
) -> None:
    """Was a hole (review R2): `methods` bounds what a secret can do, but method-override
    headers were forwarded, so a backend that honours them ran the request as DELETE."""
    before = len(setup.backend.seen)
    with pytest.raises(BrokerError, match="never sent"):
        setup.broker.http_request(
            method, setup.backend.url(url), headers={**headers, header: "DELETE"}
        )
    assert len(setup.backend.seen) == before


@pytest.mark.parametrize(
    ("url", "headers", "body"),
    [
        ("/echo?_method=DELETE", {"X-Api-Key": "{{secret:API_TOKEN}}"}, None),
        (
            "/echo",
            {"Content-Type": "application/x-www-form-urlencoded"},
            "_method=DELETE&password={{secret:BODY_PASS}}",
        ),
        (
            "/echo",
            {"Content-Type": "application/json"},
            '{"_method": "DELETE", "password": "{{secret:BODY_PASS}}"}',
        ),
        (
            "/echo",
            {"Content-Type": "text/plain"},  # some servers read a form whatever the type says
            "_METHOD=delete&password={{secret:BODY_PASS}}",
        ),
    ],
    ids=["query", "form", "json", "mislabelled-form"],
)
def test_a_secret_cannot_be_sent_with_a_method_parameter(setup, url, headers, body) -> None:
    """Was a hole (review R2): Rails, Laravel, Symfony and Express's method-override read a
    `_method` parameter in the query or body as the method to run."""
    before = len(setup.backend.seen)
    with pytest.raises(BrokerError, match="_method"):
        setup.broker.http_request("POST", setup.backend.url(url), headers=headers, body=body)
    assert len(setup.backend.seen) == before
    # Without a secret, the request is the agent's own: nothing in the policy bounds its method.
    setup.broker.http_request(
        "POST", setup.backend.url(url.split("?")[0], host="other.example.test"), body="_method=x"
    )


def test_only_the_request_headers_the_policy_allows_are_sent(make_broker, backend) -> None:
    """Was a hole (the root of R1 and R2): every header the broker did not set itself was
    forwarded. Now a request sends only a short default set, the headers a secret is placed in,
    and those the policy's request_headers adds."""
    url = backend.url("/echo", host="other.example.test")
    setup = make_broker()
    with pytest.raises(BrokerError, match="request_headers"):
        setup.broker.http_request("GET", url, headers={"X-Debug": "1"})
    setup = make_broker(request_headers=["X-Debug"])
    setup.broker.http_request(
        "GET",
        url,
        headers={"X-Debug": "1", "accept": "application/json", "X-Api-Key": "not a secret"},
    )
    sent = backend.last["headers"]
    assert sent["x-debug"] == "1" and sent["accept"] == "application/json"
    assert sent["x-api-key"] == "not a secret"  # API_TOKEN's placement header


# Paths -------------------------------------------------------------------------------------------


@pytest.fixture
def paths_setup(make_broker, backend):  # type: ignore[no-untyped-def]
    return make_broker(
        secrets={
            "API_TOKEN": {
                "hosts": [f"api.example.test:{backend.port}"],
                "methods": ["GET"],
                "placements": ["header:X-Api-Key"],
                "paths": ["/echo", "/redirect", "/v1/items/**"],
            }
        }
    )


@pytest.mark.parametrize(
    "path",
    [
        "/v1/items/../admin",
        "/v1/items/./../admin",
        "/v1/items/%2e%2e/admin",
        "/v1/items/.%2E/admin",
        "/v1/items/..%2Fadmin",
        "/v1/items%2F..%2Fadmin",
        "//admin",
        "/v1/items//../admin",
        "/v1/items;x=/../admin",
        "/v1/items/..;/admin",
        "/v1/items/..\\admin",
        "/v1/items/..%5Cadmin",
        "/v1/items/%252e%252e/admin",
        "/v1/items/%EF%BC%8E%EF%BC%8E/admin",  # fullwidth full stops, which fold to ..
        "/v1/items/%E2%80%A5/admin",  # the two dot leader, which folds to ..
        "/v1/items/a%EF%BC%8Fadmin",  # a fullwidth solidus, which folds to /
        "/v1/items/%C0%AE%C0%AE/admin",  # an overlong encoding of .
        "/v1/items/%2",
        "/admin",
        "/V1/items/1",
        "/echo/more",
        "/v1/item",
    ],
)
def test_a_secret_never_goes_to_a_path_outside_its_paths(paths_setup, path) -> None:
    """A path the secret's `paths` do not allow, or one servers could read as such a path, is
    refused before anything is sent."""
    backend = paths_setup.backend
    before = len(backend.seen)
    with pytest.raises(BrokerError) as caught:
        paths_setup.broker.http_request(
            "GET", backend.url(path), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
        )
    assert "path" in str(caught.value)
    assert len(backend.seen) == before


@pytest.mark.parametrize(
    ("path", "sent"),
    [
        ("/echo", "/echo"),
        ("/echo/", "/echo/"),
        ("/v1/items", "/v1/items"),
        ("/v1/items/a/b", "/v1/items/a/b"),
        ("/v1/%69tems/1", "/v1/items/1"),
        ("/v1/items/a%2db/%c3%a9", "/v1/items/a-b/%C3%A9"),
    ],
)
def test_an_allowed_path_is_sent_in_its_normal_form(paths_setup, values, path, sent) -> None:
    backend = paths_setup.backend
    paths_setup.broker.http_request(
        "GET", backend.url(path), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    assert backend.last["raw_path"] == sent
    assert backend.last["headers"]["x-api-key"] == values["API_TOKEN"]


@pytest.mark.parametrize(
    "to", ["/admin", "/v1/items/%2e%2e/admin", "/v1/items/%252e/admin", "//admin/x"]
)
def test_a_redirect_to_a_path_the_secret_may_not_go_is_not_followed(paths_setup, to) -> None:
    """Every hop's path is checked like the first request's."""
    backend = paths_setup.backend
    before = len(backend.seen)
    result = paths_setup.broker.http_request(
        "GET",
        backend.url("/redirect?to=" + urllib.parse.quote(to, safe="")),
        headers={"X-Api-Key": "{{secret:API_TOKEN}}"},
    )
    assert result["redirect_not_followed"]
    assert [r["path"] for r in backend.seen[before:]] == ["/redirect"]


def test_a_redirect_to_an_allowed_path_is_followed(paths_setup, values) -> None:
    backend = paths_setup.backend
    result = paths_setup.broker.http_request(
        "GET",
        backend.url("/redirect?to=" + urllib.parse.quote("/v1/%69tems/x", safe="")),
        headers={"X-Api-Key": "{{secret:API_TOKEN}}"},
    )
    assert "redirect_not_followed" not in result
    assert backend.last["raw_path"] == "/v1/items/x"
    assert backend.last["headers"]["x-api-key"] == values["API_TOKEN"]


# Policy text -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        {"secrets": {"X\n": {"hosts": []}}},
        {"secrets": {"A": {"placements": ["header:X-Key\n"]}}},
        {"secrets": {"A": {"placements": ["query:key\n"]}}},
        {"secrets": {"A": {"hosts": ["api.example.com\n"]}}},
        {"secrets": {"A": {"rate_limit": "1/minute\n"}}},
        {"request_headers": ["X-Debug\n"]},
    ],
)
def test_a_name_with_a_trailing_newline_is_refused(raw) -> None:
    """Was a hole (review R9): the name patterns ended in `$`, which also matches before a final
    newline, so "X\\n" passed as a secret name and `policy add` then wrote a policy that did not
    load."""
    with pytest.raises(PolicyError):
        policy_module.parse(raw)


@pytest.mark.parametrize("text", ["tab\x7fdel", "nul\x00", "bell\x07", "c1\x85", "sep\u2028"])
def test_dump_never_writes_a_policy_that_does_not_load(text) -> None:
    """Was a hole (review R9b): dump checked the data, not the text it wrote; JSON leaves DEL
    unescaped and TOML forbids it, so a description with one made a policy the broker could not
    start with."""
    raw = {"secrets": {"A": {"hosts": [], "description": text}}}
    assert policy_module.parse(tomllib.loads(policy_module.dump(raw))) == policy_module.parse(raw)


def test_dump_refuses_text_it_cannot_write() -> None:
    with pytest.raises(PolicyError, match="cannot be written"):
        policy_module.dump({"secrets": {"A": {"hosts": [], "description": "half \ud800"}}})


@pytest.mark.parametrize(
    "pattern",
    [
        "*.com",
        "*.example",
        "*.co.uk",
        "*.com.au",
        "*.github.io",
        "*.s3.amazonaws.com",
        "*.pages.dev:8443",
    ],
)
def test_a_wildcard_over_a_public_suffix_is_refused(pattern) -> None:
    """`*.github.io` or `*.com` would let a secret go to a host anyone can register."""
    for raw in (
        {"secrets": {"A": {"hosts": [pattern]}}},
        {"allowed_hosts": [pattern]},
        {"allow_private": [pattern]},
    ):
        with pytest.raises(PolicyError, match="public suffix"):
            policy_module.parse(raw)


@pytest.mark.parametrize("pattern", ["*.example.com", "*.acme.co.uk", "*.api.example.com:8443"])
def test_a_wildcard_under_a_registered_name_is_allowed(pattern) -> None:
    policy_module.parse({"secrets": {"A": {"hosts": [pattern]}}, "allowed_hosts": [pattern]})
