"""Findings of the maintainers' review of 2026-12-08 on redaction, redirects, rate limits, signing
keys, addresses and the TLS probe.

R1 to R15 are that review's findings, fixed in family-digital/launchpad-tracker#20, #22, #24 and
#26, from when the broker lived in that repository; this module holds the tests for those fixed in
#24 and #26. Each test failed before its fix, and its docstring names the finding (R3, R4, ...).
See docs/threat-model.md for the limits that remain.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import secrets
import zlib
from urllib.parse import quote

import pytest

from secret_broker import broker as broker_module
from secret_broker import callers, net, tls_probe
from secret_broker import policy as policy_module
from secret_broker.broker import BrokerError, compressed
from secret_broker.redact import MAX_COMBINATIONS, Redactor, forms
from tests.conftest import resolver as conftest_resolver

# R5: redaction as a guessing oracle ---------------------------------------------------------


def echo_body(setup, body: str, host: str = "other.example.test") -> dict:  # type: ignore[no-untyped-def]
    """A request with no secret to the echo endpoint, holding `body`."""
    return setup.broker.http_request(
        "POST",
        setup.backend.url("/echo", host=host),
        headers={"Content-Type": "text/plain"},
        body=body,
    )


def test_r5_a_short_value_is_refused_rather_than_watched(make_broker, backend) -> None:
    """R5 (medium): a value shorter than 8 characters (from AWS, or written to the keychain by
    another tool) was redacted from every answer, so one echo of 10,000 guesses showed which was
    the value. Now no call runs while such a value is stored: it cannot be checked for safely."""
    setup = make_broker(
        secrets={"DOOR_PIN": {"hosts": [], "description": "a short value from another tool"}},
        max_response_bytes=200_000,
    )
    setup.store.values["DOOR_PIN"] = "4821"
    before = len(backend.seen)
    with pytest.raises(BrokerError, match="DOOR_PIN's stored value is shorter than 8"):
        echo_body(setup, " ".join(f"{i:04d}" for i in range(10_000)))
    assert len(backend.seen) == before, "nothing is sent while a value cannot be checked"


def test_r5_one_answer_never_shows_which_guess_matched(make_broker) -> None:
    """R5 (medium): an echo of many guesses came back with the right one replaced by
    [REDACTED:NAME], so one call tested thousands of guesses. Now an answer that holds a value
    the call did not send is withheld whole: a call tells at most whether one guess matched."""
    setup = make_broker(
        secrets={"DOOR_CODE": {"hosts": []}},
        max_response_bytes=200_000,
    )
    setup.store.values["DOOR_CODE"] = "48213579"
    guesses = [f"{i:08d}" for i in range(48_210_000, 48_220_000)]
    answer = echo_body(setup, " ".join(guesses))
    text = json.dumps(answer)
    assert "REDACTED" not in text
    assert "48213578" not in text  # not even the guesses that missed
    assert answer["body"] is None
    assert "DOOR_CODE" in answer["body_withheld"]
    assert answer["headers"] == {}


def test_r5_a_withheld_answer_costs_the_rate_limit_of_the_value_it_held(make_broker) -> None:
    """R5 (medium): answers to calls that sent no secret had no rate limit, so guesses were free.
    Now each answer that holds a value the call did not send takes one call from that secret's
    rate limit, and is refused once the limit is reached."""
    now = [1000.0]
    setup = make_broker(
        clock=lambda: now[0],
        secrets={"DOOR_CODE": {"hosts": [], "rate_limit": "1/minute"}},
    )
    setup.store.values["DOOR_CODE"] = "48213579"
    assert echo_body(setup, "48213579")["body"] is None
    with pytest.raises(BrokerError, match="rate limit"):
        echo_body(setup, "48213579")
    assert echo_body(setup, "not the code")["body"] is not None  # a miss costs nothing
    now[0] += 61
    assert echo_body(setup, "48213579")["body"] is None
    lines = [json.loads(line) for line in setup.audit_file.read_text().splitlines()]
    assert lines[0]["reason"] == "foreign-value"
    assert lines[0]["secrets"] == ["DOOR_CODE"]


def test_r5_a_withheld_answer_names_only_secrets_the_caller_may_use(make_broker) -> None:
    """The note on a withheld answer (and the rate-limit refusal) names the value it held only to
    a caller that may use that secret; a caller limited to others is not told the name."""
    now = [1000.0]
    setup = make_broker(
        clock=lambda: now[0],
        secrets={"DOOR_CODE": {"hosts": [], "rate_limit": "1/minute"}, "OTHER": {"hosts": []}},
    )
    setup.store.values["DOOR_CODE"] = "48213579"
    setup.store.values["OTHER"] = "o_" + secrets.token_urlsafe(16)
    reset = callers.current.set(callers.Caller("ci", frozenset({"OTHER"})))
    try:
        answer = echo_body(setup, "48213579")
        with pytest.raises(BrokerError) as caught:
            echo_body(setup, "48213579")
    finally:
        callers.current.reset(reset)
    assert answer["body"] is None
    assert "DOOR_CODE" not in answer["body_withheld"]
    assert "another stored value" in answer["body_withheld"]
    assert "rate limit" in str(caught.value)
    assert "DOOR_CODE" not in str(caught.value)


def test_r5_an_echo_of_a_value_the_call_sent_is_still_redacted_in_place(setup, values) -> None:
    """Legitimate echoes keep working: a value the call sent comes back redacted where it was."""
    result = setup.broker.http_request(
        "GET", setup.backend.url("/echo"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    assert json.loads(result["body"])["headers"]["x-api-key"] == "[REDACTED:API_TOKEN]"


def test_r5_a_refusal_never_runs_the_callers_own_text_through_redaction(setup, values) -> None:
    """R5 (medium): a refusal that repeated the caller's header name after the answer's values
    were loaded redacted it, a guessing oracle with no backend at all. Now the message does not
    hold the caller's text, so a right guess and a wrong one get the same answer."""
    url = setup.backend.url("/echo", host="other.example.test")
    messages = []
    for name in (values["API_TOKEN"], "tok_" + secrets.token_urlsafe(24)):
        with pytest.raises(BrokerError) as caught:
            setup.broker.http_request("GET", url, headers={name: "a\r\nb"})
        messages.append(str(caught.value).replace(name, "NAME"))
    assert messages[0] == messages[1]
    assert "REDACTED" not in messages[0]


# R5, what was left: a "no" was free ------------------------------------------------------------


def test_r5_a_no_is_not_free_calls_that_send_no_secret_are_rate_limited(make_broker) -> None:
    """R5, left over: an answer that held a value was withheld and charged, but a call that sent
    no secret had no rate limit, so an agent could test one list of guesses per call, for free,
    for as long as the answers came back "no". Now such calls take one from the caller's
    `no_secret_rate_limit`, and past it are refused before anything is sent."""
    now = [1000.0]
    setup = make_broker(
        clock=lambda: now[0],
        secrets={"DOOR_CODE": {"hosts": []}},
        no_secret_rate_limit="3/minute",
    )
    setup.store.values["DOOR_CODE"] = "48213579"
    for guess in ("11111111", "22222222", "33333333"):
        assert echo_body(setup, guess)["body"] is not None  # three misses
    before = len(setup.backend.seen)
    with pytest.raises(BrokerError, match=r"send no secret are over their rate limit \(3/minute\)"):
        echo_body(setup, "48213579")
    assert len(setup.backend.seen) == before, "nothing is sent past the limit"
    with pytest.raises(BrokerError, match="rate limit"):
        setup.broker.tls_info("other.example.test", setup.backend.port)  # it counts too
    lines = [json.loads(line) for line in setup.audit_file.read_text().splitlines()]
    assert [(line["outcome"], line.get("reason")) for line in lines[-2:]] == [
        ("refused", "rate-limit")
    ] * 2
    now[0] += 61
    assert echo_body(setup, "48213579")["body"] is None  # a minute later: withheld, as before


def test_r5_calls_that_send_a_secret_do_not_take_from_the_no_secret_limit(setup) -> None:
    api = {"X-Api-Key": "{{secret:API_TOKEN}}"}
    for _ in range(70):
        setup.broker.http_request("GET", setup.backend.url("/status/200"), headers=api)
    assert echo_body(setup, "hello")["body"] is not None


def test_r5_the_no_secret_limit_is_60_a_minute_unless_the_policy_says(make_broker) -> None:
    """With no `no_secret_rate_limit` in the policy (every policy written before it existed), the
    built-in limit applies."""
    now = [1000.0]
    setup = make_broker(clock=lambda: now[0])
    assert setup.broker.policy.no_secret_rate_limit == "60/minute"
    url = setup.backend.url("/status/200", host="other.example.test")
    for _ in range(60):
        assert setup.broker.http_request("GET", url)["status"] == 200
    with pytest.raises(BrokerError, match=r"rate limit \(60/minute\)"):
        setup.broker.http_request("GET", url)
    now[0] += 60
    assert setup.broker.http_request("GET", url)["status"] == 200
    assert setup.broker.list_secrets()["no_secret_rate_limit"] == "60/minute"


def test_r5_the_no_secret_limit_is_counted_per_caller(make_broker) -> None:
    """Over HTTP each caller has its own count: one caller using up its calls does not stop
    another, and none can use another's."""
    setup = make_broker(clock=lambda: 1000.0, no_secret_rate_limit="2/hour")
    url = setup.backend.url("/status/200", host="other.example.test")
    outcomes = []
    for name in ("ci", "ci", "ci", "laptop", "laptop", "laptop"):
        reset = callers.current.set(callers.Caller(name))
        try:
            outcomes.append(setup.broker.http_request("GET", url)["status"])
        except BrokerError:
            outcomes.append("refused")
        finally:
            callers.current.reset(reset)
    assert outcomes == [200, 200, "refused", 200, 200, "refused"]


# R6: what common backends write ---------------------------------------------------------------


def _dotnet_json(value: str) -> str:
    """System.Text.Json's default encoder (ASP.NET Core): + ' " < > & ` and non-ASCII as \\uXXXX."""
    return "".join(f"\\u{ord(c):04X}" if c in "+'\"<>&`" or ord(c) > 127 else c for c in value)


def _go_html(value: str) -> str:
    """Go's html.EscapeString and html/template: &#34; and &#39; for the quotes."""
    return (
        value.replace("&", "&amp;")
        .replace("'", "&#39;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&#34;")
    )


def _js_encode_uri_component(value: str) -> str:
    return quote(value, safe="-_.!~*'()")


def _java_url_encoder(value: str) -> str:
    """java.net.URLEncoder: * unescaped, ~ as %7E, space as +."""
    return quote(value, safe="-_.*").replace("%20", "+").replace("~", "%7E")


@pytest.mark.parametrize(
    ("value", "encode"),
    [
        ("wJalrXUtnFEMI+K7MDENG/bPxRfiCYEXAMPLEKEY", _dotnet_json),  # an AWS-style secret key
        ('p"w\\0f3a9c2e7b1d', _go_html),
        ("k/9f2c!e7*a(1)b", _js_encode_uri_component),
        ("k~9f2c/e7a1b3d", _java_url_encoder),
        # Beyond the four the review named: other choices of the same three encodings.
        ("a=b;c/d" + "0f3a9c2e", lambda v: v.replace("=", "\\u003d")),  # JSON, one escape
        (
            "a<b>c\"d'e" + "0f3a9c2e",
            lambda v: v.translate({60: "&#x3C;", 62: "&#x3E;", 34: "&#x22;"}),  # ' as it is
        ),
        ("a:b@c$d=e~f" + "0f3a9c2e", lambda v: quote(v, safe="@=")),  # URL, an odd safe set
        ("a b+c" + "0f3a9c2e", lambda v: quote(v, safe="+").replace("%20", "+")),
    ],
    ids=[
        "dotnet-json",
        "go-html",
        "js-encodeURIComponent",
        "java-URLEncoder",
        "json-one-escape",
        "html-hex-references",
        "url-odd-safe-set",
        "url-plus-for-space",
    ],
)
def test_r6_common_backend_encodings_are_redacted(value, encode) -> None:
    """R6 (low): ASP.NET Core's default JSON writer, Go's HTML escaper, JavaScript's
    encodeURIComponent and Java's URLEncoder write some values differently from Python's
    encoders, and those echoes came back in clear. The redactor now tries every choice per
    character for these three encodings."""
    echoed = encode(value)
    assert echoed != value
    out = Redactor({"T": value}).text(f"echo: {echoed}")
    assert out == "echo: [REDACTED:T]", f"not redacted: {out}"


def test_r6_the_forms_of_one_value_stay_bounded() -> None:
    """The cost of the new forms: past MAX_COMBINATIONS per encoding, only the common encoders'
    choices are tried, so a value full of punctuation stays cheap, and a long one too."""
    bound = 4 * (MAX_COMBINATIONS + 20)  # JSON (both hex cases), HTML, URL, and the rest
    nasty = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ " + secrets.token_hex(4)
    assert len(forms(nasty)) < bound
    simple = "k/" + secrets.token_hex(8) + "+=&?"
    assert len(forms(simple)) < bound
    pem = "-----BEGIN PRIVATE KEY-----\n" + base64.encodebytes(secrets.token_bytes(2400)).decode()
    assert len(forms(pem)) < 60


# R3: a value in a redirect's host ------------------------------------------------------------


def test_r3_a_value_in_a_redirect_host_is_never_resolved_or_audited(
    make_broker, backend, values
) -> None:
    """R3, R3b (low): with a wildcard host, a backend's redirect to https://<value>.evil.../ was
    followed: the broker asked the DNS resolver for that name (the value in clear text to a
    destination the policy never names) and wrote the host, lowercased, in the audit line. Now a
    redirect that holds a stored value is refused before its host is resolved."""
    setup = make_broker(
        secrets={
            "API_TOKEN": {
                "hosts": [f"api.example.test:{backend.port}", "*.example.test"],
                "placements": ["header:X-Api-Key"],
            }
        }
    )
    asked: list[str] = []

    def recording(host: str, port: int) -> list[str]:
        asked.append(host)
        return ["127.0.0.1"] if host.endswith(".example.test") else conftest_resolver(host, port)

    setup.broker.resolver = recording
    result = None
    with contextlib.suppress(BrokerError):
        result = setup.broker.http_request(
            "GET",
            backend.url("/redirect-secret-host"),
            headers={"X-Api-Key": "{{secret:API_TOKEN}}"},
        )
    value = values["API_TOKEN"].lower()
    assert not any(value in host for host in asked), "the value was sent to the resolver"
    assert value not in setup.audit_file.read_text().lower()
    assert result is not None
    assert "stored value" in result["redirect_not_followed"]


def test_r3_a_redirect_whose_location_holds_a_value_is_not_followed(setup, values) -> None:
    """R3 (low): a Location holding a stored value anywhere (here its query) was followed, which
    sent the value to a place in the request its policy does not name. Now it is not followed,
    and the Location comes back redacted."""
    before = len(setup.backend.seen)
    result = setup.broker.http_request(
        "GET", setup.backend.url("/redirect-echo"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    assert result["status"] == 302
    assert "stored value" in result["redirect_not_followed"]
    assert result["redirect_location"].startswith("/echo?seen=[REDACTED:API_TOKEN]")
    assert len(setup.backend.seen) == before + 1


def test_r3_a_redirect_host_that_is_not_a_plain_name_is_not_followed(setup) -> None:
    """A host written with percent escapes could carry a value past the check in another form."""
    to = f"https://api%2Eexample.test:{setup.backend.port}/echo"
    result = setup.broker.http_request(
        "GET",
        setup.backend.url(f"/redirect?to={quote(to, safe='')}"),
        headers={"X-Api-Key": "{{secret:API_TOKEN}}"},
    )
    assert result["status"] == 302
    assert "host name" in result["redirect_not_followed"]


# R4: redirects and the rate limit -------------------------------------------------------------


def test_r4_redirects_do_not_multiply_sends_past_the_rate_limit(
    make_broker, backend, values
) -> None:
    """R4 (low): the rate limit was taken once per call, but each redirect sent the secret
    again: one call at 1/minute sent it 5 times here. Now each hop that sends it again takes one
    call from the limit, and the redirect is not followed past it."""
    setup = make_broker(
        secrets={
            "API_TOKEN": {
                "hosts": [f"api.example.test:{backend.port}"],
                "placements": ["header:X-Api-Key"],
                "rate_limit": "1/minute",
            }
        }
    )
    target = "/echo"
    for _ in range(4):
        target = "/redirect?to=" + quote(target, safe="")
    before = len(backend.seen)
    result = setup.broker.http_request(
        "GET", backend.url(target), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    sends = [
        r for r in backend.seen[before:] if r["headers"].get("x-api-key") == values["API_TOKEN"]
    ]
    assert len(sends) == 1
    assert "rate limit" in result["redirect_not_followed"]


def test_r4_a_redirect_that_drops_the_body_does_not_count_a_body_secret(
    make_broker, backend, values
) -> None:
    """A 303 sends no body, so a secret placed only in the body is not sent again."""
    setup = make_broker(
        secrets={
            "BODY_PASS": {
                "hosts": [f"api.example.test:{backend.port}"],
                "methods": ["POST", "GET"],
                "placements": ["body"],
                "rate_limit": "1/minute",
            }
        }
    )
    result = setup.broker.http_request(
        "POST",
        backend.url("/redirect?code=303&to=/status/200"),
        headers={"Content-Type": "text/plain"},
        body="{{secret:BODY_PASS}}",
    )
    assert result["status"] == 200


# R7: a short ServerHello --------------------------------------------------------------------


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"\x02\x00\x00\x00",
        b"\x02\x00\x00\x26\x03\x03" + b"\x11" * 32,  # ends before the session id length
        b"\x02\x00\x00\x30\x03\x03" + b"\x11" * 32 + b"\x00\x13\x01\x00\x00\x08\x00\x2b\x00\x02",
    ],
    ids=["empty", "header-only", "no-session-id", "cut-extension"],
)
def test_r7_a_short_server_hello_is_a_probe_error(message) -> None:
    """R7 (low): parse_answer indexed and unpacked without length checks, so a short or odd
    ServerHello raised struct.error or IndexError, which tls_info did not catch."""
    with pytest.raises(tls_probe.ProbeError):
        tls_probe.parse_answer(22, message)


def test_r7_a_probe_that_fails_oddly_still_leaves_the_handshake(setup, monkeypatch) -> None:
    def odd(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise IndexError("index out of range")

    monkeypatch.setattr(tls_probe, "probe", odd)
    info = setup.broker.tls_info("api.example.test", setup.backend.port)
    assert "error" in info["probe"]
    assert info["handshake"]["verified"] is True


# R8: base64 keys and messages -----------------------------------------------------------------


def test_r8_a_base64url_key_is_not_silently_mis_decoded(make_broker) -> None:
    """R8 (low): key_encoding = "base64" decoded without validation, which drops '-' and '_'
    instead of refusing them, so a base64url key (common for webhook secrets) gave a different,
    shorter key and a wrong MAC with no error. Both alphabets are now read correctly."""
    key = "lYxpzGhjBTvw_z4yX1HGDL8-G96Bof7Ubt3AF_PxqGM="  # 32 random bytes, base64url
    setup = make_broker(
        secrets={"WEBHOOK": {"hosts": [], "sign": ["hmac-sha256"], "key_encoding": "base64"}}
    )
    setup.store.values["WEBHOOK"] = key
    result = setup.broker.sign("WEBHOOK", "hmac-sha256", "payload")
    expected = hmac.new(base64.urlsafe_b64decode(key), b"payload", hashlib.sha256).hexdigest()
    assert result["signature"] == expected


@pytest.mark.parametrize(
    "stored",
    ["lYxp+GhjBTvw_z4yX1HGDL8-G96Bof7Ubt3AF_PxqGM=", "lYxpzGhjBTvw z4yX1HGDL8!G96Bof7Ubt3AF"],
    ids=["both-alphabets", "not-base64"],
)
def test_r8_a_key_that_is_not_base64_is_refused(make_broker, stored) -> None:
    setup = make_broker(
        secrets={"WEBHOOK": {"hosts": [], "sign": ["hmac-sha256"], "key_encoding": "base64"}}
    )
    setup.store.values["WEBHOOK"] = stored
    with pytest.raises(BrokerError, match="not valid base64"):
        setup.broker.sign("WEBHOOK", "hmac-sha256", "payload")


def test_r8_a_base64_key_wrapped_over_lines_still_works(make_broker) -> None:
    raw = secrets.token_bytes(96)
    wrapped = base64.encodebytes(raw).decode()  # 76 characters a line
    assert "\n" in wrapped.strip()
    setup = make_broker(
        secrets={"WEBHOOK": {"hosts": [], "sign": ["hmac-sha256"], "key_encoding": "base64"}}
    )
    setup.store.values["WEBHOOK"] = wrapped
    result = setup.broker.sign("WEBHOOK", "hmac-sha256", "payload")
    assert result["signature"] == hmac.new(raw, b"payload", hashlib.sha256).hexdigest()


@pytest.mark.parametrize("message", ["ab!!cd==", "ab+/cd", "abc=d"])
def test_r8b_an_invalid_base64url_message_is_refused(setup, message) -> None:
    """R8b (info): message_encoding = "base64url" dropped characters outside its alphabet, so
    the broker signed other bytes than the caller meant."""
    with pytest.raises(BrokerError, match="not valid base64url"):
        setup.broker.sign("HMAC_KEY", "hmac-sha256", message, message_encoding="base64url")


def test_r8b_a_base64url_message_without_padding_is_read(setup, values) -> None:
    result = setup.broker.sign(
        "HMAC_KEY", "hmac-sha256", "cGF5bG9hZA", message_encoding="base64url"
    )
    expected = hmac.new(values["HMAC_KEY"].encode(), b"payload", hashlib.sha256).hexdigest()
    assert result["signature"] == expected


# R11: the usage table -------------------------------------------------------------------------


def test_r11_unknown_names_do_not_grow_the_usage_table(setup) -> None:
    """R11 (info): sign and generate_secret recorded the caller's name before checking it, so
    every unknown name added an entry to the in-memory usage table and to the audit line."""
    for i in range(200):
        with pytest.raises(BrokerError):
            setup.broker.sign(f"NOPE_{i}" + "x" * 1000, "hmac-sha256", "m")
        with pytest.raises(BrokerError):
            setup.broker.generate_secret(f"NOPE_{i}")
        with pytest.raises(BrokerError):
            setup.broker.http_request(
                "GET", setup.backend.url("/echo"), headers={"X-Api-Key": f"{{{{secret:NOPE_{i}}}}}"}
            )
    assert set(setup.broker._usage) <= set(setup.broker.policy.secrets)
    lines = [json.loads(line) for line in setup.audit_file.read_text().splitlines()]
    assert not any("NOPE_1x" in name for line in lines for name in line.get("secrets", []))


# R12, R13: addresses --------------------------------------------------------------------------


@pytest.mark.parametrize("text", ["::ffff:0:7f00:1", "::ffff:0:a00:1", "::ffff:0:c0a8:101"])
def test_r12_ipv4_translated_ipv6_is_not_public(text) -> None:
    """R12 (info): ::ffff:0:a.b.c.d (SIIT, RFC 2765) holds an IPv4 address as the mapped,
    compatible and NAT64 forms do; Python calls it global and the broker allowed it."""
    policy = policy_module.parse({})
    assert not net.address_allowed(policy, "h.example", 443, ipaddress.ip_address(text))


def test_r12_ipv4_translated_metadata_needs_an_exact_entry() -> None:
    policy = policy_module.parse({"allow_private": ["169.254.0.0/16"]})
    address = ipaddress.ip_address("::ffff:0:a9fe:a9fe")  # 169.254.169.254
    assert not net.address_allowed(policy, "h.example", 443, address)


@pytest.mark.parametrize(
    ("text", "network"),
    [
        ("169.254.170.23", "169.254.0.0/16"),  # EKS Pod Identity Agent
        ("fd00:ec2::23", "fd00:ec2::/64"),  # EKS Pod Identity Agent, IPv6
        ("169.254.170.2", "169.254.0.0/16"),  # ECS task credentials and metadata
        ("fd00:ec2::254", "fd00::/8"),  # EC2 instance metadata, IPv6
        ("fd20:ce::254", "fd00::/8"),  # Compute Engine metadata, IPv6-only instances
        ("fd00:c1::a9fe:a9fe", "fd00::/8"),  # OCI instance metadata, IPv6-only VNICs
        ("100.100.100.200", "100.64.0.0/10"),  # leak-check: allow-pattern (Alibaba metadata)
        ("168.63.129.16", "168.63.0.0/16"),  # leak-check: allow-pattern (Azure WireServer)
    ],
)
def test_r13_metadata_services_need_an_exact_entry(text, network) -> None:
    """R13 (low): the EKS Pod Identity Agent (169.254.170.23, fd00:ec2::23) hands out AWS
    credentials like the instance metadata service, but was not in METADATA, so a broad
    allow_private network reached it. The other clouds' addresses are checked the same way."""
    address = ipaddress.ip_address(text)
    broad = policy_module.parse({"allow_private": [network]})
    assert not net.address_allowed(broad, "h.example", 443, address)
    exact = policy_module.parse({"allow_private": [f"{text}/{address.max_prefixlen}"]})
    assert net.address_allowed(exact, "h.example", 443, address)


# Smaller notes --------------------------------------------------------------------------------


def test_tls_info_results_are_redacted(setup, values, monkeypatch) -> None:
    """Was a gap: tls_info's certificate subject and issuer and its error text were not
    redacted, unlike every other tool's result."""
    real = broker_module.certificate_summary

    def holding_a_value(der):  # type: ignore[no-untyped-def]
        summary = real(der)
        summary["subject"] = f"CN={values['API_TOKEN']}"
        return summary

    monkeypatch.setattr(broker_module, "certificate_summary", holding_a_value)
    info = setup.broker.tls_info("api.example.test", setup.backend.port)
    assert values["API_TOKEN"] not in json.dumps(info)
    assert "API_TOKEN" in info["withheld"]


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        (zlib.compress(b"the value"), "application/octet-stream"),
        (zlib.compress(b"the value", 1), ""),
        (zlib.compress(b"the value", 9), "text/plain"),
        (zlib.compress(b"the value 48213579 " * 3)[:-4], ""),  # cut short: no checksum
        (zlib.compress(b"the value 48213579 " * 3)[:12], ""),  # cut in its first block
        (b"\x04\x22\x4d\x18\x64\x40\xa7" + b"\x00" * 16, "application/octet-stream"),  # lz4
        (b"\xff\x06\x00\x00sNaPpY" + b"\x00" * 8, ""),  # snappy, framed
    ],
    ids=["zlib", "zlib-fast", "zlib-best", "zlib-no-end", "zlib-cut", "lz4-frame", "snappy-frame"],
)
def test_zlib_lz4_and_snappy_bodies_are_withheld(body, content_type) -> None:
    """Was a gap: zlib, lz4 and snappy streams were not recognized as compressed."""
    assert compressed([("Content-Type", content_type)], body) == "a compressed file"


@pytest.mark.parametrize(
    "body",
    [
        b"x^2 + y^2 = r^2\n",
        b"x\x01 not deflate",
        b"xx-large",
        b"80",  # a JSON number: a valid zlib header, and nothing more
        b"8042",
        b"80 items",  # the header asks for a preset dictionary: not decodable, so not zlib
        b"HK is a code",
    ],
)
def test_text_that_starts_like_zlib_is_not_withheld(body) -> None:
    assert compressed([("Content-Type", "text/plain")], body) is None


@pytest.mark.parametrize(
    ("host", "port", "expected"),
    [
        ("api.example.test", 443, "api.example.test"),
        ("api.example.test", 8443, "api.example.test:8443"),
        ("::1", 443, "[::1]"),
        ("2001:db8::1", 8443, "[2001:db8::1]:8443"),
        ("192.0.2.1", 8443, "192.0.2.1:8443"),
    ],
)
def test_an_ipv6_host_is_bracketed_in_the_host_header(host, port, expected) -> None:
    """Was a gap: an IPv6 literal was sent as Host: ::1:8443, which no server can read."""
    assert net.host_header(host, port) == expected


def test_every_call_reads_every_value_afresh(setup, values) -> None:
    """Kept (decision 2026-12-08): no value is cached between calls, so a value changed in its
    store is checked for on the very next call, and one that cannot be read stops the call."""
    new = "tok_" + secrets.token_urlsafe(24)
    setup.store.values["API_TOKEN"] = new
    result = setup.broker.http_request(
        "GET", setup.backend.url("/echo"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    assert new not in json.dumps(result)
    assert values["API_TOKEN"] not in json.dumps(setup.backend.seen[-1])
