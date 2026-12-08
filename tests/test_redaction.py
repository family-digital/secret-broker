"""Redaction of echoed values: raw, base64 (at any offset), URL-encoded, hex, JSON-escaped."""

from __future__ import annotations

import base64
import html
import json
import re
import secrets
from urllib.parse import quote, quote_plus

import pytest

from secret_broker.redact import Redactor, forms

VALUE = "s3cr3t/" + secrets.token_urlsafe(18) + "+=?"


@pytest.mark.parametrize(
    "echo",
    [
        VALUE,
        base64.b64encode(VALUE.encode()).decode(),
        base64.b64encode(VALUE.encode()).decode().rstrip("="),
        base64.urlsafe_b64encode(VALUE.encode()).decode(),
        base64.b64encode(b"user:" + VALUE.encode()).decode(),  # HTTP Basic: offset 2 mod 3
        base64.b64encode(b"u:" + VALUE.encode()).decode(),  # offset 2
        base64.b64encode(b"x" + VALUE.encode()).decode(),  # offset 1
        base64.b64encode(b"xyz" + VALUE.encode() + b"tail").decode(),  # offset 0, followed
        quote(VALUE, safe=""),
        re.sub("%[0-9A-F]{2}", lambda m: m.group(0).lower(), quote(VALUE, safe="")),
        quote(VALUE),
        quote_plus(VALUE),
        VALUE.encode().hex(),
        VALUE.encode().hex().upper(),
        json.dumps(VALUE)[1:-1],
        json.dumps(VALUE)[1:-1].replace("/", "\\/"),
        VALUE.lower(),
        VALUE.upper(),
        html.escape(VALUE),
    ],
)
def test_every_known_encoding_is_redacted(echo: str) -> None:
    redactor = Redactor({"TOKEN": VALUE})
    out = redactor.text(f"before {echo} after")
    assert "[REDACTED:TOKEN]" in out
    for form in forms(VALUE):
        assert form not in out.encode()


def test_longer_forms_win_over_shorter_ones() -> None:
    redactor = Redactor({"A": "abcdefgh", "B": "abcdefgh-and-more"})
    assert redactor.text("x abcdefgh-and-more y") == "x [REDACTED:B] y"


def test_limited_redaction_never_returns_part_of_a_value() -> None:
    redactor = Redactor({"T": VALUE})
    limit = 50
    for start in range(0, 60):
        data = b"." * start + VALUE.encode() + b"." * 200
        out = redactor.bytes_limited(data[: limit + redactor.longest], limit)
        # no prefix of the value longer than 4 characters may survive
        for n in range(5, len(VALUE) + 1):
            assert VALUE[:n].encode() not in out, (start, n)


def test_a_value_split_across_json_fields_is_a_known_limit() -> None:
    """Documented in docs/threat-model.md: the redactor matches whole encodings only."""
    redactor = Redactor({"T": VALUE})
    half = len(VALUE) // 2
    out = redactor.text(json.dumps({"a": VALUE[:half], "b": VALUE[half:]}))
    assert VALUE[:half] in out and VALUE[half:] in out


def test_redacts_nested_data() -> None:
    redactor = Redactor({"T": VALUE})
    out = redactor.any({"k": [VALUE, {"n": f"x{VALUE}"}], VALUE: 1})
    assert VALUE not in json.dumps(out)


@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be", "latin-1"])
def test_other_byte_encodings_are_redacted_in_bytes(codec: str) -> None:
    value = "caf\u00e9-" + secrets.token_hex(8)
    redactor = Redactor({"T": value})
    out = redactor.apply("before ".encode(codec) + value.encode(codec) + " after".encode(codec))
    assert value.encode(codec) not in out
    assert b"[REDACTED:T]" in out


def test_an_unnamed_value_is_redacted_without_its_name_in_every_form() -> None:
    """A secret an HTTP caller may not use is replaced by [REDACTED]: the marker must not tell
    the caller that the secret exists. Its other forms are found as before, and `matched` still
    knows which value it was."""
    other = "o_" + secrets.token_urlsafe(18) + "/+="
    redactor = Redactor({"MINE": VALUE, "HIDDEN": other}, unnamed=["HIDDEN"])
    echoes = [other, quote(other, safe=""), base64.b64encode(other.encode()).decode()]
    echoes += [other.encode().hex(), json.dumps(other)]
    out = redactor.text(" ".join([VALUE, *echoes]))
    assert out.split(" ")[0] == "[REDACTED:MINE]"
    assert out.count("[REDACTED]") == len(echoes)
    assert "HIDDEN" not in out
    for form in forms(other):
        assert form not in out.encode()
    assert redactor.matched == {"MINE", "HIDDEN"}
