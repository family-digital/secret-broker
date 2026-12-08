"""No tool result, log line, audit line or printed output holds a stored value in any encoding.

Every tool is driven through the MCP SDK's client, over success, refusal and error paths, with
logging at DEBUG; then every captured text is searched for every value and every encoding the
redactor knows.
"""

from __future__ import annotations

import json
import logging
from urllib.parse import quote

import pytest
from mcp import Client

from secret_broker.redact import forms
from secret_broker.server import build


def assert_clean(texts: list[str], values: dict[str, str]) -> None:
    blob = "\n".join(texts)
    assert blob.strip(), "nothing was captured"
    for name, value in values.items():
        for form in forms(value):
            try:
                text = form.decode("utf-8")
            except UnicodeDecodeError:
                continue  # the bytes a base64 or hex value decodes to; not text
            assert text not in blob, f"{name} leaked as {form!r}"


@pytest.mark.anyio
async def test_no_output_contains_a_value(setup, values, caplog, capsys) -> None:
    caplog.set_level(logging.DEBUG)
    backend = setup.backend
    api = {"X-Api-Key": "{{secret:API_TOKEN}}"}
    calls = [
        ("list_secrets", {}),
        ("http_request", {"method": "GET", "url": backend.url("/echo-encodings"), "headers": api}),
        (
            "http_request",
            {
                "method": "GET",
                "url": backend.url("/echo-encodings"),
                "headers": {"Authorization": "Bearer {{secret:API_TOKEN}}"},
            },
        ),
        (
            "http_request",
            {"method": "GET", "url": backend.url("/echo-encodings?key={{secret:QUERY_KEY}}")},
        ),
        ("http_request", {"method": "GET", "url": backend.url("/echo?key={{secret:QUERY_KEY}}")}),
        (
            "http_request",
            {
                "method": "POST",
                "url": backend.url("/echo"),
                "headers": {"Content-Type": "application/json"},
                "body": '{"p": "{{secret:BODY_PASS}}"}',
            },
        ),
        ("http_request", {"method": "GET", "url": backend.url("/redirect-echo"), "headers": api}),
        (
            "http_request",
            {
                "method": "GET",
                "url": backend.url(
                    "/redirect?to=" + quote(backend.url("/echo", host="other.example.test"))
                ),
                "headers": api,
            },
        ),
        (
            "http_request",
            {"method": "GET", "url": backend.url("/big?size=9000&at=4090"), "headers": api},
        ),
        ("http_request", {"method": "GET", "url": backend.url("/gzip"), "headers": api}),
        ("http_request", {"method": "GET", "url": backend.url("/binary"), "headers": api}),
        ("http_request", {"method": "HEAD", "url": backend.url("/echo-encodings"), "headers": api}),
        # refusals and errors
        (
            "http_request",
            {
                "method": "GET",
                "url": backend.url("/echo", host="evil.example.test"),
                "headers": api,
            },
        ),
        ("http_request", {"method": "GET", "url": "http://api.example.test/", "headers": api}),
        ("http_request", {"method": "GET", "url": "https://api.example.test:1/x", "headers": api}),
        ("http_request", {"method": "DELETE", "url": backend.url("/echo"), "headers": api}),
        ("sign", {"secret": "HMAC_KEY", "algorithm": "hmac-sha256", "message": "hello"}),
        ("sign", {"secret": "HMAC_KEY", "algorithm": "ed25519", "message": "hello"}),
        (
            "sign",
            {
                "secret": "HMAC_KEY",
                "algorithm": "hmac-sha512",
                "message": "!!",
                "message_encoding": "hex",
            },
        ),
        ("generate_secret", {"name": "NEW_WEBHOOK_SECRET"}),
        ("generate_secret", {"name": "NEW_WEBHOOK_SECRET"}),
        ("generate_secret", {"name": "API_TOKEN"}),
        (
            "http_request",
            {
                "method": "GET",
                "url": backend.url("/echo-encodings"),
                "headers": {"X-Api-Key": "{{secret:NEW_WEBHOOK_SECRET}}"},
            },
        ),
        ("tls_info", {"host": "api.example.test", "port": backend.port}),
        ("tls_info", {"host": "evil.example.test", "port": backend.port}),
        (
            "http_request",
            {
                "method": "GET",
                "url": backend.url("/echo"),
                "headers": {"X-Api-Key": "{{secret:NOPE}}"},
            },
        ),
    ]
    outputs: list[str] = []
    errors = 0
    async with Client(build(setup.broker)) as client:
        for name, arguments in calls:
            result = await client.call_tool(name, arguments)
            errors += bool(result.is_error)
            outputs += [c.text for c in result.content if hasattr(c, "text")]
            if result.structured_content is not None:
                outputs.append(json.dumps(result.structured_content))
    assert errors >= 8, "the refusal paths were not exercised"
    assert any("[REDACTED:API_TOKEN]" in o for o in outputs)

    every_value = dict(values)
    every_value["NEW_WEBHOOK_SECRET"] = setup.store.values["NEW_WEBHOOK_SECRET"]
    captured = capsys.readouterr()
    texts = (
        outputs
        + [r.getMessage() for r in caplog.records]
        + [caplog.text, captured.out, captured.err]
    )
    texts.append(setup.audit_file.read_text())
    assert_clean(texts, every_value)

    # and the backend did receive the real values, so the test is not vacuous
    seen = json.dumps(backend.seen)
    assert values["API_TOKEN"] in seen
    assert every_value["NEW_WEBHOOK_SECRET"] in seen


def test_audit_lines_name_secrets_and_hosts_only(setup, values) -> None:
    setup.broker.http_request(
        "GET", setup.backend.url("/echo"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    lines = [json.loads(line) for line in setup.audit_file.read_text().splitlines()]
    assert lines[-1]["secrets"] == ["API_TOKEN"]
    assert lines[-1]["host"] == "api.example.test"
    assert lines[-1]["status"] == 200
    assert lines[-1]["caller"] == "stdio"
    assert set(lines[-1]) <= {
        "time",
        "caller",
        "seq",
        "prev",
        "tool",
        "outcome",
        "secrets",
        "host",
        "method",
        "status",
        "reason",
    }
