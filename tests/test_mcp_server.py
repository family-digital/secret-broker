"""The MCP server, driven through the official SDK client: in process, over stdio and over HTTP."""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

from secret_broker import policy as policy_module
from secret_broker.approval import Approvals
from secret_broker.http_auth import BearerAuth, TokenFile, new_token
from secret_broker.redact import forms
from secret_broker.server import build
from secret_broker.stores import Stores

TOOLS = {"list_secrets", "http_request", "sign", "generate_secret", "tls_info"}
ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.anyio
async def test_lists_exactly_the_five_tools(setup) -> None:
    async with Client(build(setup.broker)) as client:
        tools = await client.list_tools()
    assert {t.name for t in tools.tools} == TOOLS
    schema = {t.name: t.input_schema for t in tools.tools}
    assert set(schema["http_request"]["properties"]) == {
        "method",
        "url",
        "headers",
        "body",
        "follow_redirects",
    }
    # there is no way to read or enter a value through the server
    assert not any(
        "value" in name or "get_secret" in name or "set_secret" in name for name in schema
    )


@pytest.mark.anyio
async def test_a_refusal_is_an_error_result(setup) -> None:
    async with Client(build(setup.broker)) as client:
        result = await client.call_tool(
            "http_request", {"method": "GET", "url": "http://api.example.test/", "headers": {}}
        )
    assert result.is_error
    assert "only https" in result.content[0].text


@pytest.mark.anyio
@pytest.mark.parametrize(
    "body",
    [
        '{"p": "{{secret:BODY_PASS}}"}',
        '[{"p":"{{secret:BODY_PASS}}"},  1.0e0]',
        '"{{secret:BODY_PASS}}"',
        "null",
        "",
        None,
    ],
)
async def test_a_body_reaches_the_backend_as_the_agent_wrote_it(setup, values, body) -> None:
    # The SDK parses a string argument that holds JSON unless the parameter is annotated `str`
    # and nothing else: under `str | None`, a JSON object or array body became an object, which
    # failed validation, and "null" became no body. Each body here is sent byte for byte, its
    # placeholder filled; no body (null) sends none, and "" an empty one.
    async with Client(build(setup.broker)) as client:
        result = await client.call_tool(
            "http_request",
            {
                "method": "POST",
                "url": setup.backend.url("/echo"),
                "headers": {"Content-Type": "application/json"},
                "body": body,
            },
        )
    assert not result.is_error, result.content
    assert result.structured_content["status"] == 200
    sent = setup.backend.last
    if body is None:
        assert sent["body"] == ""
        assert "content-length" not in sent["headers"]
    else:
        value = json.dumps(values["BODY_PASS"])[1:-1]
        assert sent["body"] == body.replace("{{secret:BODY_PASS}}", value)
        assert sent["headers"]["content-length"] == str(len(sent["body"].encode()))


@pytest.mark.anyio
async def test_the_body_is_still_advertised_as_a_string_or_null(setup) -> None:
    async with Client(build(setup.broker)) as client:
        tools = await client.list_tools()
    schema = {t.name: t.input_schema for t in tools.tools}["http_request"]
    assert schema["properties"]["body"] == {
        "anyOf": [{"type": "string"}, {"type": "null"}],
        "default": None,
        "title": "Body",
    }
    assert "body" not in schema.get("required", [])


def write_home(home: Path, backend, pki) -> Path:  # type: ignore[no-untyped-def]
    from tests.conftest import policy_raw

    raw = policy_raw(backend, pki)
    raw["allow_private"] = ["127.0.0.0/8", "::1/128"]
    raw["secrets"]["API_TOKEN"]["hosts"] = [f"localhost:{backend.port}"]
    passphrase = home / "passphrase"
    passphrase.write_text(secrets.token_urlsafe(24))
    raw["store"] = {
        "default": "file",
        "file_key": "passphrase-file",
        "passphrase_file": "passphrase",
        "scrypt_n": 1024,
    }
    (home / "policy.toml").write_text(policy_module.dump(raw))
    approve(home)
    return home


def approve(home: Path) -> None:
    """Approve the policy in `home` as a person would with `secret-broker policy approve`. The
    record goes where the command line would put it: with this policy's file store, in the
    encrypted file; with the keychain, in the test keyring file `broker_env` names."""
    path = home / "policy.toml"
    raw = policy_module.read_raw(path)
    settings = policy_module.parse(raw).store
    Approvals(path, settings, Stores(settings, home)).approve(raw)


def broker_env(home: Path) -> dict[str, str]:
    """The environment for a broker in another process: its home, and a keyring in a file there
    in place of the real keychain."""
    return {
        **os.environ,
        "SECRET_BROKER_HOME": str(home),
        "PYTHON_KEYRING_BACKEND": "tests.file_keyring.FileKeyring",
        "SECRET_BROKER_TEST_KEYRING": str(home / "test-keyring.json"),
        "PYTHONPATH": os.pathsep.join(filter(None, [str(ROOT), os.environ.get("PYTHONPATH")])),
    }


def cli(home: Path, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "secret_broker", *args],
        input=stdin,
        env=broker_env(home),
        capture_output=True,
        text=True,
    )


@pytest.mark.anyio
async def test_stdio_server_end_to_end(tmp_path, backend, pki) -> None:
    home = write_home(tmp_path, backend, pki)
    value = "tok_" + secrets.token_urlsafe(24)
    done = cli(home, "set", "API_TOKEN", stdin=value + "\n")
    assert done.returncode == 0, done.stderr
    assert value not in done.stdout + done.stderr

    errlog = (tmp_path / "server-stderr.log").open("w+")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "secret_broker", "serve"],
        env=broker_env(home),
    )
    async with Client(stdio_client(params, errlog=errlog)) as client:
        tools = await client.list_tools()
        assert {t.name for t in tools.tools} == TOOLS
        result = await client.call_tool(
            "http_request",
            {
                "method": "GET",
                "url": f"https://localhost:{backend.port}/echo-encodings",
                "headers": {"X-Api-Key": "{{secret:API_TOKEN}}"},
            },
        )
        refused = await client.call_tool(
            "http_request",
            {
                "method": "GET",
                "url": f"https://other.example.test:{backend.port}/echo",
                "headers": {"X-Api-Key": "{{secret:API_TOKEN}}"},
            },
        )
    errlog.flush()
    assert not result.is_error, result.content
    assert refused.is_error
    assert backend.last["headers"]["x-api-key"] == value
    body = json.loads(result.structured_content["body"])
    assert body["raw"] == "[REDACTED:API_TOKEN]"

    texts = [json.dumps(result.structured_content), refused.content[0].text]
    texts += [(tmp_path / "server-stderr.log").read_text(), (home / "audit.log").read_text()]
    texts += [(home / "secrets.enc.json").read_text()]
    blob = "\n".join(texts).encode()
    for form in forms(value):
        assert form not in blob


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def serving(broker, tokens: Path) -> Iterator[str]:  # type: ignore[no-untyped-def]
    """The broker over streamable HTTP on a free loopback port, as `serve --http` runs it."""
    broker.default_caller = None
    app = build(broker).streamable_http_app(host="127.0.0.1")
    port = free_port()
    server = uvicorn.Server(
        uvicorn.Config(
            BearerAuth(app, TokenFile(tokens)),
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        server.should_exit = True
        thread.join(5)


@pytest.fixture
def http_server(setup, tmp_path):  # type: ignore[no-untyped-def]
    token = new_token(tmp_path / "http-tokens.json", "test", None)
    with serving(setup.broker, tmp_path / "http-tokens.json") as url:
        yield url, token


def test_http_refuses_callers_without_the_token(http_server) -> None:
    url, token = http_server
    for header in (None, "Bearer wrong-token", f"Basic {token}", f"Bearer {token}x"):
        request = urllib.request.Request(url, method="POST", data=b"{}")
        if header:
            request.add_header("Authorization", header)
        with pytest.raises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=5)
        assert caught.value.code == 401


@pytest.mark.anyio
async def test_http_serves_callers_with_the_token(http_server) -> None:
    url, token = http_server
    headers = {"Authorization": f"Bearer {token}"}
    async with (
        httpx2.AsyncClient(headers=headers) as http,
        Client(streamable_http_client(url, http_client=http)) as client,
    ):
        tools = await client.list_tools()
    assert {t.name for t in tools.tools} == TOOLS


def test_serve_refuses_to_listen_off_loopback_without_tls(tmp_path, backend, pki) -> None:
    home = write_home(tmp_path, backend, pki)
    assert "token new" in cli(home, "serve", "--http").stderr
    assert cli(home, "token", "new", "--name", "test", "--all-secrets").returncode == 0
    done = cli(home, "serve", "--http", "--host", "0.0.0.0")
    assert done.returncode == 2
    assert "without TLS" in done.stderr
