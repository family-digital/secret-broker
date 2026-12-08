"""secret-broker in a minute: an agent calls an API that needs a token, and never holds the token.

From the root of a clone:

    uv sync --locked
    uv run python demo/demo.py

Options:

    --pause SECONDS     wait this long before each step (default 0), to follow it live
    --transcript FILE   also write what each step sent, received and returned, as JSON
    --keep              keep the temporary folder, and the backend running until Ctrl-C, and
                        print an MCP configuration that points Claude Code at this broker
    --check             print nothing unless a check fails (the tests run it this way)

It builds a throwaway world in a temporary folder and removes it at the end: the broker's own
folder, with an approved policy and an encrypted file store, a token generated for this run, and
an HTTPS backend on 127.0.0.1 with a certificate authority made for the run. It never uses a
keychain (every broker process gets keyring's backend that refuses every call, and an audit log
without a keychain anchor), the network beyond loopback, a real secret, or the person's own broker.

Then it starts the real broker, `secret-broker serve`, and drives it over stdio with the MCP SDK's
client, standing in for the agent. Every step checks that the broker behaved as shown, and the
demo exits 1 if one did not, so it is also a test.

What it shows is what the broker keeps out of the conversation. It is not a boundary against an
agent that can run code as the broker's own OS account: see the README, "An agent with a shell".
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import ipaddress
import json
import os
import re
import secrets
import select
import shutil
import ssl
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, TextIO

import anyio
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

from secret_broker.redact import Redactor

NAME = "DEMO_TOKEN"
PLACEHOLDER = "{{secret:" + NAME + "}}"
MARKER = f"[REDACTED:{NAME}]"
ALLOWED_PATH = "/v1/echo"
OTHER_PATH = "/v1/admin"
OTHER_URL = "https://elsewhere.example/collect"
FAIL_KEYRING = "keyring.backends.fail.Keyring"  # refuses every call: no keychain is reached
BROKER = [sys.executable, "-m", "secret_broker"]  # the broker of the environment the demo runs in
TRANSCRIPT_FORMAT = "secret-broker-demo-transcript"
WIDTH = 80

STEPS = (
    "The person writes a policy and approves it",
    "The agent asks what it may use: list_secrets",
    "An allowed call: the broker puts the token in",
    "Calls the policy does not allow",
    "The audit log: every call, no values",
    "Checked: the token appears nowhere the agent can read",
)

CLOSING = """\
What this shows: the agent used DEMO_TOKEN without the token entering the
conversation. It wrote a placeholder; the broker sent the real value only where
the policy allows, and every echo of it came back redacted.

What it does not show: a boundary against an agent that can run code as the
broker's own OS account. Such an agent can read the store (here, the passphrase
file and the encrypted file in $DEMO/broker) or change the policy. See "An agent
with a shell" in README.md, and limit 12 in docs/threat-model.md."""


class DemoFailed(Exception):
    """A step did not behave as the demo shows it."""


def failure_in(error: BaseException) -> DemoFailed | None:
    """The DemoFailed in an error, also when the MCP client's task group wrapped it."""
    if isinstance(error, DemoFailed):
        return error
    if isinstance(error, BaseExceptionGroup):
        for inner in error.exceptions:
            found = failure_in(inner)
            if found is not None:
                return found
    return None


# Output -----------------------------------------------------------------------------------------

STYLES = {
    "heading": "1",
    "command": "1",
    "dim": "2",
    "agent": "36",
    "broker": "32",
    "backend": "33",
    "refused": "31",
    "ok": "32",
    "fail": "1;31",
    "marker": "1;32",
}


class Narrator:
    """Prints the narration: colour only on a terminal and without NO_COLOR, `$DEMO` for the
    temporary folder, and never a line that holds the token. Keeps a plain copy of what it
    printed, which the demo checks too."""

    def __init__(self, out: TextIO, colour: bool, quiet: bool) -> None:
        self.out = out
        self.colour = colour
        self.quiet = quiet
        self.plain: list[str] = []
        terminal = out.isatty()
        self.width = (
            max(WIDTH, shutil.get_terminal_size((WIDTH, 24)).columns) if terminal else WIDTH
        )
        self.folders: list[str] = []
        self.guard: Redactor | None = None

    def hide(self, text: str) -> str:
        for folder in self.folders:
            text = text.replace(folder, "$DEMO")
        return text

    def _clean(self, text: str) -> str:
        text = self.hide(text)
        if self.guard is not None and self.guard.names_in(text.encode("utf-8", "surrogatepass")):
            return "(a line that held the token was withheld by the demo)"
        return text

    def paint(self, text: str, style: str | None) -> str:
        if not self.colour or not style or not text:
            return text
        if style == "agent" and MARKER in text:  # the redaction marker stands out
            on, mark = f"\033[{STYLES['agent']}m", f"\033[{STYLES['marker']}m{MARKER}\033[0m"
            return on + text.replace(MARKER, mark + on) + "\033[0m"
        return f"\033[{STYLES[style]}m{text}\033[0m"

    def say(self, text: str = "", style: str | None = None, prefix: str = "") -> None:
        text = self._clean(text)
        self.plain.append(prefix + text)
        if not self.quiet:
            self.out.write(self.paint(prefix, "dim") + self.paint(text, style) + "\n")
            self.out.flush()

    def heading(self, number: int, title: str) -> None:
        self.say()
        label = f"── {number}. {title} "
        self.say(label + "─" * max(3, WIDTH - len(label)), "heading")

    def labelled(self, label: str, lines: list[str], style: str | None) -> None:
        """Lines under a label of their own: `  agent sent      GET ...`."""
        for i, line in enumerate(lines or [""]):
            self.say(line, style, prefix=f"  {label:<15} " if i == 0 else " " * 18)

    def command(self, command: str, output: str | list[str], note: str | None = None) -> None:
        self.say(f"  $ {command}", "command")
        if note:
            self.say(f"    {note}", "dim")
        lines = output.rstrip("\n").splitlines() if isinstance(output, str) else output
        for line in lines:
            first, *more = fold(line, self.width - 4)
            self.say(f"    {first}", "broker")
            for rest in more:
                self.say(f"    {' ' * FOLD_INDENT}{rest}", "broker")

    def text(self) -> str:
        return "\n".join(self.plain)


def mask(value: str) -> str:
    """The narrator's view of the token: its first 4 characters, then an ellipsis."""
    return value[:4] + "…"


def wrap(text: str, width: int = WIDTH - 18) -> list[str]:
    return textwrap.wrap(text, width) or [""]


FOLD_INDENT = 34  # where `audit show` puts its tool column


def fold(line: str, width: int) -> list[str]:
    """A line of command output, broken only where its columns meet (two spaces or more), so the
    first part fits in `width` and each other part, indented by FOLD_INDENT, fits too. A line
    that fits, or cannot be broken so, is left whole."""
    parts: list[str] = []
    while len(line) > width:
        cut = line.rfind("  ", 0, width + 2)
        if cut <= 0:
            break
        parts.append(line[:cut].rstrip())
        line = line[cut:].strip()
        width = max(20, width - FOLD_INDENT) if len(parts) == 1 else width
    return [*parts, line]


def write_private(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb") as f:
        f.write(data)


# A certificate authority and a server certificate, made for this run ----------------------------


def make_pki(folder: Path) -> tuple[Path, Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    def name(cn: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    now = dt.datetime.now(dt.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder()
        .subject_name(name("secret-broker demo CA"))
        .issuer_name(name("secret-broker demo CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name("127.0.0.1"))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_file, cert_file, key_file = folder / "ca.pem", folder / "server.pem", folder / "server.key"
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    write_private(
        key_file,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    return ca_file, cert_file, key_file


# The backend: an HTTPS echo on 127.0.0.1 ---------------------------------------------------------


class Backend:
    """An API that echoes what it received: the Authorization header as it came, and the token in
    it base64-encoded, as a careless backend might. It listens on 127.0.0.1 only, on a port the
    system picks, and keeps the requests it received in memory, for the demo's checks."""

    def __init__(self, folder: Path) -> None:
        folder.mkdir(mode=0o700)
        self.ca_file, cert_file, key_file = make_pki(folder)
        self.received: list[dict[str, str]] = []
        received = self.received

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                pass  # no access log in the demo's output

            def do_GET(self) -> None:
                auth = self.headers.get("Authorization") or ""
                received.append({"method": "GET", "path": self.path, "authorization": auth})
                if self.path == ALLOWED_PATH:
                    echo = {
                        "path": self.path,
                        "authorization": auth,
                        "token_base64": base64.b64encode(
                            auth.removeprefix("Bearer ").encode()
                        ).decode(),
                    }
                    status, body = 200, json.dumps(echo, indent=2).encode() + b"\n"
                else:
                    status, body = 404, b'{"error": "not found"}\n'
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class QuietServer(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request: Any, client_address: Any) -> None:
                pass

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert_file, key_file)
        self.server = QuietServer(("127.0.0.1", 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path: str) -> str:
        return f"https://127.0.0.1:{self.port}{path}"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


# The broker's command line, as a person runs it ------------------------------------------------


def policy_text(backend: Backend) -> str:
    """The policy, as a person would write it: where DEMO_TOKEN may go, and nothing else."""
    return f"""\
# Where each secret may go. Everything this file does not allow is refused.
version = 1
allow_private = ["127.0.0.1/32"]  # the demo's backend is on this machine
ca_file = {json.dumps(str(backend.ca_file))}  # the CA made for this run

[store]
default = "file"  # values in an encrypted file here, not in a keychain
file_key = "passphrase-file"
passphrase_file = "passphrase"

[secrets.{NAME}]
description = "Token for the demo backend, generated for this run"
hosts = ["127.0.0.1:{backend.port}"]
methods = ["GET"]
paths = ["{ALLOWED_PATH}"]
placements = ["header:Authorization"]
"""


def broker_env(demo: Path) -> dict[str, str]:
    """The environment of every broker process the demo starts: its folder in $DEMO, keyring's
    backend that refuses every call, and a home folder in $DEMO, so nothing reaches a keychain,
    ~/.config or ~/.local."""
    home = demo / "home"
    return {
        **os.environ,
        "SECRET_BROKER_HOME": str(demo / "broker"),
        "PYTHON_KEYRING_BACKEND": FAIL_KEYRING,
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }


@dataclass
class Ran:
    command: str  # as a person would type it
    output: str
    exit_code: int
    typed: str | None = None
    stdin: str | None = None  # what went to its standard input, as the transcript describes it

    def record(self, hide: Callable[[str], str]) -> dict[str, Any]:
        found: dict[str, Any] = {"command": self.command}
        if self.typed is not None:
            found["typed"] = self.typed
        if self.stdin is not None:
            found["stdin"] = self.stdin
        found["output"] = hide(self.output)
        found["exit_code"] = self.exit_code
        return found


def run(env: dict[str, str], *args: str, stdin: str | None = None) -> Ran:
    done = subprocess.run(
        [*BROKER, *args], input=stdin, env=env, capture_output=True, text=True, timeout=120
    )
    return Ran("secret-broker " + " ".join(args), done.stdout + done.stderr, done.returncode)


def run_in_terminal(env: dict[str, str], *args: str) -> Ran:
    """Run a command with a pseudo-terminal as its input and output, as at a person's terminal,
    and type the approval code it shows (tests/test_policy_cli.py does the same)."""
    leader, follower = os.openpty()
    proc = subprocess.Popen(
        [*BROKER, *args], stdin=follower, stdout=follower, stderr=follower, env=env, close_fds=True
    )
    os.close(follower)
    output, typed = b"", None
    deadline = time.monotonic() + 120
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([leader], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(leader, 4096)
                except OSError:  # Linux: the command closed the terminal
                    chunk = b""
                if not chunk:
                    break
                output += chunk
                asked = re.search(rb"type: (approve [0-9]{4})", output)
                if asked and typed is None:
                    typed = asked[1].decode()
                    os.write(leader, asked[1] + b"\n")
            elif proc.poll() is not None:
                break
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(leader)
    text = output.decode("utf-8", "replace").replace("\r\n", "\n")
    return Ran("secret-broker " + " ".join(args), text, proc.returncode, typed)


# The agent's calls ------------------------------------------------------------------------------


@dataclass
class Call:
    tool: str
    arguments: dict[str, Any]
    result: dict[str, Any]  # the CallToolResult as the client received it
    received: list[dict[str, str]]  # what the backend received during the call

    @property
    def is_error(self) -> bool:
        return bool(self.result.get("isError"))

    @property
    def structured(self) -> dict[str, Any]:
        return self.result.get("structuredContent") or {}

    @property
    def text(self) -> str:
        return "\n".join(c.get("text", "") for c in self.result.get("content", []))

    def sent(self) -> dict[str, Any]:
        return {"tool": self.tool, "arguments": self.arguments}


# The demo ---------------------------------------------------------------------------------------


@dataclass
class Demo:
    narrator: Narrator
    folder: Path
    pause: float
    keep: bool
    token: str = field(default_factory=lambda: secrets.token_urlsafe(30))  # 40 characters
    steps: list[dict[str, Any]] = field(default_factory=list)
    checks: list[dict[str, Any]] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    commands: list[Ran] = field(default_factory=list)
    agent_read: list[str] = field(default_factory=list)  # what the agent read besides results

    def __post_init__(self) -> None:
        self.backend: Backend | None = None
        self.env = broker_env(self.folder)
        self.home = self.folder / "broker"

    # Bookkeeping

    def step(self, **record: Any) -> dict[str, Any]:
        if self.steps:
            time.sleep(self.pause)  # --pause: time to read the step before
        number = len(self.steps) + 1
        entry: dict[str, Any] = {"number": number, "title": STEPS[number - 1], **record}
        self.steps.append(entry)
        self.narrator.heading(number, entry["title"])
        return entry

    def expect(self, what: str, ok: bool) -> None:
        self.checks.append({"check": what, "passed": bool(ok)})
        if not ok:
            raise DemoFailed(what)

    def run(self, *args: str, stdin: str | None = None, shown_stdin: str | None = None) -> Ran:
        ran = run(self.env, *args, stdin=stdin)
        ran.stdin = shown_stdin
        self.commands.append(ran)
        return ran

    def call_record(self, call: Call, **extra: Any) -> dict[str, Any]:
        return {"agent_sent": call.sent(), **extra, "agent_got_back": call.result}

    # The world

    def build(self) -> None:
        say = self.narrator.say
        say("secret-broker demo: an agent calls an API that needs a token, through the")
        say("broker, without the token entering the conversation. Everything runs in a")
        ending = "kept (--keep)" if self.keep else "removed at the end"
        say(f"temporary folder, shown as $DEMO, that is {ending}.")
        self.backend = Backend(self.folder / "backend")
        self.home.mkdir(mode=0o700)
        (self.folder / "home").mkdir(mode=0o700)
        write_private(self.home / "passphrase", (secrets.token_urlsafe(32) + "\n").encode())

    # The steps

    def policy(self) -> None:
        assert self.backend is not None
        text = policy_text(self.backend)
        write_private(self.home / "policy.toml", text.encode())
        entry = self.step(policy_file="$DEMO/broker/policy.toml", policy=self.narrator.hide(text))
        say = self.narrator.say
        say("  $DEMO/broker/policy.toml, as the person wrote it:", "dim")
        for line in text.rstrip("\n").splitlines():
            say(f"    {line}".rstrip())
        say()

        approve = run_in_terminal(self.env, "policy", "approve")
        self.commands.append(approve)
        lines = approve.output.rstrip("\n").splitlines()
        self.narrator.command(
            approve.command, lines[-3:], "(it lists what the policy allows, then asks for a code)"
        )
        self.expect("policy approve, typed at a terminal, approves the policy", approve.typed)
        self.expect("the approval screen lists DEMO_TOKEN", f"+ secret {NAME}" in approve.output)
        self.expect("policy approve exits 0", approve.exit_code == 0)

        stored = self.run("set", NAME, stdin=self.token + "\n", shown_stdin="the token, piped")
        self.narrator.command(f"{stored.command}   # the token, piped", stored.output)
        self.expect("set stores the token", stored.exit_code == 0)
        entry["commands"] = [approve.record(self.narrator.hide), stored.record(self.narrator.hide)]

    async def agent(self) -> None:
        """Start `secret-broker serve` over stdio and make the agent's calls, one step each."""
        params = StdioServerParameters(
            command=BROKER[0],
            args=[*BROKER[1:], "serve", "--audit-anchor", "none"],
            env=self.env,
        )
        errlog = (self.folder / "serve-stderr.log").open("w", encoding="utf-8")
        with errlog, anyio.fail_after(300 + 4 * self.pause):
            async with Client(stdio_client(params, errlog=errlog)) as client:
                tools = await client.list_tools()
                self.agent_read.append(json.dumps(client.instructions))
                self.agent_read.append(tools.model_dump_json())
                await self.list_secrets(client)
                await self.allowed(client)
                await self.refused(client)

    async def call(self, client: Client, tool: str, arguments: dict[str, Any]) -> Call:
        assert self.backend is not None
        before = len(self.backend.received)
        result = await client.call_tool(tool, arguments)
        dumped = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        call = Call(tool, arguments, dumped, self.backend.received[before:])
        self.calls.append(call)
        return call

    async def list_secrets(self, client: Client) -> None:
        assert self.backend is not None
        listed = await self.call(client, "list_secrets", {})
        self.step(calls=[self.call_record(listed)])
        found = listed.structured.get("secrets", [])
        mine = next((s for s in found if s.get("name") == NAME), {})
        self.narrator.labelled("agent calls", ["list_secrets"], "agent")
        self.narrator.labelled(
            "agent got back",
            [
                f"{NAME}: {mine.get('description')}",
                f"hosts {', '.join(mine.get('hosts', []))}; methods "
                f"{', '.join(mine.get('methods', []))}; paths {', '.join(mine.get('paths', []))}",
                f"placements {', '.join(mine.get('placements', []))}; store {mine.get('store')}",
                f"placeholder {listed.structured.get('placeholder')}",
            ],
            "agent",
        )
        self.narrator.say("  Names and rules, never a value: no tool returns one.", "dim")
        self.expect("list_secrets succeeds", not listed.is_error)
        self.expect(
            "list_secrets names DEMO_TOKEN and where it may go",
            [s.get("name") for s in found] == [NAME]
            and mine.get("hosts") == [f"127.0.0.1:{self.backend.port}"]
            and mine.get("paths") == [ALLOWED_PATH],
        )

    async def allowed(self, client: Client) -> None:
        assert self.backend is not None
        header = {"Authorization": f"Bearer {PLACEHOLDER}"}
        url = self.backend.url(ALLOWED_PATH)
        call = await self.call(
            client, "http_request", {"method": "GET", "url": url, "headers": header}
        )
        got = call.received[0] if len(call.received) == 1 else None
        shown = dict(got, authorization="Bearer " + mask(self.token)) if got else None
        self.step(calls=[self.call_record(call, backend_received=shown)])
        label = self.narrator.labelled
        label("agent sent", [f"GET {url}", f"Authorization: Bearer {PLACEHOLDER}"], "agent")
        label(
            "backend got",
            [
                f"Authorization: Bearer {mask(self.token)}",
                f"(the real token, {len(self.token)} characters; masked here by the demo)",
            ],
            "backend",
        )
        result = call.structured
        body = (result.get("body") or "").rstrip("\n").splitlines()
        label(
            "agent got back", [f"{result.get('status')} {result.get('reason', '')}", *body], "agent"
        )
        say = self.narrator.say
        say("  The backend echoed the token as it came, and base64-encoded. The broker", "dim")
        say(f"  replaced both with {MARKER} before the agent saw the answer.", "dim")

        self.expect("the allowed call succeeds", not call.is_error and result.get("status") == 200)
        self.expect(
            "the backend received the real token, once, at /v1/echo",
            call.received
            == [{"method": "GET", "path": ALLOWED_PATH, "authorization": f"Bearer {self.token}"}],
        )
        try:
            echoed = json.loads(result.get("body") or "")
        except ValueError:
            echoed = {}
        self.expect(
            "the agent got the echo back with the token redacted, as it came and in base64",
            echoed.get("authorization") == f"Bearer {MARKER}"
            and echoed.get("token_base64") == MARKER,
        )

    async def refused(self, client: Client) -> None:
        assert self.backend is not None
        header = {"Authorization": f"Bearer {PLACEHOLDER}"}
        tries = (self.backend.url(OTHER_PATH), OTHER_URL)
        calls = [
            await self.call(client, "http_request", {"method": "GET", "url": u, "headers": header})
            for u in tries
        ]
        self.step(calls=[self.call_record(c, refusal=c.text, backend_received=None) for c in calls])
        label = self.narrator.labelled
        for i, call in enumerate(calls):
            if i:
                self.narrator.say()
            sent = [f"GET {call.arguments['url']}", f"Authorization: Bearer {PLACEHOLDER}"]
            label("agent sent", sent, "agent")
            label("broker refused", wrap(call.text), "refused")
            label("backend got", ["nothing"], "backend")
        by_path, by_host = calls
        self.expect(
            "a path the policy does not list is refused, and nothing is sent",
            by_path.is_error
            and "may not be sent to this path" in by_path.text
            and not by_path.received,
        )
        self.expect(
            "a host the policy does not list is refused, and nothing is sent",
            by_host.is_error
            and "may not be sent to elsewhere.example" in by_host.text
            and not by_host.received,
        )
        self.expect("the backend received one request in all", len(self.backend.received) == 1)

    def audit(self) -> None:
        shown = self.run("audit", "show")
        verify = self.run("audit", "verify", "--anchor", "none")
        lines = shown.output.rstrip("\n").splitlines()
        hide = self.narrator.hide
        self.step(
            commands=[
                {**shown.record(hide), "lines": [hide(line) for line in lines]},
                {**verify.record(hide), "intact": verify.exit_code == 0},
            ]
        )
        wide = max((len(line) for line in lines), default=0) + 4 > self.narrator.width
        note = f"(lines broken where columns meet, to fit {self.narrator.width})" if wide else None
        self.narrator.command(shown.command, shown.output, note)
        self.narrator.command(verify.command, verify.output)
        self.narrator.say("  Names, hosts and outcomes; never a value.", "dim")
        self.expect("audit show lists the four calls", shown.exit_code == 0 and len(lines) == 4)
        self.expect(
            "audit verify finds the log intact",
            verify.exit_code == 0 and verify.output.rstrip().endswith("intact"),
        )

    def nowhere(self) -> dict[str, Any]:
        """Search every place the agent could read, and the broker's own files, for the token in
        each form the broker's redaction knows."""
        places: list[tuple[str, bytes]] = [
            (f"tool result {i + 1} ({c.tool})", json.dumps(c.result).encode())
            for i, c in enumerate(self.calls)
        ]
        places += [("the server's instructions and tool list", "\n".join(self.agent_read).encode())]
        places += [
            (f"$DEMO/broker/{p.name}", p.read_bytes())
            for p in sorted(self.home.iterdir())
            if p.is_file()
        ]
        places.append(
            ("the broker's standard error", (self.folder / "serve-stderr.log").read_bytes())
        )
        places += [(f"the output of `{r.command}`", r.output.encode()) for r in self.commands]
        places.append(("this narration", self.narrator.text().encode()))
        finder = Redactor({NAME: self.token})
        holding = [where for where, data in places if finder.names_in(data)]
        return {
            "token_appears_nowhere": not holding,
            "places_searched": [where for where, _ in places],
            "places_holding_it": holding,
        }

    def checked(self) -> dict[str, Any]:
        found = self.nowhere()
        what = (
            f"the token is in none of the {len(found['places_searched'])} places searched: every "
            "tool result, the broker's files, its standard error, every command's output"
        )
        self.checks.append({"check": what, "passed": found["token_appears_nowhere"]})
        entry = self.step(checks=self.checks, **found)
        for check in self.checks:
            mark, style = ("✓", "ok") if check["passed"] else ("✗", "fail")
            lines = textwrap.wrap(check["check"], WIDTH - 6)
            for i, line in enumerate(lines):
                self.narrator.say(f"  {mark if i == 0 else ' '} {line}", style)
        if not found["token_appears_nowhere"]:
            raise DemoFailed("the token was found in: " + ", ".join(found["places_holding_it"]))
        return entry


def transcript_of(demo: Demo, closing: str) -> dict[str, Any]:
    return {
        "format": TRANSCRIPT_FORMAT,
        "version": 1,
        "about": (
            "What one run of demo/demo.py did, step by step, as the commands and the MCP client "
            "received it. Two things differ from the raw output: the demo's temporary folder is "
            "written $DEMO, and the token, in what the backend received, is masked: its first 4 "
            "characters, then an ellipsis. It holds the token nowhere else."
        ),
        "secret": {
            "name": NAME,
            "placeholder": PLACEHOLDER,
            "length": len(demo.token),
            "masked": mask(demo.token),
        },
        "backend": demo.backend.url("") if demo.backend else None,
        "steps": demo.steps,
        "closing": closing,
    }


def write_transcript(demo: Demo, path: Path, closing: str) -> None:
    text = json.dumps(transcript_of(demo, closing), indent=2, ensure_ascii=False) + "\n"
    text = demo.narrator.hide(text)
    if Redactor({NAME: demo.token}).names_in(text.encode()):
        raise DemoFailed("the transcript would hold the token; it was not written")
    path.write_text(text, encoding="utf-8")


def mcp_config(demo: Demo) -> dict[str, Any]:
    """An MCP configuration that starts this demo's broker, for Claude Code's --mcp-config."""
    env = {k: demo.env[k] for k in ("SECRET_BROKER_HOME", "PYTHON_KEYRING_BACKEND", "HOME")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return {
        "mcpServers": {
            "secret-broker-demo": {
                "command": BROKER[0],
                "args": [*BROKER[1:], "serve", "--audit-anchor", "none"],
                "env": env,
            }
        }
    }


def keep_running(demo: Demo, out: TextIO) -> None:
    """--keep: write the MCP configuration, print how to use it, and keep the backend up."""
    assert demo.backend is not None
    config = demo.folder / "mcp.json"
    text = json.dumps(mcp_config(demo), indent=2) + "\n"
    config.write_text(text, encoding="utf-8")
    print(
        f"""
Kept: {demo.folder}
The backend runs until you press Ctrl-C. This MCP configuration starts the
demo's broker; it is in {config}:

{textwrap.indent(text, "  ")}
To watch Claude Code use this broker, in another terminal (with only the demo's
broker, none of your own MCP servers):

  claude --strict-mcp-config --mcp-config {config}

and ask, for example:

  Call list_secrets, then GET {demo.backend.url(ALLOWED_PATH)} with the header
  Authorization: Bearer {PLACEHOLDER}

That session's agent has a shell on your account too, so it could read
{demo.home}/passphrase and decrypt the store: see "An agent with a shell".
""",
        file=out,
        flush=True,
    )
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print(f"\nStopping the backend. The folder stays: rm -rf {demo.folder}", file=out)


def main(argv: list[str] | None = None, token: str | None = None) -> int:
    """Run the demo; 0 if every step behaved as shown. `token` is for the tests, which search
    the output for it; without it the demo makes one."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--pause", type=float, default=0.0, metavar="SECONDS")
    parser.add_argument("--transcript", type=Path, metavar="FILE")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not hasattr(os, "openpty"):
        print(
            "the demo approves its policy at a pseudo-terminal, which this system lacks; it "
            "runs on macOS and Linux",
            file=sys.stderr,
        )
        return 2
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    colour = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    narrator = Narrator(sys.stdout, colour, quiet=args.check)
    folder = Path(tempfile.mkdtemp(prefix="secret-broker-demo-"))
    narrator.folders = sorted({str(folder), os.path.realpath(folder)}, key=len, reverse=True)
    demo = Demo(narrator, folder, args.pause, args.keep)
    if token is not None:
        demo.token = token
    narrator.guard = Redactor({NAME: demo.token})
    code = 1
    try:
        try:
            demo.build()
            demo.policy()
            anyio.run(demo.agent)
            demo.audit()
            demo.checked()
            narrator.say()
            for line in CLOSING.splitlines():
                narrator.say(line)
            if args.transcript:
                write_transcript(demo, args.transcript, CLOSING)
                narrator.say()
                narrator.say(f"Wrote the transcript to {args.transcript}.", "dim")
            code = 0
        except Exception as error:
            narrator.say()
            failed = failure_in(error)
            if failed is not None:
                narrator.say(f"✗ {failed}", "fail")
            else:
                for line in traceback.format_exc().rstrip().splitlines():
                    narrator.say(line, "fail")
        if args.keep and code == 0:
            keep_running(demo, sys.stdout)
    except KeyboardInterrupt:
        narrator.say()
        narrator.say("✗ interrupted", "fail")
        code = 130
    finally:
        if demo.backend is not None:
            demo.backend.stop()
        if not args.keep:
            shutil.rmtree(folder, ignore_errors=True)
    if not args.keep:
        if folder.exists():
            narrator.say(f"✗ could not remove {folder}", "fail")
            code = code or 1
        elif code == 0:
            narrator.say("Removed $DEMO.", "dim")
    if code and args.check:
        sys.stderr.write(narrator.text() + "\n")
    elif args.check:
        print(f"demo check: {len(demo.checks)} checks passed")
    return code


if __name__ == "__main__":
    sys.exit(main())
