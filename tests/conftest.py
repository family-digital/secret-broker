"""Shared test fixtures: a local HTTPS backend with its own CA, a resolver, stores and a broker.

No test uses the network: every host name resolves to the local backend, and every value is
generated here.
"""

from __future__ import annotations

import base64
import datetime as dt
import gzip
import ipaddress
import json
import re
import secrets
import socket
import ssl
import sys
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import keyring
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError

from secret_broker import policy as policy_module
from secret_broker.audit import Audit
from secret_broker.broker import Broker
from secret_broker.policy import SecretPolicy
from secret_broker.stores import Stores

HOSTS = ("api.example.test", "other.example.test", "evil.example.test", "localhost")

# Windows has no POSIX file modes: a file is as private as its folder's access list, which the
# broker does not change (its folder is under the user's own profile).
WINDOWS = sys.platform == "win32"
POSIX_MODES = not WINDOWS
posix_modes = pytest.mark.skipif(WINDOWS, reason="Windows has no POSIX file modes")


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class MemoryKeyring(KeyringBackend):
    priority = 1  # type: ignore[assignment]

    def __init__(self) -> None:
        super().__init__()
        self.items: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self.items.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.items[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        if self.items.pop((service, username), None) is None:
            raise PasswordDeleteError(username)


@pytest.fixture(autouse=True)
def keychain() -> Iterator[MemoryKeyring]:
    """No test touches the real keychain: in this process every test gets a keyring in memory
    (tests that start the broker in another process give it tests.file_keyring)."""
    previous = keyring.get_keyring()
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    yield backend
    keyring.set_keyring(previous)


# A certificate authority and a server certificate, made for this test run ----------------------


@dataclass
class Pki:
    ca_file: Path
    cert_file: Path
    key_file: Path


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


@pytest.fixture(scope="session")
def pki(tmp_path_factory: pytest.TempPathFactory) -> Pki:
    base = tmp_path_factory.mktemp("pki")
    now = dt.datetime.now(dt.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder()
        .subject_name(_name("Test CA"))
        .issuer_name(_name("Test CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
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
    names = [x509.DNSName(h) for h in HOSTS] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    leaf = (
        x509.CertificateBuilder()
        .subject_name(_name("api.example.test"))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    pki = Pki(base / "ca.pem", base / "server.pem", base / "server.key")
    pki.ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    pki.cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    pki.key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return pki


# The backend -------------------------------------------------------------------------------------


@dataclass
class Backend:
    port: int
    seen: list[dict[str, Any]] = field(default_factory=list)

    def url(self, path: str, host: str = "api.example.test") -> str:
        return f"https://{host}:{self.port}{path}"

    @property
    def last(self) -> dict[str, Any]:
        return self.seen[-1]


def encodings_of(value: str) -> dict[str, Any]:
    raw = value.encode()
    return {
        "raw": value,
        "base64": base64.b64encode(raw).decode(),
        "base64url": base64.urlsafe_b64encode(raw).decode().rstrip("="),
        "basic": base64.b64encode(b"user:" + raw).decode(),
        "basic_offset_1": base64.b64encode(b"x" + raw + b"y").decode(),
        "hex": raw.hex(),
        "HEX": raw.hex().upper(),
        "url": quote(value, safe=""),
        "url_lower_hex": re.sub(
            "%[0-9A-F]{2}", lambda m: m.group(0).lower(), quote(value, safe="")
        ),
        "in_text": f"your key is {value}, keep it safe",
    }


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    backend: Backend
    stored: dict[str, bytes] = {}  # noqa: RUF012 (shared by every handler, like a real backend)

    def log_message(self, format: str, *args: Any) -> None:  # silence the default stderr log
        pass

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _handle(self) -> None:
        body = self._read_body()
        parts = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        record = {
            "method": self.command,
            "path": parts.path,
            "raw_path": self.path,
            "query": query,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body.decode("utf-8", errors="replace"),
        }
        self.backend.seen.append(record)
        secret = (
            self.headers.get("X-Api-Key")
            or (self.headers.get("Authorization") or "").removeprefix("Bearer ")
            or query.get("key")
            or ""
        )
        if parts.path == "/echo":
            self._send(200, json.dumps(record).encode(), {"Content-Type": "application/json"})
        elif parts.path == "/echo-encodings":
            payload = encodings_of(secret)
            headers = {
                "Content-Type": "application/json",
                "X-Request-Id": f"req-{secret}",
                "Set-Cookie": f"session={secret}",
                "X-Echo": secret,
            }
            self._send(200, json.dumps(payload).encode(), headers)
        elif parts.path == "/split":
            half = len(secret) // 2
            payload = {"first": secret[:half], "second": secret[half:]}
            self._send(200, json.dumps(payload).encode(), {"Content-Type": "application/json"})
        elif parts.path == "/redirect":
            to = query["to"]
            code = int(query.get("code", "302"))
            self._send(code, b"", {"Location": to})
        elif parts.path == "/redirect-echo":
            self._send(302, b"", {"Location": f"/echo?seen={quote(secret, safe='')}"})
        elif parts.path.startswith("/status/"):
            self._send(
                int(parts.path.rsplit("/", 1)[1]), b"status\n", {"Content-Type": "text/plain"}
            )
        elif parts.path == "/big":
            size = int(query.get("size", "100000"))
            at = int(query.get("at", "0"))
            filler = b"." * size
            data = filler[:at] + secret.encode() + filler[at:]
            self._send(200, data, {"Content-Type": "text/plain"})
        elif parts.path == "/gzip":
            self._send(200, gzip.compress(secret.encode()), {"Content-Encoding": "gzip"})
        elif parts.path == "/store":  # keeps the body; any host name of the backend reads it
            self.stored[query["id"]] = body
            self._send(201, b"stored\n", {"Content-Type": "text/plain"})
        elif parts.path == "/fetch":  # serves ranges, as object stores and file servers do
            data = self.stored.get(query["id"], b"")
            wanted = re.fullmatch(r"bytes=(\d+)-(\d+)", self.headers.get("Range") or "")
            if wanted:
                first, last = int(wanted[1]), min(int(wanted[2]), len(data) - 1)
                headers = {"Content-Type": "text/plain", "Content-Range": f"bytes {first}-{last}"}
                self._send(206, data[first : last + 1], headers)
            else:
                self._send(200, data, {"Content-Type": "text/plain"})
        elif parts.path == "/decoded":  # an API that takes base64 and serves the decoded bytes
            data = base64.urlsafe_b64decode(secret + "=" * (-len(secret) % 4))
            self._send(200, data, {"Content-Type": "application/octet-stream"})
        elif parts.path == "/go-json":  # JSON as Go's encoder writes it: <, > and & escaped
            text = json.dumps({"seen": secret})
            for c, e in (("&", "\\u0026"), ("<", "\\u003c"), (">", "\\u003e")):
                text = text.replace(c, e)
            self._send(200, text.encode(), {"Content-Type": "application/json"})
        elif parts.path == "/te-gzip":  # compressed by Transfer-Encoding, not Content-Encoding
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Transfer-Encoding", "gzip")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(gzip.compress(secret.encode()))
            self.close_connection = True
        elif parts.path == "/two-encodings":  # an identity header first, then the real one
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Encoding", "identity")
            self.send_header("Content-Encoding", "gzip")
            data = gzip.compress(secret.encode())
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif parts.path == "/gzip-file":  # a compressed file as the content itself
            self._send(200, gzip.compress(secret.encode()), {"Content-Type": "application/gzip"})
        elif parts.path == "/redirect-secret-host":  # the secret in the host part of Location
            self._send(302, b"", {"Location": f"https://{secret}.evil.example.test/"})
        elif parts.path == "/body-in-header":  # the request body echoed in a header, as bytes
            self._send(204, b"", {"X-Request-Id": body.decode("latin-1")})
        elif parts.path == "/body-latin-1":  # the request body echoed in ISO-8859-1
            text = body.decode("utf-8")
            self._send(200, text.encode("latin-1"), {"Content-Type": "application/octet-stream"})
        elif parts.path == "/chunked-split":  # the value split across two chunks
            data = secret.encode()
            half = len(data) // 2
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for piece in (b"value: " + data[:half], data[half:] + b"\n", b""):
                self.wfile.write(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
        elif parts.path == "/binary":
            self._send(
                200, b"\xff\xfe\x00" + secret.encode(), {"Content-Type": "application/octet-stream"}
            )
        else:
            self._send(404, b"not found\n", {"Content-Type": "text/plain"})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        pass  # the TLS probe hangs up mid-handshake on purpose


@pytest.fixture(scope="session")
def backend(pki: Pki) -> Iterator[Backend]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2  # the floor the broker's own client sets
    context.load_cert_chain(pki.cert_file, pki.key_file)
    server = QuietServer(("127.0.0.1", 0), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    found = Backend(port=server.server_address[1])
    Handler.backend = found
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield found
    server.shutdown()


def resolver(host: str, port: int) -> list[str]:
    if host in HOSTS:
        return ["127.0.0.1"]
    if host == "metadata.example.test":
        return ["169.254.169.254"]
    if host == "public.example.test":
        return ["192.0.2.10"]
    raise socket.gaierror(socket.EAI_NONAME, "unknown in tests")


# Stores and the broker ---------------------------------------------------------------------------


class MemoryStore:
    kind = "keychain"
    writable = True

    def __init__(self, values: dict[str, str] | None = None) -> None:
        self.values = dict(values or {})

    def get(self, secret: SecretPolicy) -> str | None:
        return self.values.get(secret.name)

    def set(self, name: str, value: str) -> None:
        self.values[name] = value

    def delete(self, name: str) -> bool:
        return self.values.pop(name, None) is not None


@pytest.fixture
def values() -> dict[str, str]:
    """Fresh values for every test, with the characters that encodings change."""
    return {
        "API_TOKEN": "tok_" + secrets.token_urlsafe(24),
        "QUERY_KEY": "k/" + secrets.token_hex(8) + "+=&?",
        "BODY_PASS": 'p"w\\' + secrets.token_hex(10),
        "HMAC_KEY": secrets.token_hex(16),
    }


def policy_raw(backend: Backend, pki: Pki, **extra: Any) -> dict[str, Any]:
    host = f"api.example.test:{backend.port}"
    raw: dict[str, Any] = {
        "allowed_hosts": [f"other.example.test:{backend.port}"],
        "allow_private": ["127.0.0.1/32"],
        "ca_file": str(pki.ca_file),
        "max_response_bytes": 4096,
        "timeout_seconds": 5,
        "secrets": {
            "API_TOKEN": {
                "description": "Bearer token for the test API",
                "hosts": [host],
                "methods": ["GET", "POST"],
                "placements": ["header:Authorization", "header:X-Api-Key"],
            },
            "QUERY_KEY": {
                "description": "Key sent as a query parameter",
                "hosts": [host],
                "placements": ["query:key"],
            },
            "BODY_PASS": {
                "description": "Password sent in a JSON or form body",
                "hosts": [host],
                "methods": ["POST"],
                "placements": ["body"],
            },
            "HMAC_KEY": {
                "description": "Webhook signing key",
                "hosts": [],
                "sign": ["hmac-sha256", "hmac-sha512"],
            },
            "NEW_WEBHOOK_SECRET": {
                "description": "Generated by the broker, never seen",
                "hosts": [host],
                "placements": ["header:X-Api-Key"],
                "allow_generate": True,
            },
        },
    }
    for key, value in extra.items():
        if key == "secrets":
            raw["secrets"].update(value)
        else:
            raw[key] = value
    return raw


@dataclass
class Setup:
    broker: Broker
    store: MemoryStore
    audit_file: Path
    backend: Backend


@pytest.fixture
def make_broker(backend: Backend, pki: Pki, values: dict[str, str], tmp_path: Path):  # type: ignore[no-untyped-def]
    def make(clock: Any = None, **extra: Any) -> Setup:
        policy = policy_module.parse(policy_raw(backend, pki, **extra))
        store = MemoryStore(values)
        audit_file = tmp_path / "audit.log"
        kwargs: dict[str, Any] = {"resolver": resolver}
        if clock is not None:
            kwargs["clock"] = clock
        broker = Broker(
            policy,
            Stores(policy.store, tmp_path, overrides={"keychain": store}),
            Audit(audit_file),
            **kwargs,
        )
        return Setup(broker, store, audit_file, backend)

    return make


@pytest.fixture
def setup(make_broker) -> Setup:  # type: ignore[no-untyped-def]
    return make_broker()
