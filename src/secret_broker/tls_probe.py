"""Ask a TLS server which key-exchange group it picks when offered a post-quantum hybrid.

The probe sends one TLS 1.3 ClientHello that offers X25519MLKEM768 (with a real ML-KEM-768 and
X25519 key share, ML-KEM part first, as RFC 10024 orders it) and X25519, and reads the server's
answer: a ServerHello names the group it used, a HelloRetryRequest the group it wants instead.
It then closes the connection without finishing the handshake; nothing is sent after the hello.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import asdict, dataclass

GROUPS = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}
VERSIONS = {0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}
HYBRID = {0x11EB, 0x11EC, 0x11ED}
# The ServerHello random that marks a HelloRetryRequest (RFC 8446, section 4.1.3).
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
OFFERED = (0x11EC, 0x001D, 0x11EB, 0x0017, 0x0018)
CIPHER_SUITES = (0x1301, 0x1302, 0x1303)
SIGNATURE_SCHEMES = (
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601,
    0x0904, 0x0905, 0x0906,
)  # fmt: skip


class ProbeError(Exception):
    pass


@dataclass
class ProbeResult:
    offered: list[str]
    answer: str  # server_hello | hello_retry_request | alert | tls12_or_older
    version: str | None = None
    group: str | None = None
    hybrid_post_quantum: bool | None = None
    cipher_suite: str | None = None
    alert: str | None = None

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def _vec16(body: bytes) -> bytes:
    return struct.pack("!H", len(body)) + body


def key_shares() -> list[tuple[int, bytes]]:
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

    ek = mlkem.MLKEM768PrivateKey.generate().public_key().public_bytes_raw()
    x = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
    return [
        (0x11EC, ek + x),
        (0x001D, x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()),
    ]


def client_hello(server_name: str, shares: list[tuple[int, bytes]] | None = None) -> bytes:
    shares = key_shares() if shares is None else shares
    name = server_name.encode("idna")
    extensions = b"".join(
        [
            _ext(0x0000, _vec16(b"\x00" + _vec16(name))),
            _ext(0x000A, _vec16(b"".join(struct.pack("!H", g) for g in OFFERED))),
            _ext(0x000D, _vec16(b"".join(struct.pack("!H", s) for s in SIGNATURE_SCHEMES))),
            _ext(0x002B, b"\x02\x03\x04"),
            _ext(0x002D, b"\x01\x01"),
            _ext(0x0033, _vec16(b"".join(struct.pack("!H", g) + _vec16(k) for g, k in shares))),
        ]
    )
    session_id = os.urandom(32)
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + bytes([len(session_id)])
        + session_id
        + _vec16(b"".join(struct.pack("!H", c) for c in CIPHER_SUITES))
        + b"\x01\x00"
        + _vec16(extensions)
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _vec16(handshake)


def _read_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ProbeError("the server closed the connection")
        data += chunk
    return data


def read_answer(sock: socket.socket) -> tuple[int, bytes]:
    """The first record's content type and the first handshake message (or the alert)."""
    buffer = b""
    content_type = None
    while True:
        header = _read_exact(sock, 5)
        kind, length = header[0], struct.unpack("!H", header[3:5])[0]
        if length > 18432:
            raise ProbeError("the server's answer is not TLS")
        payload = _read_exact(sock, length)
        if kind == 21:
            return 21, payload
        if kind != 22:
            raise ProbeError("the server's answer is not a TLS handshake")
        content_type = kind
        buffer += payload
        if len(buffer) >= 4:
            need = 4 + int.from_bytes(buffer[1:4], "big")
            if len(buffer) >= need:
                return content_type, buffer[:need]


class _Reader:
    """Reads a TLS message front to back; running past its end is a ProbeError."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ProbeError("the server's ServerHello is shorter than its fields say")
        piece = self.data[self.pos : self.pos + n]
        self.pos += n
        return piece

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def left(self) -> int:
        return len(self.data) - self.pos


def parse_answer(content_type: int, message: bytes) -> ProbeResult:
    offered = [GROUPS[g] for g in OFFERED]
    if content_type == 21:
        level, description = (message + b"\0\0")[:2]
        return ProbeResult(offered, "alert", alert=f"level {level}, description {description}")
    header = _Reader(message)
    if header.u8() != 2:
        raise ProbeError("the server did not answer with a ServerHello")
    body = _Reader(header.take(int.from_bytes(header.take(3), "big")))
    legacy_version = body.u16()
    random_bytes = body.take(32)
    body.take(body.u8())  # session id
    cipher = body.u16()
    body.u8()  # compression method
    version = VERSIONS.get(legacy_version, hex(legacy_version))
    group = None
    if body.left():
        extensions = _Reader(body.take(body.u16()))
        while extensions.left():
            kind = extensions.u16()
            data = _Reader(extensions.take(extensions.u16()))
            if kind == 0x002B and data.left() == 2:
                version = VERSIONS.get(data.u16(), data.data.hex())
            elif kind == 0x0033 and data.left() >= 2:
                group = data.u16()
    if version != "TLSv1.3":
        return ProbeResult(offered, "tls12_or_older", version=version)
    answer = "hello_retry_request" if random_bytes == HRR_RANDOM else "server_hello"
    return ProbeResult(
        offered,
        answer,
        version=version,
        group=GROUPS.get(group, hex(group)) if group is not None else None,
        hybrid_post_quantum=group in HYBRID if group is not None else None,
        cipher_suite={0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
                      0x1303: "TLS_CHACHA20_POLY1305_SHA256"}.get(cipher, hex(cipher)),
    )  # fmt: skip


def probe(server_name: str, address: str, port: int, timeout: float) -> ProbeResult:
    with socket.create_connection((address, port), timeout=timeout) as sock:
        sock.sendall(client_hello(server_name))
        return parse_answer(*read_answer(sock))
