"""tls_info and the raw post-quantum probe."""

from __future__ import annotations

import ssl
import struct

import pytest

from secret_broker import tls_probe
from secret_broker.broker import BrokerError


def server_hello(group: int, hrr: bool = False, version: int = 0x0304) -> bytes:
    random = tls_probe.HRR_RANDOM if hrr else b"\x11" * 32
    key_share = struct.pack("!H", group) if hrr else struct.pack("!HH", group, 32) + b"\x22" * 32
    exts = (
        struct.pack("!HHH", 0x002B, 2, version)
        + struct.pack("!HH", 0x0033, len(key_share))
        + key_share
    )
    body = (
        b"\x03\x03" + random + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack("!H", len(exts)) + exts
    )
    return b"\x02" + len(body).to_bytes(3, "big") + body


@pytest.mark.parametrize(
    ("group", "name", "hybrid"),
    [
        (0x11EC, "X25519MLKEM768", True),
        (0x001D, "x25519", False),
        (0x11ED, "SecP384r1MLKEM1024", True),
    ],
)
def test_parse_server_hello(group, name, hybrid) -> None:
    result = tls_probe.parse_answer(22, server_hello(group))
    assert (result.answer, result.version, result.group, result.hybrid_post_quantum) == (
        "server_hello",
        "TLSv1.3",
        name,
        hybrid,
    )
    assert result.cipher_suite == "TLS_AES_128_GCM_SHA256"


def test_parse_hello_retry_request() -> None:
    result = tls_probe.parse_answer(22, server_hello(0x0017, hrr=True))
    assert result.answer == "hello_retry_request"
    assert result.group == "secp256r1"


def test_parse_alert() -> None:
    assert tls_probe.parse_answer(21, b"\x02\x28").answer == "alert"


def test_client_hello_offers_the_hybrid_with_the_ml_kem_share_first() -> None:
    hello = tls_probe.client_hello("api.example.test")
    assert hello[:3] == b"\x16\x03\x01"
    share = b"\x11\xec" + struct.pack("!H", 1216)
    assert share in hello


def test_tls_info_against_the_local_server(setup) -> None:
    info = setup.broker.tls_info("api.example.test", setup.backend.port)
    assert info["probe"]["answer"] in ("server_hello", "hello_retry_request")
    assert info["probe"]["version"] == "TLSv1.3"
    if ssl.OPENSSL_VERSION_INFO >= (3, 5):
        # OpenSSL 3.5 and later pick the hybrid by default when it is offered
        assert info["probe"]["group"] == "X25519MLKEM768"
        assert info["probe"]["hybrid_post_quantum"] is True
    assert info["handshake"]["verified"] is True
    assert info["handshake"]["version"] == "TLSv1.3"
    assert info["handshake"]["certificate"]["public_key"] == "EC-secp256r1"
    assert info["handshake"]["certificate"]["signature_algorithm"] == "ecdsa-with-SHA256"


def test_tls_info_only_for_hosts_in_the_policy(setup) -> None:
    with pytest.raises(BrokerError, match="not in the policy"):
        setup.broker.tls_info("evil.example.test", setup.backend.port)
