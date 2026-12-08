"""A local HTTPS backend for the separated-mode CI job (run.sh). Not a pytest module.

    python backend.py OUT_DIR PORT

Makes a CA and a certificate for localhost and 127.0.0.1, writes the CA to OUT_DIR/ca.pem, and
answers every request with the X-Api-Key it received, as JSON, so the broker has something to
redact. It appends the SHA-256 of each key it receives to OUT_DIR/seen, never the key.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

OUT = Path(sys.argv[1])
PORT = int(sys.argv[2])


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_pki() -> None:
    now = dt.datetime.now(dt.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder()
        .subject_name(name("separated-mode CI CA"))
        .issuer_name(name("separated-mode CI CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), True
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    sans = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name("localhost"))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=2))
        .add_extension(x509.SubjectAlternativeName(sans), False)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False
        )
        .sign(ca_key, hashes.SHA256())
    )
    (OUT / "server.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (OUT / "server.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (OUT / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))


class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        key = self.headers.get("X-Api-Key") or ""
        with (OUT / "seen").open("a") as seen:
            seen.write(hashlib.sha256(key.encode()).hexdigest() + "\n")
        body = json.dumps({"echo": key}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    make_pki()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2  # the floor the broker's own client sets
    context.load_cert_chain(OUT / "server.pem", OUT / "server.key")
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Echo)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    (OUT / "backend-ready").write_text("ready\n")
    server.serve_forever()


if __name__ == "__main__":
    main()
