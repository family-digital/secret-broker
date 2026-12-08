"""Start-up: the file mode mask on every entry point, and the Host names HTTP accepts."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings

from secret_broker.cli import allowed_hosts
from tests.test_mcp_server import broker_env, cli

ENTRY_POINTS = {
    "python -m secret_broker": [sys.executable, "-m", "secret_broker"],
    "the secret-broker command": [str(Path(sys.executable).parent / "secret-broker")],
}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
@pytest.mark.parametrize("entry", sorted(ENTRY_POINTS))
def test_every_entry_point_makes_folders_private(tmp_path, entry) -> None:
    """Was a gap: the 0077 mask was set only when cli.py ran as a script, which no entry point
    does, so folders made on the way to the broker's directory were 0755 under a usual mask."""
    argv = ENTRY_POINTS[entry]
    if not Path(argv[0]).exists():
        pytest.skip(f"{argv[0]} is not installed here")
    home = tmp_path / "made" / "on-the-way" / "home"
    done = subprocess.run(
        [*argv, "--home", str(home), "policy", "init"],
        capture_output=True,
        text=True,
        env=broker_env(home),
        preexec_fn=lambda: os.umask(0o022),
    )
    assert done.returncode == 0, done.stderr
    for folder in (tmp_path / "made", tmp_path / "made" / "on-the-way", home):
        assert folder.stat().st_mode & 0o777 == 0o700, folder
    assert (home / "policy.toml").stat().st_mode & 0o777 == 0o600


def accepts(allowed: list[str], host: str) -> bool:
    middleware = TransportSecurityMiddleware(
        TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=allowed)
    )
    return middleware._validate_host(host)


def test_off_loopback_the_certificate_names_are_accepted(pki) -> None:
    """Was a bug: off loopback the transport accepted only `<listen address>:<port>`, so with
    `--host 0.0.0.0` every client got 421 for its Host header."""
    allowed = allowed_hosts("0.0.0.0", 8765, str(pki.cert_file))
    for host in ("api.example.test:8765", "other.example.test:8765", "127.0.0.1:8765"):
        assert accepts(allowed, host), host
    for host in ("0.0.0.0:8765", "api.example.test:8766", "evil.example.com:8765"):
        assert not accepts(allowed, host), host


def test_a_named_listen_address_is_accepted_and_port_443_may_be_left_out(pki) -> None:
    allowed = allowed_hosts("broker.example.com", 443, str(pki.cert_file))
    assert accepts(allowed, "broker.example.com:443")
    assert accepts(allowed, "broker.example.com")
    assert accepts(allowed, "api.example.test")
    assert allowed_hosts("192.0.2.10", 8765, None) == ["192.0.2.10:8765"]
    assert allowed_hosts("2001:db8::1", 8765, None) == ["[2001:db8::1]:8765"]


def test_on_loopback_any_port_of_the_loopback_names() -> None:
    allowed = allowed_hosts("127.0.0.1", 8765, None)
    assert accepts(allowed, "127.0.0.1:9999") and accepts(allowed, "localhost:8765")
    assert not accepts(allowed, "api.example.test:8765")


def test_serve_refuses_a_certificate_with_only_wildcard_names(tmp_path, backend, pki) -> None:
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from tests.test_mcp_server import write_home

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "*.example.test")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("*.example.test")]), False)
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "wild.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    home = write_home(tmp_path, backend, pki)
    assert cli(home, "token", "new", "--name", "t", "--all-secrets").returncode == 0
    done = cli(
        home,
        *("serve", "--http", "--host", "0.0.0.0", "--tls-cert", str(tmp_path / "wild.pem")),
        *("--tls-key", str(pki.key_file)),
    )
    assert done.returncode == 2
    assert "--allowed-host" in done.stderr


# The keychain's backend --------------------------------------------------------------------------

PLANTED = """\
import pathlib
pathlib.Path({marker!r}).write_text("ran")
from keyring.backends.null import Keyring
"""
# A store read and an audit-anchor read, through the command line's start, as a broker makes them;
# never the real keychain (a CI runner has no Secret Service, so there they simply fail).
USE_THE_KEYCHAIN = """\
import sys
if sys.platform == "darwin":
    import keyring.backends.macOS.api as api
    api.find_generic_password = lambda *args, **kwargs: None
from secret_broker.cli import main
from secret_broker.policy import SecretPolicy
from secret_broker.stores import KeychainStore, StoreError
main(["audit", "verify"])
try:
    KeychainStore("sb-test-not-a-service").get(SecretPolicy(name="NOPE"))
except StoreError:
    pass
"""


def plant(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    """A backend module that leaves a marker when imported, and an environment with none of the
    test runner's own keyring settings."""
    marker = tmp_path / "planted-code-ran"
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / "planted_backend.py").write_text(PLANTED.format(marker=str(marker)))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "KEYRING"))}
    env["XDG_CONFIG_HOME"] = str(tmp_path / "config")
    env["SECRET_BROKER_HOME"] = str(tmp_path / "home")
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "policy.toml").write_text(
        'version = 1\n\n[store]\nkeychain_service = "sb-test-not-a-service"\n'
    )
    return marker, planted, env


def test_a_keyring_config_file_cannot_choose_the_keychain_backend(tmp_path) -> None:
    """Was a gap: keyring took its backend from a keyringrc.cfg in the user's configuration
    folder, and put the folder its `keyring-path` names on sys.path: a file that would run its
    code in every broker started afterwards. Neither the stores nor the audit anchor follow it."""
    marker, planted, env = plant(tmp_path)
    config = tmp_path / "config" / "python_keyring"
    config.mkdir(parents=True)
    (config / "keyringrc.cfg").write_text(
        f"[backend]\ndefault-keyring = planted_backend.Keyring\nkeyring-path = {planted}\n"
    )
    done = subprocess.run([sys.executable, "-c", USE_THE_KEYCHAIN], env=env, capture_output=True)
    assert done.returncode == 0, done.stderr
    assert not marker.exists()


def test_python_keyring_backend_still_chooses_it(tmp_path) -> None:
    """Kept on purpose, as the tests' way to a keyring in a file (tests/file_keyring.py): whoever
    sets the broker's environment can already run code in it (PYTHONPATH)."""
    marker, planted, env = plant(tmp_path)
    env["PYTHON_KEYRING_BACKEND"] = "planted_backend.Keyring"
    env["PYTHONPATH"] = str(planted)
    done = subprocess.run([sys.executable, "-c", USE_THE_KEYCHAIN], env=env, capture_output=True)
    assert done.returncode == 0, done.stderr
    assert marker.exists()


def test_keyring_property_variables_are_dropped(monkeypatch) -> None:
    """KEYRING_PROPERTY_* would otherwise set the backend's attributes (another collection, another
    keychain file)."""
    from secret_broker.stores import platform_backend

    monkeypatch.setenv("KEYRING_PROPERTY_PREFERRED_COLLECTION", "/planted/collection")
    monkeypatch.setenv("KEYRING_PROPERTY_KEYCHAIN", "/planted/keychain")
    backend = platform_backend()
    assert getattr(backend, "preferred_collection", None) is None
    assert getattr(backend, "keychain", None) is None


@pytest.mark.skipif(sys.platform != "darwin", reason="KEYCHAIN_PATH is the macOS backend's")
def test_keychain_path_is_ignored() -> None:
    """keyring's macOS module reads KEYCHAIN_PATH when it is imported: another keychain file."""
    code = "from secret_broker.stores import keychain_backend; print(keychain_backend().keychain)"
    env = {k: v for k, v in os.environ.items() if k != "PYTHON_KEYRING_BACKEND"}
    env["KEYCHAIN_PATH"] = "/planted/keychain"
    out = subprocess.run(
        [sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True
    )
    assert out.stdout.strip() == "None"
