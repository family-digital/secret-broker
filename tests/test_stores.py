"""Stores round-trip values, and none of their errors holds a value."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

import boto3
import pytest
from botocore.stub import Stubber
from keyring.backend import KeyringBackend

from secret_broker import stores
from secret_broker.policy import SecretPolicy
from secret_broker.stores import (
    AwsSecretsManagerStore,
    EncryptedFileStore,
    KeychainStore,
    StoreError,
)
from tests.conftest import POSIX_MODES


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
        from keyring.errors import PasswordDeleteError

        if self.items.pop((service, username), None) is None:
            raise PasswordDeleteError(username)


@pytest.fixture
def memory_keyring(monkeypatch):  # type: ignore[no-untyped-def]
    backend = MemoryKeyring()
    monkeypatch.setattr(stores, "keychain_backend", lambda: backend)
    return backend


def secret(name: str, **kw) -> SecretPolicy:  # type: ignore[no-untyped-def]
    return SecretPolicy(name=name, **kw)


def test_keychain_round_trip(memory_keyring) -> None:
    store = KeychainStore("test-service")
    value = secrets.token_urlsafe(16)
    store.set("A", value)
    assert store.get(secret("A")) == value
    assert memory_keyring.items[("test-service", "A")] == value
    assert store.delete("A") is True
    assert store.get(secret("A")) is None
    assert store.delete("A") is False


@pytest.fixture
def passphrase_file(tmp_path: Path) -> Path:
    path = tmp_path / "passphrase"
    path.write_text(secrets.token_urlsafe(24) + "\n")
    return path


def file_store(tmp_path: Path, passphrase_file: Path) -> EncryptedFileStore:
    return EncryptedFileStore(
        tmp_path / "secrets.enc.json",
        "passphrase-file",
        passphrase_file=passphrase_file,
        scrypt_n=1024,
    )


def test_encrypted_file_round_trip_with_a_passphrase(tmp_path, passphrase_file) -> None:
    store = file_store(tmp_path, passphrase_file)
    value = "v/" + secrets.token_urlsafe(20)
    store.set("A", value)
    store.set("B", "other-" + secrets.token_hex(8))
    text = (tmp_path / "secrets.enc.json").read_text()
    assert value not in text
    assert not POSIX_MODES or (tmp_path / "secrets.enc.json").stat().st_mode & 0o077 == 0
    # a fresh store (a new process) reads it back
    assert file_store(tmp_path, passphrase_file).get(secret("A")) == value
    assert store.delete("A") and store.get(secret("A")) is None


def test_encrypted_file_detects_tampering_and_swapped_entries(tmp_path, passphrase_file) -> None:
    store = file_store(tmp_path, passphrase_file)
    store.set("A", "first-" + secrets.token_hex(8))
    store.set("B", "second-" + secrets.token_hex(8))
    path = tmp_path / "secrets.enc.json"
    doc = json.loads(path.read_text())
    doc["entries"]["A"], doc["entries"]["B"] = doc["entries"]["B"], doc["entries"]["A"]
    path.write_text(json.dumps(doc))
    with pytest.raises(StoreError, match="integrity"):
        file_store(tmp_path, passphrase_file).get(secret("A"))


def test_encrypted_file_refuses_a_wrong_passphrase(tmp_path, passphrase_file) -> None:
    file_store(tmp_path, passphrase_file).set("A", "value-" + secrets.token_hex(8))
    other = tmp_path / "other-passphrase"
    other.write_text(secrets.token_urlsafe(24))
    with pytest.raises(StoreError, match="integrity"):
        file_store(tmp_path, other).get(secret("A"))


def test_encrypted_file_with_its_key_in_the_keychain(tmp_path, memory_keyring) -> None:
    store = EncryptedFileStore(tmp_path / "s.json", "keychain", keychain_service="svc")
    value = secrets.token_urlsafe(16)
    store.set("A", value)
    assert ("svc", "__secret_broker_file_key__") in memory_keyring.items
    assert (
        EncryptedFileStore(tmp_path / "s.json", "keychain", keychain_service="svc").get(secret("A"))
        == value
    )


def aws_store() -> tuple[AwsSecretsManagerStore, Stubber]:
    client = boto3.client(
        "secretsmanager",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    return AwsSecretsManagerStore(client=client), Stubber(client)


def test_aws_reads_at_use_time() -> None:
    store, stub = aws_store()
    value = secrets.token_urlsafe(16)
    stub.add_response(
        "get_secret_value",
        {"Name": "acme/token", "SecretString": value},
        {"SecretId": "acme/token"},
    )
    stub.add_response(
        "get_secret_value",
        {"Name": "acme/json", "SecretString": json.dumps({"token": value})},
        {"SecretId": "acme/json"},
    )
    stub.add_client_error("get_secret_value", service_error_code="ResourceNotFoundException")
    stub.add_client_error("get_secret_value", service_error_code="AccessDeniedException")
    with stub:
        assert store.get(secret("T", aws_secret_id="acme/token")) == value
        assert store.get(secret("T", aws_secret_id="acme/json", aws_json_key="token")) == value
        assert store.get(secret("MISSING")) is None
        with pytest.raises(StoreError, match="AccessDeniedException"):
            store.get(secret("DENIED"))


def test_aws_store_is_read_only() -> None:
    store, _ = aws_store()
    with pytest.raises(StoreError, match="managed in AWS"):
        store.set("A", "x" * 10)
    assert store.writable is False


def test_store_errors_do_not_hold_values(tmp_path, passphrase_file) -> None:
    store = file_store(tmp_path, passphrase_file)
    value = "zz-" + secrets.token_hex(12)
    store.set("A", value)
    (tmp_path / "secrets.enc.json").write_text("{not json")
    with pytest.raises(StoreError) as caught:
        store.get(secret("A"))
    assert value not in str(caught.value)
