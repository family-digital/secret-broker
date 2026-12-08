"""Where values live: the OS keychain, an encrypted file, or AWS Secrets Manager.

A store hands a value to the broker for one request; the broker keeps no copy afterwards. No
store's error message includes a value.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets as random
import threading
from pathlib import Path
from typing import Any, Protocol

from secret_broker.config import write_private
from secret_broker.policy import SecretPolicy, StoreSettings


class StoreError(Exception):
    """A store could not read or write. The message names no value."""


class Store(Protocol):
    kind: str
    writable: bool

    def get(self, secret: SecretPolicy) -> str | None: ...

    def set(self, name: str, value: str) -> None: ...

    def delete(self, name: str) -> bool: ...


def platform_backend() -> Any:
    """This system's keychain, as a `keyring` backend built here rather than chosen by keyring:
    the macOS Keychain on macOS, the Credential Locker on Windows, the Secret Service elsewhere.
    Settings keyring would take from the environment (KEYRING_PROPERTY_*, and KEYCHAIN_PATH on
    macOS: another keychain file or collection) are dropped."""
    import sys

    if sys.platform == "darwin":
        from keyring.backends.macOS import Keyring
    elif sys.platform == "win32":
        from keyring.backends.Windows import WinVaultKeyring as Keyring
    else:
        from keyring.backends.SecretService import Keyring
    backend = Keyring()
    vars(backend).clear()  # KEYRING_PROPERTY_* settings, set by KeyringBackend.__init__
    if hasattr(Keyring, "keychain"):
        backend.keychain = None  # KEYCHAIN_PATH, read when the macOS module was imported
    return backend


def keychain_backend() -> Any:
    """The `keyring` backend for every keychain use in this process: values, the encrypted file's
    key, the audit log's anchor. Chosen at the first use (the command line chooses it at start):
    one already set in this process with keyring.set_keyring (as the tests do), else the one
    PYTHON_KEYRING_BACKEND names, else platform_backend().

    Never keyring's own choice, which also reads a keyringrc.cfg in the user's configuration
    folder and puts its `keyring-path` on sys.path: a file that would run its code in every broker
    started afterwards, from outside the broker's environment. The variable is kept, as the tests'
    way to a keyring in a file: whoever sets the broker's environment can run code in it anyway
    (PYTHONPATH), and the separated-mode launcher passes none of it.
    """
    import keyring.core

    if keyring.core._keyring_backend is None:  # nothing set in this process yet
        name = os.environ.get("PYTHON_KEYRING_BACKEND")
        keyring.core.set_keyring(keyring.core.load_keyring(name) if name else platform_backend())
    return keyring.core.get_keyring()


class KeychainStore:
    """The operating system's keychain, through a fixed `keyring` backend (keychain_backend)."""

    kind = "keychain"
    writable = True

    def __init__(self, service: str = "secret-broker") -> None:
        self.service = service

    def get(self, secret: SecretPolicy) -> str | None:
        try:
            return keychain_backend().get_password(self.service, secret.name)
        except Exception as err:  # the backend's errors are its own; never their text
            raise StoreError(f"the keychain could not be read ({type(err).__name__})") from None

    def set(self, name: str, value: str) -> None:
        try:
            keychain_backend().set_password(self.service, name, value)
        except Exception as err:
            raise StoreError(f"the keychain could not be written ({type(err).__name__})") from None

    def delete(self, name: str) -> bool:
        from keyring.errors import PasswordDeleteError

        try:
            keychain_backend().delete_password(self.service, name)
        except PasswordDeleteError:
            return False
        except Exception as err:
            raise StoreError(f"the keychain could not be changed ({type(err).__name__})") from None
        return True


FILE_FORMAT = "secret-broker-encrypted-file"
FILE_KEY_ENTRY = "__secret_broker_file_key__"


class EncryptedFileStore:
    """A JSON file of values, each sealed with AES-256-GCM under one file key.

    The file key comes from a passphrase through scrypt (the passphrase read from a file), or is a
    random key kept in the OS keychain. Each value is bound to its name (the name is the AEAD's
    associated data), so values cannot be swapped between names without detection.
    """

    kind = "file"
    writable = True

    def __init__(
        self,
        path: Path,
        key_source: str,
        passphrase_file: Path | None = None,
        keychain_service: str = "secret-broker",
        scrypt_n: int = 2**17,
    ) -> None:
        self.path = path
        self.key_source = key_source
        self.passphrase_file = passphrase_file
        self.keychain_service = keychain_service
        self.scrypt_n = scrypt_n
        self._lock = threading.Lock()
        self._key: tuple[str, bytes] | None = None  # (kdf fingerprint, key)

    # The file --------------------------------------------------------------------------------

    def _read(self) -> dict[str, Any] | None:
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as err:
            raise StoreError(f"{self.path} could not be read ({type(err).__name__})") from None
        if doc.get("format") != FILE_FORMAT or doc.get("version") != 1:
            raise StoreError(f"{self.path} is not a secret-broker encrypted file")
        return doc

    def _new(self) -> dict[str, Any]:
        if self.key_source == "passphrase-file":
            kdf = {
                "name": "scrypt",
                "salt": base64.b64encode(random.token_bytes(16)).decode(),
                "n": self.scrypt_n,
                "r": 8,
                "p": 1,
            }
        else:
            kdf = {"name": "keychain", "service": self.keychain_service}
        return {"format": FILE_FORMAT, "version": 1, "kdf": kdf, "entries": {}}

    def _file_key(self, doc: dict[str, Any], create: bool) -> bytes:
        kdf = doc["kdf"]
        fingerprint = json.dumps(kdf, sort_keys=True)
        if self._key and self._key[0] == fingerprint:
            return self._key[1]
        if kdf["name"] == "scrypt":
            if not self.passphrase_file:
                raise StoreError("the encrypted file needs store.passphrase_file")
            try:
                passphrase = self.passphrase_file.read_bytes().rstrip(b"\r\n")
            except OSError as err:
                raise StoreError(
                    f"the passphrase file could not be read ({err.strerror})"
                ) from None
            if len(passphrase) < 12:
                raise StoreError("the passphrase should be at least 12 characters")
            n, r, p = int(kdf["n"]), int(kdf["r"]), int(kdf["p"])
            key = hashlib.scrypt(
                passphrase,
                salt=base64.b64decode(kdf["salt"]),
                n=n,
                r=r,
                p=p,
                maxmem=256 * n * r + 1024 * 1024,
                dklen=32,
            )
        elif kdf["name"] == "keychain":
            keychain = KeychainStore(kdf.get("service", self.keychain_service))
            stored = keychain.get(SecretPolicy(name=FILE_KEY_ENTRY))
            if stored is None:
                if not create:
                    raise StoreError("the encrypted file's key is not in the keychain")
                stored = base64.b64encode(random.token_bytes(32)).decode()
                keychain.set(FILE_KEY_ENTRY, stored)
            key = base64.b64decode(stored)
        else:
            raise StoreError(f"{self.path}: unknown key derivation")
        self._key = (fingerprint, key)
        return key

    @staticmethod
    def _aad(name: str) -> bytes:
        return b"secret-broker/v1/" + name.encode("utf-8")

    # The store -------------------------------------------------------------------------------

    def get(self, secret: SecretPolicy) -> str | None:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        with self._lock:
            doc = self._read()
            if doc is None or secret.name not in doc["entries"]:
                return None
            entry = doc["entries"][secret.name]
            key = self._file_key(doc, create=False)
        try:
            plain = AESGCM(key).decrypt(
                base64.b64decode(entry["nonce"]),
                base64.b64decode(entry["ciphertext"]),
                self._aad(secret.name),
            )
        except InvalidTag:
            raise StoreError("a value in the encrypted file failed its integrity check") from None
        return plain.decode("utf-8")

    def set(self, name: str, value: str) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        with self._lock:
            doc = self._read() or self._new()
            key = self._file_key(doc, create=True)
            nonce = random.token_bytes(12)
            sealed = AESGCM(key).encrypt(nonce, value.encode("utf-8"), self._aad(name))
            doc["entries"][name] = {
                "nonce": base64.b64encode(nonce).decode(),
                "ciphertext": base64.b64encode(sealed).decode(),
            }
            self._write(doc)

    def delete(self, name: str) -> bool:
        with self._lock:
            doc = self._read()
            if doc is None or name not in doc["entries"]:
                return False
            del doc["entries"][name]
            self._write(doc)
            return True

    def _write(self, doc: dict[str, Any]) -> None:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_private(self.path, (json.dumps(doc, indent=2) + "\n").encode("utf-8"))


class AwsSecretsManagerStore:
    """AWS Secrets Manager, read when a request needs the value, with the caller's credentials.

    The broker never writes here: values are managed in AWS. A secret's `aws_secret_id` names
    the AWS secret (default: the secret's own name); `aws_json_key` picks one key of a JSON
    secret string.
    """

    kind = "aws"
    writable = False

    def __init__(
        self, region: str | None = None, profile: str | None = None, client: Any = None
    ) -> None:
        self.region = region
        self.profile = profile
        self._client = client

    def client(self) -> Any:
        if self._client is None:
            try:
                import boto3
            except ImportError:
                raise StoreError(
                    "the aws store needs boto3: install with `sh install.sh --aws`"
                ) from None
            session = boto3.Session(profile_name=self.profile, region_name=self.region)
            self._client = session.client("secretsmanager")
        return self._client

    def get(self, secret: SecretPolicy) -> str | None:
        secret_id = secret.aws_secret_id or secret.name
        try:
            found = self.client().get_secret_value(SecretId=secret_id)
        except StoreError:
            raise
        except Exception as err:
            code = getattr(err, "response", {}).get("Error", {}).get("Code", type(err).__name__)
            if code == "ResourceNotFoundException":
                return None
            raise StoreError(f"AWS Secrets Manager refused the read ({code})") from None
        value = found.get("SecretString")
        if value is None and found.get("SecretBinary") is not None:
            value = bytes(found["SecretBinary"]).decode("utf-8")
        if value is not None and secret.aws_json_key:
            try:
                value = json.loads(value)[secret.aws_json_key]
            except (ValueError, KeyError, TypeError):
                raise StoreError(
                    f"the AWS secret has no string key {secret.aws_json_key!r}"
                ) from None
            if not isinstance(value, str):
                raise StoreError(f"the AWS secret's key {secret.aws_json_key!r} is not a string")
        return value

    def set(self, name: str, value: str) -> None:
        raise StoreError("values in the aws store are managed in AWS Secrets Manager")

    def delete(self, name: str) -> bool:
        raise StoreError("values in the aws store are managed in AWS Secrets Manager")


def file_store_paths(settings: StoreSettings, home: Path) -> tuple[Path, Path | None]:
    """The encrypted file and its passphrase file (if any); relative paths are under home."""
    path = Path(os.path.expanduser(settings.file_path))
    passphrase = (
        Path(os.path.expanduser(settings.passphrase_file)) if settings.passphrase_file else None
    )
    return (
        path if path.is_absolute() else home / path,
        passphrase if passphrase is None or passphrase.is_absolute() else home / passphrase,
    )


class Stores:
    """The stores a policy uses, opened on first use."""

    def __init__(
        self, settings: StoreSettings, home: Path, overrides: dict[str, Store] | None = None
    ):
        self.settings = settings
        self.home = home
        self._open: dict[str, Store] = dict(overrides or {})

    def for_secret(self, secret: SecretPolicy) -> Store:
        return self.get(secret.store or self.settings.default)

    def get(self, kind: str) -> Store:
        if kind not in self._open:
            self._open[kind] = self._make(kind)
        return self._open[kind]

    def _make(self, kind: str) -> Store:
        s = self.settings
        if kind == "keychain":
            return KeychainStore(s.keychain_service)
        if kind == "file":
            path, passphrase = file_store_paths(s, self.home)
            return EncryptedFileStore(
                path,
                key_source=s.file_key,
                passphrase_file=passphrase,
                keychain_service=s.keychain_service,
                scrypt_n=s.scrypt_n,
            )
        if kind == "aws":
            return AwsSecretsManagerStore(s.aws_region, s.aws_profile)
        raise StoreError(f"unknown store {kind!r}")
