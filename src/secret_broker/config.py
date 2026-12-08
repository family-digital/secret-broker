"""Where the broker keeps its files: the policy, the audit log and the HTTP callers' tokens."""

from __future__ import annotations

import os
from pathlib import Path

HOME_ENV = "SECRET_BROKER_HOME"
POLICY_FILE = "policy.toml"
AUDIT_FILE = "audit.log"
TOKENS_FILE = "http-tokens.json"
TOKEN_FILE = "http-token.sha256"  # noqa: S105 (the one token of earlier versions; migrated)
# On Windows a descriptor from os.open is in text mode unless asked otherwise, and os.write then
# writes every "\n" as "\r\n". The broker's files are written byte for byte.
BINARY = getattr(os, "O_BINARY", 0)


def home() -> Path:
    """The broker's directory: $SECRET_BROKER_HOME, else ~/.config/secret-broker."""
    configured = os.environ.get(HOME_ENV)
    return (
        Path(configured).expanduser() if configured else Path.home() / ".config" / "secret-broker"
    )


def ensure_home(path: Path | None = None) -> Path:
    path = path or home()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def write_private(path: Path, data: bytes) -> None:
    """Write a file readable only by its owner, replacing it in one step."""
    tmp = path.with_name(f".{path.name}.tmp")
    descriptor = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | BINARY, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(descriptor, view) :]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.replace(tmp, path)
