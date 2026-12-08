"""Bearer tokens for the HTTP transport, one per caller, checked in front of the MCP app.

`http-tokens.json` (mode 0600) holds, for each caller's name, the SHA-256 of its token, the secrets
it may use ("*" for every secret the policy names) and when it was made. A token is printed once
and never stored. A request without a known token gets 401 and never reaches the MCP app; one with
a token runs as that caller: the broker refuses it every other secret and names it in the audit
log. The server re-reads the file when it changes, so `token new` and `token revoke` take effect
at the next request, without a restart.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets as random
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from secret_broker import callers, config
from secret_broker.config import write_private
from secret_broker.policy import NAME as SECRET_NAME

FORMAT = "secret-broker-http-tokens"
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
RESERVED_NAMES = frozenset({"stdio", "cli"})  # the audit log's names for the local callers
MIGRATED_NAME = "default"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class TokenError(Exception):
    """The token file is wrong, or a token command cannot be done. Never holds a token."""


@dataclass(frozen=True)
class Token:
    name: str
    sha256: str
    secrets: tuple[str, ...] | None  # None: every secret the policy names
    created: str

    def caller(self) -> callers.Caller:
        return callers.Caller(self.name, None if self.secrets is None else frozenset(self.secrets))


def _hash(token: str | bytes) -> str:
    return hashlib.sha256(token.encode() if isinstance(token, str) else token).hexdigest()


def load(path: Path) -> dict[str, Token]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as err:
        raise TokenError(f"{path.name} could not be read ({type(err).__name__})") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or doc.get("version") != 1:
        raise TokenError(f"{path.name} is not a secret-broker token file")
    entries = doc.get("tokens")
    if not isinstance(entries, dict):
        raise TokenError(f"{path.name}: tokens should be a table of names")
    tokens = {}
    for name, entry in entries.items():
        if not NAME.match(name) or not isinstance(entry, dict):
            raise TokenError(f"{path.name}: {name!r} is not a caller's name")
        digest, allowed, created = entry.get("sha256"), entry.get("secrets"), entry.get("created")
        if not isinstance(digest, str) or not HEX64.match(digest):
            raise TokenError(f"{path.name}: {name}'s sha256 is not a SHA-256 in hex")
        if allowed != "*" and not (
            isinstance(allowed, list)
            and allowed
            and all(isinstance(s, str) and SECRET_NAME.match(s) for s in allowed)
        ):
            raise TokenError(f'{path.name}: {name}\'s secrets should be "*" or a list of names')
        tokens[name] = Token(
            name, digest, None if allowed == "*" else tuple(allowed), str(created or "")
        )
    return tokens


def read(path: Path) -> dict[str, Token]:
    return load(path) if path.exists() else {}


def save(path: Path, tokens: dict[str, Token]) -> None:
    doc = {
        "format": FORMAT,
        "version": 1,
        "tokens": {
            t.name: {
                "sha256": t.sha256,
                "secrets": "*" if t.secrets is None else list(t.secrets),
                "created": t.created,
            }
            for t in sorted(tokens.values(), key=lambda t: t.name)
        },
    }
    write_private(path, (json.dumps(doc, indent=2) + "\n").encode("utf-8"))


def migrate(home: Path) -> str | None:
    """Earlier versions kept one token for every caller. Keep it working: it becomes the caller
    `default`, with every secret, as before. Returns what was done, or None."""
    old, new = home / config.TOKEN_FILE, home / config.TOKENS_FILE
    if new.exists() or not old.exists():
        return None
    digest = old.read_text(encoding="ascii").strip()
    if not HEX64.match(digest):
        raise TokenError(f"{old.name} does not hold a token's hash")
    created = datetime.fromtimestamp(old.stat().st_mtime, UTC).isoformat(timespec="seconds")
    save(new, {MIGRATED_NAME: Token(MIGRATED_NAME, digest, None, created)})
    old.unlink()
    return (
        f"moved the bearer token from {old.name} to {new.name}: it is now the caller "
        f"{MIGRATED_NAME!r}, with every secret, as before (`secret-broker token list`)"
    )


def new_token(path: Path, name: str, secrets: list[str] | None) -> str:
    """A new random token for the caller `name`, limited to `secrets` (None: every secret).
    Only its hash is kept; the token is returned once."""
    if not NAME.match(name):
        raise TokenError(
            "a caller's name is 1 to 64 letters, digits, '.', '_' or '-', starting with a "
            "letter or digit"
        )
    if name in RESERVED_NAMES:
        raise TokenError(f"{name!r} is the audit log's name for a local caller; pick another")
    if secrets is not None:
        bad = [s for s in secrets if not SECRET_NAME.match(s)]
        if bad:
            raise TokenError(f"not a secret's name: {', '.join(bad)}")
        if not secrets:
            raise TokenError("give at least one secret with --secrets, or --all-secrets")
    tokens = read(path)
    if name in tokens:
        raise TokenError(
            f"a token named {name} exists: revoke it first (`secret-broker token revoke {name}`), "
            "or pick another name"
        )
    token = random.token_urlsafe(32)
    tokens[name] = Token(
        name,
        _hash(token),
        None if secrets is None else tuple(sorted(set(secrets))),
        datetime.now(UTC).isoformat(timespec="seconds"),
    )
    save(path, tokens)
    return token


def revoke(path: Path, name: str) -> bool:
    tokens = read(path)
    if tokens.pop(name, None) is None:
        return False
    save(path, tokens)
    return True


class TokenFile:
    """The token file as the server sees it, read again whenever it changes on disk."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._seen: tuple[int, int, int, int] | None = None
        self._tokens: dict[str, Token] = {}

    def _refresh(self) -> None:
        try:
            info = self.path.stat()
        except FileNotFoundError:
            self._seen, self._tokens = None, {}
            return
        seen = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        if seen == self._seen:
            return
        self._seen = seen
        try:
            self._tokens = load(self.path)
        except TokenError as err:
            self._tokens = {}
            print(f"secret-broker: {err}; every HTTP caller is refused", file=sys.stderr)

    def match(self, presented: bytes) -> callers.Caller | None:
        """The caller whose token this is. Compares with every stored hash in constant time."""
        self._refresh()
        digest = _hash(presented).encode("ascii")
        found = None
        for token in self._tokens.values():
            if hmac.compare_digest(digest, token.sha256.encode("ascii")):
                found = token
        return found.caller() if found else None


class BearerAuth:
    """ASGI middleware: refuse HTTP requests that do not carry a caller's token, and every other
    kind of connection except the server's own lifespan events. A request that does runs as its
    caller (`callers.current`)."""

    def __init__(self, app: Any, tokens: TokenFile) -> None:
        self.app = app
        self.tokens = tokens

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket":  # the MCP transport has none; refuse before accepting
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            return
        caller = self._caller(scope)
        if caller is None:
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"www-authenticate", b'Bearer realm="secret-broker"'),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})
            return
        reset = callers.current.set(caller)
        try:
            await self.app(scope, receive, send)
        finally:
            callers.current.reset(reset)

    def _caller(self, scope: dict[str, Any]) -> callers.Caller | None:
        values = [v for k, v in scope.get("headers", []) if k.lower() == b"authorization"]
        if len(values) != 1:
            return None
        scheme, _, token = values[0].partition(b" ")
        if scheme.lower() != b"bearer" or not token.strip():
            return None
        return self.tokens.match(token.strip())
