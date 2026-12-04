"""Bearer-token check for the HTTP transport, in front of the MCP app.

The broker keeps only the SHA-256 of the token. A request without the right token gets 401 and
never reaches the MCP app.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from pathlib import Path
from typing import Any

from secret_broker.config import write_private


def new_token(path: Path) -> str:
    """A new random token; its hash replaces the old one at `path`. The token is not stored."""
    token = secrets.token_urlsafe(32)
    write_private(path, (hashlib.sha256(token.encode()).hexdigest() + "\n").encode())
    return token


def read_hash(path: Path) -> str:
    return path.read_text(encoding="ascii").strip()


class BearerAuth:
    """ASGI middleware: refuse HTTP requests that do not carry the token, and every other kind
    of connection except the server's own lifespan events."""

    def __init__(self, app: Any, token_sha256: str) -> None:
        self.app = app
        self.expected = token_sha256.encode("ascii")

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket":  # the MCP transport has none; refuse before accepting
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            return
        if not self._allowed(scope):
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
        await self.app(scope, receive, send)

    def _allowed(self, scope: dict[str, Any]) -> bool:
        values = [v for k, v in scope.get("headers", []) if k.lower() == b"authorization"]
        if len(values) != 1:
            return False
        scheme, _, token = values[0].partition(b" ")
        if scheme.lower() != b"bearer" or not token.strip():
            return False
        presented = hashlib.sha256(token.strip()).hexdigest().encode("ascii")
        return hmac.compare_digest(presented, self.expected)
