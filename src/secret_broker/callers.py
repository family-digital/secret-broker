"""Who is calling: the stdio session, or an HTTP caller named by its bearer token.

The HTTP transport's check sets `current` for each request it lets through; the MCP SDK carries
it to the tool call. The broker reads it to limit a caller to its secrets and to name the caller
in the audit log.
"""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass


@dataclass(frozen=True)
class Caller:
    name: str
    secrets: frozenset[str] | None = None  # None: every secret the policy names

    def may_use(self, secret: str) -> bool:
        return self.secrets is None or secret in self.secrets


STDIO = Caller("stdio")

current: ContextVar[Caller | None] = ContextVar("secret_broker_caller", default=None)


def current_name() -> str | None:
    caller = current.get()
    return caller.name if caller else None
