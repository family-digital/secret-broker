"""Policy approval: the broker serves only a policy that a person approved.

Without this, anything that can write the policy file (a prompt injection with a file-writing
tool, say) could widen it, and the change would take effect at the next start without anyone
seeing it. The broker keeps the SHA-256 of the last approved policy where an edit of the policy
file cannot reach it: in the OS keychain, or, when the policy's default store is the encrypted
file, sealed in that file. `serve`, `set` and `delete` refuse a policy whose content differs from
it. A copy of the approved policy is kept beside the policy file, trusted only while its hash
matches, so `secret-broker policy approve` can show what changed.

What counts as a person: someone at a terminal. `policy approve` runs only when standard input and
output are terminals; it shows the changes and asks for a short code it prints. `policy add` and
`policy remove` run in a terminal approve their own change, if the policy was approved before it.
An agent with a shell on the same account can fake a terminal (`script`, `expect`) and approve
anything; this stops silent edits, not that. The threat model says so.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from secret_broker.config import write_private
from secret_broker.policy import (
    RESERVED_PREFIX,
    Policy,
    PolicyError,
    SecretPolicy,
    StoreSettings,
    parse,
)
from secret_broker.stores import Store, Stores

RECORD = f"{RESERVED_PREFIX}_policy_approval__"
SNAPSHOT_FILE = "policy.approved.json"


def canonical(raw: dict[str, Any]) -> str:
    """The policy's data as one canonical JSON text: comments and layout do not count."""
    return json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def digest(raw: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(raw).encode("utf-8")).hexdigest()


def person_present() -> bool:
    """Whether a person may be at a terminal: standard input and output are both terminals. An
    agent's shell tool has neither, unless it fakes them."""
    return sys.stdin.isatty() and sys.stdout.isatty()


class Approvals:
    """The approval record of one policy file."""

    def __init__(self, policy_path: Path, settings: StoreSettings, stores: Stores) -> None:
        self.path = policy_path
        self.settings = settings
        self.stores = stores

    @property
    def entry(self) -> str:
        """The record's name in its store, one per policy file."""
        where = str(self.path.expanduser().resolve())
        return f"{RECORD}.{hashlib.sha256(where.encode('utf-8')).hexdigest()[:16]}"

    @property
    def snapshot_path(self) -> Path:
        return self.path.parent / SNAPSHOT_FILE

    def _store(self) -> Store:
        return self.stores.get("file" if self.settings.default == "file" else "keychain")

    def recorded(self) -> str | None:
        """The SHA-256 of the last approved policy, or None."""
        text = self._store().get(SecretPolicy(name=self.entry))
        if not text:
            return None
        try:
            record = json.loads(text)
        except ValueError:
            return None
        found = record.get("sha256") if isinstance(record, dict) else None
        return found if isinstance(found, str) else None

    def is_approved(self, raw: dict[str, Any]) -> bool:
        recorded = self.recorded()
        return recorded is not None and hmac.compare_digest(recorded, digest(raw))

    def require(self, raw: dict[str, Any]) -> None:
        """Raise PolicyError, saying what to run, unless this is the approved policy."""
        recorded = self.recorded()
        if recorded is None:
            raise PolicyError(
                f"the policy at {self.path} has not been approved yet: run "
                "`secret-broker policy approve` in a terminal to review and approve it"
            )
        if not hmac.compare_digest(recorded, digest(raw)):
            raise PolicyError(
                f"the policy at {self.path} has changed since it was last approved: run "
                "`secret-broker policy approve` in a terminal to see the changes and approve them"
            )

    def approve(self, raw: dict[str, Any]) -> None:
        """Record this policy as approved. Call only for a person's approval."""
        parse(raw)
        write_private(self.snapshot_path, (canonical(raw) + "\n").encode("utf-8"))
        record = {
            "sha256": digest(raw),
            "approved": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        self._store().set(self.entry, json.dumps(record))

    def baseline(self) -> dict[str, Any] | None:
        """The last approved policy's data, if the copy kept beside the policy still matches the
        record; else None."""
        recorded = self.recorded()
        if recorded is None:
            return None
        try:
            raw = json.loads(self.snapshot_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(raw, dict) or not hmac.compare_digest(digest(raw), recorded):
            return None
        return raw


# What changed ---------------------------------------------------------------------------------

_SECRET_FIELDS = (
    "hosts",
    "methods",
    "paths",
    "placements",
    "confirm",
    "rate_limit",
    "sign",
    "key_encoding",
    "allow_generate",
    "store",
    "aws_secret_id",
    "aws_json_key",
    "description",
)
_POLICY_FIELDS = (
    "allowed_hosts",
    "allow_private",
    "ca_file",
    "request_headers",
    "response_headers",
    "max_response_bytes",
    "timeout_seconds",
    "max_redirects",
    "confirm_timeout_seconds",
    "no_secret_rate_limit",
)
_STORE_FIELDS = (
    "default",
    "keychain_service",
    "file_path",
    "file_key",
    "passphrase_file",
    "scrypt_n",
    "aws_region",
    "aws_profile",
)


def _show(value: Any) -> str:
    if isinstance(value, tuple | list):
        return ", ".join(str(v) for v in value) if value else "(none)"
    return "(none)" if value is None else str(value)


def _field(name: str, old: Any, new: Any) -> str | None:
    """One line for a field that changed, or None."""
    if old == new:
        return None
    if isinstance(new, tuple) and isinstance(old, tuple):
        added = [v for v in new if v not in old]
        removed = [v for v in old if v not in new]
        parts = [f"+ {v}" for v in added] + [f"- {v}" for v in removed]
        return f"{name}: {'  '.join(parts)}" if parts else f"{name}: {_show(new)} (new order)"
    return f"{name}: {_show(old)} -> {_show(new)}"


def _secret_lines(secret: SecretPolicy) -> list[str]:
    lines = []
    for name in _SECRET_FIELDS:
        value = getattr(secret, name)
        if name == "paths" and not value:
            lines.append("paths: any path")
        elif value not in ((), None, "", False) or name in ("methods", "confirm"):
            lines.append(f"{name}: {_show(value)}")
    return lines


def describe_changes(old_raw: dict[str, Any] | None, new_raw: dict[str, Any]) -> list[str]:
    """What the policy allows that differs from the last approved one, in lines for a person.
    With no approved policy, everything it allows."""
    new = parse(new_raw)
    old: Policy | None = None
    if old_raw is not None:
        try:
            old = parse(old_raw)
        except PolicyError:
            old = None
    if old is None:
        lines = ["No approved copy of this policy was found. Everything it allows:"]
        old = Policy()
    else:
        lines = ["Changes since the policy was last approved:"]
    before = len(lines)
    for name in sorted(set(old.secrets) | set(new.secrets)):
        if name not in new.secrets:
            lines.append(f"  - secret {name} (removed)")
        elif name not in old.secrets:
            lines.append(f"  + secret {name}")
            lines += [f"      {line}" for line in _secret_lines(new.secrets[name])]
        else:
            changed = [
                line
                for field in _SECRET_FIELDS
                if (
                    line := _field(
                        field,
                        getattr(old.secrets[name], field),
                        getattr(new.secrets[name], field),
                    )
                )
            ]
            if changed:
                lines.append(f"  ~ secret {name}")
                lines += [f"      {line}" for line in changed]
    for field in _POLICY_FIELDS:
        line = _field(field, getattr(old, field), getattr(new, field))
        if line:
            lines.append(f"  ~ {line}")
    for field in _STORE_FIELDS:
        line = _field(f"store.{field}", getattr(old.store, field), getattr(new.store, field))
        if line:
            lines.append(f"  ~ {line}")
    if len(lines) == before:
        lines.append("  nothing it allows has changed (only how the file says it)")
    return lines
