"""The audit log: one JSON line per tool call, naming secrets but never holding a value or body.

Each line has: time (UTC), the caller (`stdio`, or an HTTP caller's token name), tool, outcome
(ok, refused, error, or asked for a question put to the person), the secret names used, the
destination host, the method, the HTTP status, and for a refusal a short reason code.

The lines form a hash chain. Each line carries `seq`, its number in the chain, and `prev`, the
SHA-256 of the line before it (of nothing, for the first line). Changing, removing or inserting a
line breaks a link. The latest seq and hash are also kept outside the file, in the keychain (the
anchor), so cutting lines off the end, or rewriting the end with a recomputed chain, shows too.
`secret-broker audit verify` checks both.

Several broker processes may write one log (over stdio, one per client session). Each append holds
an exclusive lock on `audit.log.lock` while it reads the end of the chain, appends its line and
moves the anchor, so all of them write one chain. At 10 MiB the file is renamed `audit.log.1`
(then `.2`, and so on; never deleted) and the chain runs on in a new file.

Lines from before the chain (no `seq`) are kept and not checked; the first line of the chain links
to the last of them.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from secret_broker import callers
from secret_broker.config import BINARY

EMPTY = hashlib.sha256(b"").hexdigest()  # `prev` of the first line
MAX_BYTES = 10 * 1024 * 1024
LOCK_WAIT_SECONDS = 10.0
ANCHOR_PREFIX = "__secret_broker_audit_anchor_"
FIELDS = ("time", "caller", "tool", "outcome", "secrets", "host", "method", "status", "reason")
CHAIN_FIELDS = ("unanchored", "seq", "prev")
# "asked": a question went to the person (reason confirm-asked); the call's own line follows.
OUTCOMES = ("ok", "refused", "error", "asked")


def digest(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


class AuditError(Exception):
    """The audit log could not be written. The message names no value."""


class AnchorError(Exception):
    """The anchor could not be read or written."""


# The anchor --------------------------------------------------------------------------------------


class Anchor(Protocol):
    where: str

    def read(self) -> tuple[int, str] | None: ...

    def write(self, seq: int, line_hash: str) -> None: ...


class KeychainAnchor:
    """The chain's latest seq and line hash, in the OS keychain beside the store's entries.

    The entry's name is reserved (it starts `__secret_broker`) and depends on the log's path, so
    two broker directories sharing one keychain service keep separate anchors.
    """

    def __init__(self, service: str, log: Path) -> None:
        self.service = service
        self.entry = f"{ANCHOR_PREFIX}{digest(str(log.resolve()).encode())[:16]}__"
        self.where = f"the keychain (service {service})"

    def read(self) -> tuple[int, str] | None:
        import keyring

        try:
            raw = keyring.get_password(self.service, self.entry)
        except Exception as err:
            raise AnchorError(f"the keychain could not be read ({type(err).__name__})") from None
        if raw is None:
            return None
        try:
            doc = json.loads(raw)
            seq, line_hash = doc["seq"], doc["hash"]
        except (ValueError, KeyError, TypeError):
            raise AnchorError("the anchor in the keychain is not readable") from None
        if not isinstance(seq, int) or not isinstance(line_hash, str):
            raise AnchorError("the anchor in the keychain is not readable")
        return seq, line_hash

    def write(self, seq: int, line_hash: str) -> None:
        import keyring

        try:
            keyring.set_password(
                self.service, self.entry, json.dumps({"seq": seq, "hash": line_hash})
            )
        except Exception as err:
            raise AnchorError(f"the keychain could not be written ({type(err).__name__})") from None


# Locking -----------------------------------------------------------------------------------------

if sys.platform == "win32":  # pragma: no cover (CI runs it on Windows; macOS and Linux use flock)
    import msvcrt

    def _try_lock(descriptor: int, shared: bool) -> bool:
        os.lseek(descriptor, 0, os.SEEK_SET)
        try:
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)  # no shared locks: always exclusive
        except OSError:
            return False
        return True

    def _unlock(descriptor: int) -> None:
        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _try_lock(descriptor: int, shared: bool) -> bool:
        try:
            fcntl.flock(descriptor, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True

    def _unlock(descriptor: int) -> None:
        fcntl.flock(descriptor, fcntl.LOCK_UN)


def lock_path(log: Path) -> Path:
    return log.with_name(log.name + ".lock")


@contextmanager
def locked(log: Path, shared: bool = False) -> Iterator[None]:
    """Hold the log's lock file: exclusive to append, shared to read the chain and its anchor.

    flock locks belong to an open file, so threads and processes exclude each other alike.
    """
    descriptor = os.open(lock_path(log), os.O_RDWR | os.O_CREAT | BINARY, 0o600)
    held = False
    try:
        deadline = time.monotonic() + LOCK_WAIT_SECONDS
        while not (held := _try_lock(descriptor, shared)):
            if time.monotonic() > deadline:
                raise AuditError(
                    f"{log.name} is locked by another process "
                    f"(waited {LOCK_WAIT_SECONDS:.0f} seconds)"
                )
            time.sleep(0.005)
        yield
    finally:
        if held:
            _unlock(descriptor)
        os.close(descriptor)


# Reading the files -------------------------------------------------------------------------------


def _rotated(log: Path) -> list[tuple[int, Path]]:
    pattern = re.compile(re.escape(log.name) + r"\.([0-9]+)$")
    try:
        names = os.listdir(log.parent)
    except FileNotFoundError:
        return []
    return sorted((int(m[1]), log.parent / name) for name in names if (m := pattern.match(name)))


def history(log: Path) -> list[Path]:
    """The log's files, oldest first: audit.log.1, audit.log.2, ..., audit.log."""
    files = [path for _, path in _rotated(log)]
    if log.exists():
        files.append(log)
    return files


def numbered_lines(path: Path) -> Iterator[tuple[int, bytes]]:
    """The file's lines with their numbers, without line ends; blank lines are skipped."""
    with path.open("rb") as f:
        for number, raw in enumerate(f, 1):
            line = raw[:-1] if raw.endswith(b"\n") else raw
            if line:
                yield number, line


def reverse_lines(path: Path, block: int = 8192) -> Iterator[bytes]:
    """The file's lines, last first, without line ends; blank lines are skipped."""
    try:
        f = path.open("rb")
    except FileNotFoundError:
        return
    with f:
        position = f.seek(0, os.SEEK_END)
        rest = b""
        while position > 0:
            step = min(block, position)
            position -= step
            f.seek(position)
            pieces = (f.read(step) + rest).split(b"\n")
            rest = pieces[0]
            for line in reversed(pieces[1:]):
                if line:
                    yield line
        if rest:
            yield rest


def parse(line: bytes) -> dict[str, Any] | None:
    try:
        doc = json.loads(line)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _chained(doc: dict[str, Any] | None) -> bool:
    return (
        doc is not None
        and type(doc.get("seq")) is int
        and isinstance(doc.get("prev"), str)
        and doc["seq"] > 0
    )


# Writing -----------------------------------------------------------------------------------------


_UNREAD = object()


class Audit:
    def __init__(
        self, path: Path | None, anchor: Anchor | None = None, max_bytes: int = MAX_BYTES
    ) -> None:
        self.path = path
        self.anchor = anchor
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self._warned: set[str] = set()

    def record(
        self,
        tool: str,
        outcome: str,
        *,
        secrets: list[str] | tuple[str, ...] = (),
        host: str | None = None,
        method: str | None = None,
        status: int | None = None,
        reason: str | None = None,
        caller: str | None = None,
        when: datetime | None = None,
        **extra: Any,
    ) -> None:
        """Append one line. The caller defaults to the one making the current call; the time
        to now (a line written late, after the log could not be written, keeps its own).

        `extra` adds fields of names, codes and numbers: never a value, a body or a token.
        Raises OSError or AuditError if the line cannot be written.
        """
        entry: dict[str, Any] = {
            "time": (when or datetime.now(UTC)).isoformat(timespec="milliseconds"),
            "caller": caller if caller is not None else callers.current_name(),
            "tool": tool,
            "outcome": outcome,
            "secrets": sorted(set(secrets)),
            "host": host,
            "method": method,
            "status": status,
            "reason": reason,
        }
        for key, value in extra.items():
            if key in CHAIN_FIELDS:
                raise ValueError(f"the audit log sets {key} itself")
            entry[key] = value
        entry = {k: v for k, v in entry.items() if v not in (None, [])}
        if self.path is None:
            return
        with self._lock, locked(self.path):
            self._append(entry)

    def _append(self, entry: dict[str, Any]) -> None:
        assert self.path is not None
        self._rotate()
        last, last_seq, last_hash = self._end()
        seq, prev = last_seq + 1, (digest(last) if last is not None else EMPTY)
        anchored = self._read_anchor()
        if anchored not in (_UNREAD, None) and anchored != (last_seq, last_hash):
            a_seq, a_hash = anchored  # type: ignore[misc]
            if a_seq < last_seq and self._hash_at(a_seq) == a_hash:
                # The log runs on past the anchor (a write of the anchor failed, or lines were
                # added by hand): say so in this line, which the anchor will cover.
                entry["unanchored"] = last_seq - a_seq
            else:
                # The anchored line is gone or changed: continue the chain from the anchor, so
                # the break stays visible to `audit verify` after this line is written.
                seq, prev = a_seq + 1, a_hash
        entry["seq"], entry["prev"] = seq, prev
        data = json.dumps(entry).encode("utf-8")
        payload = (b"\n" if self._cut_short() else b"") + data + b"\n"
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | BINARY
        descriptor = os.open(self.path, flags, 0o600)
        try:
            if hasattr(os, "fchmod") and os.fstat(descriptor).st_mode & 0o077:
                os.fchmod(descriptor, 0o600)
            while payload:
                payload = payload[os.write(descriptor, payload) :]
        finally:
            os.close(descriptor)
        if anchored is not _UNREAD:
            self._write_anchor(seq, digest(data))

    def _rotate(self) -> None:
        assert self.path is not None
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return
        if size < self.max_bytes:
            return
        rotated = _rotated(self.path)
        number = rotated[-1][0] + 1 if rotated else 1
        try:
            os.rename(self.path, self.path.with_name(f"{self.path.name}.{number}"))
        except PermissionError:
            # Windows cannot rename a file another handle holds open (`audit show --follow`, or a
            # log shipper): the line goes on the end of this file, and the next line tries again.
            # A rotation that cannot happen never stops the log.
            self._once(
                f"{self.path.name} could not be renamed to rotate it (another program holds it "
                "open, or its folder is read-only); it grows until it can be"
            )

    def _reverse(self) -> Iterator[bytes]:
        assert self.path is not None
        for path in reversed(history(self.path)):
            yield from reverse_lines(path)

    def _end(self) -> tuple[bytes | None, int, str | None]:
        """The log's last line (of any kind), and the seq and hash of its last chained line."""
        last = None
        for line in self._reverse():
            if last is None:
                last = line
            doc = parse(line)
            if _chained(doc):
                return last, doc["seq"], digest(line)  # type: ignore[index]
        return last, 0, None

    def _hash_at(self, seq: int) -> str | None:
        for line in self._reverse():
            doc = parse(line)
            if not _chained(doc):
                continue
            if doc["seq"] == seq:  # type: ignore[index]
                return digest(line)
            if doc["seq"] < seq:  # type: ignore[index]
                return None
        return None

    def _cut_short(self) -> bool:
        """Whether the file ends in a partial line (a write that was cut off)."""
        assert self.path is not None
        try:
            with self.path.open("rb") as f:
                if f.seek(0, os.SEEK_END) == 0:
                    return False
                f.seek(-1, os.SEEK_END)
                return f.read(1) != b"\n"
        except FileNotFoundError:
            return False

    def _read_anchor(self) -> object:
        if self.anchor is None:
            return _UNREAD
        try:
            return self.anchor.read()
        except AnchorError as err:
            self._warn(f"the audit log's anchor could not be read: {err}")
            return _UNREAD

    def _write_anchor(self, seq: int, line_hash: str) -> None:
        assert self.anchor is not None
        try:
            self.anchor.write(seq, line_hash)
        except AnchorError as err:
            self._warn(f"the audit log's anchor could not be written: {err}")

    def _warn(self, message: str) -> None:
        """Once per process: a failing anchor never fails a call, but should not go unseen."""
        self._once(
            f"{message}; `secret-broker audit verify` will report the end of the log as not "
            "anchored"
        )

    def _once(self, message: str) -> None:
        """Say something on stderr, once per process."""
        if message not in self._warned:
            self._warned.add(message)
            print(f"secret-broker: {message}", file=sys.stderr)


# Verifying ---------------------------------------------------------------------------------------


@dataclass
class Report:
    files: list[str]
    lines: int = 0
    first_seq: int | None = None
    last_seq: int | None = None
    anchor: str = ""
    problems: list[str] = field(default_factory=list)  # tampering, or damage
    notes: list[str] = field(default_factory=list)  # worth knowing; not a broken link

    @property
    def intact(self) -> bool:
        return not self.problems

    def text(self) -> str:
        if not self.files:
            return "no audit log yet"
        out = [f"{', '.join(self.files)}: {self.lines} line(s)"]
        if self.first_seq is not None:
            out[0] += f", chain seq {self.first_seq} to {self.last_seq}"
        if self.anchor:
            out.append(self.anchor)
        out += [f"broken: {p}" for p in self.problems]
        out += [f"note: {n}" for n in self.notes]
        out.append("intact" if self.intact else f"NOT intact: {len(self.problems)} problem(s)")
        return "\n".join(out)


def _link_problem(seq_before: int, hash_before: str, seq: int, prev: str) -> str | None:
    if seq == seq_before + 1 and prev == hash_before:
        return None
    if seq > seq_before + 1:
        gap = seq_before + 1 if seq == seq_before + 2 else f"{seq_before + 1} to {seq - 1}"
        return f"seq {gap} missing (lines removed)"
    if seq <= seq_before:
        return f"seq goes back from {seq_before} (a line repeated, moved or inserted)"
    return "the line before it was changed, or a line before it was inserted or removed"


def verify(log: Path, anchor: Anchor | None) -> Report:
    """Check every link of the chain, across files, and the end of the chain against the anchor.

    Holds the lock (shared), so writers wait and the anchor matches the files read.
    """
    if not log.parent.exists():
        return Report([])
    with locked(log, shared=True):
        files = history(log)
        report = Report([f.name for f in files])
        anchored: tuple[int, str] | None = None
        anchor_ok = anchor is not None
        if anchor is not None:
            try:
                anchored = anchor.read()
            except AnchorError as err:
                report.problems.append(
                    f"the anchor could not be read, so the end is unchecked: {err}"
                )
                anchor_ok = False
        hash_before: str | None = None  # of the line before, of any kind
        seq_before: int | None = None  # of the last chained line
        legacy = 0
        at_anchor: str | None = None  # hash of the line at the anchored seq
        for path in files:
            for number, line in numbered_lines(path):
                where = f"{path.name} line {number}"
                report.lines += 1
                doc = parse(line)
                if doc is None:
                    report.problems.append(f"{where}: not a JSON object (cut short, or edited)")
                elif "seq" not in doc and "prev" not in doc:
                    if seq_before is None:
                        legacy += 1
                    else:
                        report.notes.append(
                            f"{where}: no seq or prev (written by an older version of the "
                            "broker, or added by hand)"
                        )
                elif not _chained(doc):
                    report.problems.append(f"{where}: seq or prev is malformed")
                else:
                    seq, prev = doc["seq"], doc["prev"]
                    if hash_before is None:
                        if (seq, prev) != (1, EMPTY):
                            report.notes.append(
                                f"the log starts at seq {seq}, after lines that are not here "
                                "(an older file removed?)"
                            )
                    elif seq_before is None:
                        if prev != hash_before:
                            report.problems.append(
                                f"{where} (seq {seq}): the line before it was changed or removed"
                            )
                    else:
                        problem = _link_problem(seq_before, hash_before, seq, prev)
                        if problem:
                            report.problems.append(f"{where} (seq {seq}): {problem}")
                    if isinstance(doc.get("unanchored"), int):
                        report.notes.append(
                            f"{where}: the {doc['unanchored']} line(s) before it were written "
                            "without moving the anchor (a failed keychain write, or lines added "
                            "by hand)"
                        )
                    if report.first_seq is None:
                        report.first_seq = seq
                    report.last_seq = seq_before = seq
                    if anchored and seq == anchored[0]:
                        at_anchor = digest(line)
                hash_before = digest(line)
        if legacy:
            report.notes.insert(
                0, f"{legacy} line(s) from before the chain (no seq or prev) are not checked"
            )
        if anchor is None:
            report.notes.append("no anchor: lines cut off the end would not show")
        elif not anchor_ok:
            pass
        elif anchored is None:
            if report.last_seq is not None:
                report.problems.append(
                    f"{anchor.where} holds no anchor for this log: it was removed, or the log was "
                    "written with --audit-anchor none or at another path"
                )
        else:
            a_seq, a_hash = anchored
            last = report.last_seq or 0
            if at_anchor == a_hash:
                report.anchor = f"end anchored in {anchor.where} at seq {a_seq}"
                if last > a_seq:
                    report.notes.append(
                        f"the {last - a_seq} line(s) after seq {a_seq} are not covered by the "
                        "anchor (a failed keychain write, or lines added by hand)"
                    )
            elif at_anchor is None and a_seq > last:
                report.problems.append(
                    f"the log ends at seq {last}, but the anchor is at seq {a_seq}: "
                    f"{a_seq - last} line(s) cut off the end"
                )
            elif at_anchor is None:
                report.problems.append(f"the anchored line, seq {a_seq}, is not in the log")
            else:
                report.problems.append(
                    f"the line at seq {a_seq} is not the one the anchor recorded: it was changed"
                )
        return report


# Showing -----------------------------------------------------------------------------------------

AGES = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_since(text: str, now: datetime | None = None) -> datetime:
    """An age (30m, 2h, 7d) or a time (2026-12-08, 2026-12-08T09:30, with or without a zone;
    without one it is local time)."""
    text = text.strip()
    age = re.fullmatch(r"([0-9]+)([smhd])", text)
    if age:
        return (now or datetime.now(UTC)) - timedelta(seconds=int(age[1]) * AGES[age[2]])
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(
            f"--since {text!r}: give an age (30m, 2h, 7d) or a time (2026-12-08T09:30)"
        ) from None
    return when if when.tzinfo else when.astimezone()


def _time(doc: dict[str, Any]) -> datetime | None:
    try:
        when = datetime.fromisoformat(str(doc.get("time")))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


@dataclass
class Filter:
    since: datetime | None = None
    secret: str | None = None
    tool: str | None = None
    outcome: str | None = None
    caller: str | None = None

    def __call__(self, doc: dict[str, Any]) -> bool:
        if self.since is not None:
            when = _time(doc)
            if when is None or when < self.since:
                return False
        if self.secret is not None and self.secret not in (doc.get("secrets") or []):
            return False
        return all(
            wanted is None or doc.get(key) == wanted
            for key, wanted in (
                ("tool", self.tool),
                ("outcome", self.outcome),
                ("caller", self.caller),
            )
        )


def readable(doc: dict[str, Any]) -> str:
    """One line for a person: when, who, what, how it went, where, which secrets."""
    when = _time(doc)
    stamp = when.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S") + "Z" if when else "?"
    outcome = str(doc.get("outcome", "?"))
    detail = doc.get("status") if outcome == "ok" else doc.get("reason")
    where = " ".join(str(doc[k]) for k in ("method", "host") if doc.get(k))
    secrets = ",".join(str(s) for s in doc.get("secrets") or [])
    columns = [
        stamp,
        f"{doc.get('caller') or '-':<10}",
        f"{doc.get('tool', '?'):<15}",
        f"{outcome:<7}",
        f"{'-' if detail is None else str(detail):<20}",
        where or "-",
        secrets or "-",
    ]
    known = set(FIELDS) | set(CHAIN_FIELDS)
    columns += [f"{k}={json.dumps(v)}" for k, v in doc.items() if k not in known]
    return "  ".join(columns).rstrip()


def _identity(path: Path) -> tuple[int, int] | None:
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino


def lines_of(log: Path) -> Iterator[bytes]:
    for path in history(log):
        for _, line in numbered_lines(path):
            yield line


class Follower:
    """The lines written to the log after it was opened, across rotation and re-creation."""

    def __init__(self, log: Path, from_start: bool = False) -> None:
        self.log = log
        self.file: Any = None
        self.identity: tuple[int, int] | None = None
        self.buffer = b""
        self._open(from_start)

    def _open(self, from_start: bool) -> None:
        try:
            self.file = self.log.open("rb")
        except FileNotFoundError:
            self.file, self.identity = None, None
            return
        info = os.fstat(self.file.fileno())
        self.identity = (info.st_dev, info.st_ino)
        if not from_start:
            self.file.seek(0, os.SEEK_END)

    def _read(self) -> list[bytes]:
        if self.file is None:
            return []
        data = self.file.read()
        if not data:
            return []
        *complete, self.buffer = (self.buffer + data).split(b"\n")
        return [line for line in complete if line]

    def poll(self) -> list[bytes]:
        found = self._read()  # the rest of the file we have, even if it was renamed meanwhile
        try:
            info = self.log.stat()
        except FileNotFoundError:
            return found
        if self.file is None or (info.st_dev, info.st_ino) != self.identity:
            old = self.identity
            if self.file is not None:
                # Renamed: a writer may have added to it after our read and before the rename,
                # and none can after, so read it to the end now.
                found += self._read()
                self.file.close()
            self.buffer = b""
            self._open(from_start=True)  # held before the listing, so it cannot slip past
            # Rotated, perhaps more than once since the last poll: the files renamed after ours
            # were never seen, so read them whole before the new current file.
            rotated = _rotated(self.log)
            ours = [n for n, path in rotated if old is not None and _identity(path) == old]
            for number, path in rotated:
                if ours and number > ours[0] and _identity(path) != self.identity:
                    found += [line for _, line in numbered_lines(path)]
            found += self._read()
        elif info.st_size < self.file.tell():
            self.file.seek(0)
            self.buffer = b""
            found += self._read()
        return found

    def close(self) -> None:
        if self.file is not None:
            self.file.close()


def show(
    log: Path,
    match: Filter,
    emit: Callable[[str], None],
    as_json: bool = False,
    follow: bool = False,
    interval: float = 0.5,
    stop: Callable[[], bool] = lambda: False,
) -> None:
    """Print the matching lines, oldest first; with `follow`, then each new one as it comes."""

    def out(line: bytes) -> None:
        doc = parse(line)
        if doc is not None and match(doc):
            emit(line.decode("utf-8", errors="replace") if as_json else readable(doc))

    if not follow:
        for line in lines_of(log):
            out(line)
        return
    follower = Follower(log, from_start=True)  # opened first, so no line falls between
    try:
        for _, path in _rotated(log):
            if _identity(path) != follower.identity:
                for _, line in numbered_lines(path):
                    out(line)
        while True:
            for line in follower.poll():
                out(line)
            if stop():
                return
            time.sleep(interval)
    finally:
        follower.close()


def last_seen(log: Path, since: dict[str, datetime]) -> dict[str, str]:
    """For each caller name, the time of its latest line at or after `since[name]`."""
    found: dict[str, str] = {}
    for path in reversed(history(log)):
        for line in reverse_lines(path):
            doc = parse(line)
            if doc is None:
                continue
            name = doc.get("caller")
            if name in since and name not in found:
                when = _time(doc)
                if when is not None and when >= since[name]:
                    found[name] = str(doc["time"])
            if len(found) == len(since):
                return found
    return found
