"""The audit log is a hash chain, anchored outside the file: a changed, removed, inserted or
cut-off line shows in `audit verify`; several processes write one chain; rotation keeps it."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote

import pytest

from secret_broker import policy as policy_module
from secret_broker.audit import (
    EMPTY,
    AnchorError,
    Audit,
    Filter,
    KeychainAnchor,
    digest,
    history,
    parse_since,
    show,
    verify,
)
from secret_broker.broker import Broker, BrokerError
from secret_broker.redact import forms
from tests.conftest import POSIX_MODES, WINDOWS, posix_modes
from tests.test_mcp_server import broker_env, cli


class MemoryAnchor:
    where = "memory"

    def __init__(self) -> None:
        self.value: tuple[int, str] | None = None
        self.refuse_writes = 0
        self.refuse_reads = False

    def read(self) -> tuple[int, str] | None:
        if self.refuse_reads:
            raise AnchorError("the test refused the read")
        return self.value

    def write(self, seq: int, line_hash: str) -> None:
        if self.refuse_writes:
            self.refuse_writes -= 1
            raise AnchorError("the test refused the write")
        self.value = (seq, line_hash)


def write(audit: Audit, count: int, caller: str = "a", **fields) -> None:  # type: ignore[no-untyped-def]
    for _ in range(count):
        audit.record(
            "http_request",
            "ok",
            caller=caller,
            secrets=["API_TOKEN"],
            host="api.example.test",
            method="GET",
            status=200,
            **fields,
        )


def lines(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines()


def put(path: Path, rows: list[bytes]) -> None:
    path.write_bytes(b"".join(row + b"\n" for row in rows))


def forged(seq: int, prev: str) -> bytes:
    doc = {"time": "2026-12-08T00:00:00.000+00:00", "tool": "list_secrets", "outcome": "ok"}
    return json.dumps({**doc, "seq": seq, "prev": prev}).encode()


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "audit.log"


# The chain ---------------------------------------------------------------------------------------


def test_each_line_holds_its_number_and_the_hash_of_the_line_before(log) -> None:
    write(Audit(log), 3)
    rows = lines(log)
    docs = [json.loads(row) for row in rows]
    assert [d["seq"] for d in docs] == [1, 2, 3]
    assert docs[0]["prev"] == EMPTY
    assert [d["prev"] for d in docs[1:]] == [digest(rows[0]), digest(rows[1])]


def test_an_untouched_log_verifies(log) -> None:
    anchor = MemoryAnchor()
    write(Audit(log, anchor), 5)
    report = verify(log, anchor)
    assert report.intact, report.text()
    assert (report.first_seq, report.last_seq, report.lines) == (1, 5, 5)
    assert anchor.value == (5, digest(lines(log)[-1]))
    assert "anchored in memory at seq 5" in report.text()


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ("edit", "audit.log line 4 (seq 4): the line before it was changed"),
        ("remove", "audit.log line 3 (seq 4): seq 3 missing"),
        ("remove-two", "audit.log line 2 (seq 4): seq 2 to 3 missing"),
        ("insert", "audit.log line 4 (seq 3): seq goes back"),
        ("swap", "audit.log line 2 (seq 3): seq 2 missing"),
        ("not-json", "audit.log line 3: not a JSON object"),
    ],
)
def test_a_change_in_the_middle_breaks_a_link_without_the_anchor(log, change, expected) -> None:
    write(Audit(log), 5)
    rows = lines(log)
    if change == "edit":
        rows[2] = rows[2].replace(b'"status": 200', b'"status": 404')
    elif change == "remove":
        del rows[2]
    elif change == "remove-two":
        del rows[1:3]
    elif change == "insert":  # a well-formed line that links to the one before it
        rows.insert(2, forged(3, digest(rows[1])))
    elif change == "swap":
        rows[1], rows[2] = rows[2], rows[1]
    elif change == "not-json":
        rows[2] = rows[2][:-10]
    put(log, rows)
    report = verify(log, None)
    assert not report.intact
    assert report.problems[0].startswith(expected), report.problems


def test_lines_cut_off_the_end_are_found_by_the_anchor(log) -> None:
    anchor = MemoryAnchor()
    write(Audit(log, anchor), 5)
    put(log, lines(log)[:3])
    assert verify(log, None).intact  # the chain alone cannot see a cut at the end
    report = verify(log, anchor)
    assert not report.intact
    assert "ends at seq 3, but the anchor is at seq 5: 2 line(s) cut off the end" in report.text()


def test_a_rewritten_end_with_a_recomputed_chain_is_found_by_the_anchor(log) -> None:
    anchor = MemoryAnchor()
    write(Audit(log, anchor), 5)
    rows = lines(log)
    rows[-1] = forged(5, digest(rows[-2]))  # a different last line, correctly linked
    put(log, rows)
    assert verify(log, None).intact
    report = verify(log, anchor)
    assert not report.intact
    assert "seq 5 is not the one the anchor recorded" in report.text()


@pytest.mark.parametrize("change", ["cut", "rewrite", "delete"])
def test_a_line_written_after_tampering_keeps_it_visible(log, change) -> None:
    """The writer continues the chain from the anchor, not from the file, so the next call does
    not hide what was done to the end."""
    anchor = MemoryAnchor()
    audit = Audit(log, anchor)
    write(audit, 5)
    rows = lines(log)
    if change == "cut":
        put(log, rows[:3])
    elif change == "rewrite":
        put(log, [*rows[:4], forged(5, digest(rows[3]))])
    else:
        log.unlink()
    write(audit, 1)
    report = verify(log, anchor)
    assert json.loads(lines(log)[-1])["seq"] == 6
    if change == "cut":
        assert report.problems == ["audit.log line 4 (seq 6): seq 4 to 5 missing (lines removed)"]
    elif change == "rewrite":
        assert report.problems[0].startswith("audit.log line 6 (seq 6): the line before it was")
    else:  # like removing old files: the log starts late, and says so
        assert report.notes[0].startswith("the log starts at seq 6")


@posix_modes
def test_the_log_and_its_lock_are_private(log) -> None:
    log.write_text('{"time": "2026-12-01T00:00:00+00:00", "tool": "sign", "outcome": "ok"}\n')
    log.chmod(0o644)
    write(Audit(log), 1)
    for path in (log, log.with_name("audit.log.lock")):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, path
    fresh = log.with_name("fresh.log")
    write(Audit(fresh), 1)
    assert stat.S_IMODE(fresh.stat().st_mode) == 0o600


def test_lines_from_before_the_chain_are_kept_and_reported(log) -> None:
    old = [
        b'{"time": "2026-12-01T00:00:00.000+00:00", "tool": "sign", "outcome": "ok"}',
        b'{"time": "2026-12-01T00:00:01.000+00:00", "tool": "tls_info", "outcome": "ok"}',
    ]
    put(log, old)
    anchor = MemoryAnchor()
    write(Audit(log, anchor), 2)
    rows = lines(log)
    assert rows[:2] == old
    first = json.loads(rows[2])
    assert (first["seq"], first["prev"]) == (1, digest(old[-1]))
    report = verify(log, anchor)
    assert report.intact, report.text()
    assert report.notes[0] == "2 line(s) from before the chain (no seq or prev) are not checked"
    put(log, [old[0], b'{"tool": "edited"}', *rows[2:]])  # the last old line is covered
    assert not verify(log, anchor).intact


def test_a_partial_last_line_is_kept_apart_from_the_next(log) -> None:
    audit = Audit(log)
    write(audit, 2)
    with log.open("ab") as f:
        f.write(b'{"time": "2026-12-08T00:0')  # a write cut off by a crash
    write(audit, 1)
    rows = lines(log)
    assert len(rows) == 4
    assert json.loads(rows[3])["seq"] == 3
    report = verify(log, None)
    assert report.problems == ["audit.log line 3: not a JSON object (cut short, or edited)"]


# The anchor --------------------------------------------------------------------------------------


def test_an_anchor_that_fails_never_fails_a_call_but_shows(log, capsys) -> None:
    anchor = MemoryAnchor()
    audit = Audit(log, anchor)
    write(audit, 1)
    anchor.refuse_writes = 2
    write(audit, 2)
    assert capsys.readouterr().err.count("anchor could not be written") == 1  # warned once
    report = verify(log, anchor)
    assert report.intact
    assert any("the 2 line(s) after seq 1 are not covered by the anchor" in n for n in report.notes)
    write(audit, 1)  # the anchor works again: this line records the lines it missed
    last = json.loads(lines(log)[-1])
    assert (last["seq"], last["unanchored"]) == (4, 2)
    report = verify(log, anchor)
    assert report.intact
    assert "the 2 line(s) before it were written without moving the anchor" in report.text()
    anchor.refuse_reads = True
    write(audit, 1)
    assert anchor.value == (4, digest(lines(log)[-2]))  # not moved without reading it first
    assert "could not be read" in capsys.readouterr().err


def test_the_keychain_anchor_is_one_reserved_entry_per_log(tmp_path, keychain) -> None:
    first, second = tmp_path / "a" / "audit.log", tmp_path / "b" / "audit.log"
    for path in (first, second):
        path.parent.mkdir()
        write(Audit(path, KeychainAnchor("test-service", path)), 2)
    entries = sorted(user for service, user in keychain.items if service == "test-service")
    assert len(entries) == 2
    for entry in entries:
        with pytest.raises(policy_module.PolicyError, match="reserved"):
            policy_module.parse({"secrets": {entry: {"hosts": []}}})
    assert verify(first, KeychainAnchor("test-service", first)).intact
    keychain.items.clear()
    report = verify(first, KeychainAnchor("test-service", first))
    assert "holds no anchor for this log" in report.text()
    assert not report.intact


# Rotation and concurrent writers -----------------------------------------------------------------


def test_rotation_keeps_one_chain_across_files(log) -> None:
    anchor = MemoryAnchor()
    write(Audit(log, anchor, max_bytes=700), 20)
    files = history(log)
    assert len(files) >= 3
    assert [f.name for f in files[:2]] == ["audit.log.1", "audit.log.2"]
    first_of_current = json.loads(lines(log)[0])
    assert first_of_current["prev"] == digest(lines(files[-2])[-1])
    report = verify(log, anchor)
    assert report.intact, report.text()
    assert (report.first_seq, report.last_seq, report.lines) == (1, 20, 20)
    for path in files:
        assert not POSIX_MODES or stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_held_log_rotates_later_and_loses_no_line(log, monkeypatch, capsys) -> None:
    """Windows cannot rename a file another handle holds open (`audit show --follow`, a log
    shipper). That once failed the line, and so stopped the broker: now the line goes on the end
    of the file, the broker says so once, and the next line rotates it."""
    anchor = MemoryAnchor()
    audit = Audit(log, anchor, max_bytes=300)
    write(audit, 2)
    rename = os.rename

    def held(source, target):  # type: ignore[no-untyped-def]
        raise PermissionError(13, "The process cannot access the file")

    monkeypatch.setattr(os, "rename", held)
    write(audit, 3)
    assert history(log) == [log]
    monkeypatch.setattr(os, "rename", rename)
    write(audit, 1)
    assert [f.name for f in history(log)] == ["audit.log.1", "audit.log"]
    assert capsys.readouterr().err.count("could not be renamed to rotate it") == 1
    report = verify(log, anchor)
    assert report.intact, report.text()
    assert (report.first_seq, report.last_seq) == (1, 6)


def test_a_removed_file_in_the_middle_breaks_the_chain_and_an_oldest_one_is_noted(log) -> None:
    anchor = MemoryAnchor()
    write(Audit(log, anchor, max_bytes=700), 20)
    files = history(log)
    files[0].unlink()
    report = verify(log, anchor)
    assert report.intact
    assert report.notes[0].startswith("the log starts at seq ")
    files[2].unlink()  # files[1] is now the oldest; files[2] is in the middle
    report = verify(log, anchor)
    assert not report.intact
    assert "missing (lines removed)" in report.problems[0]


WRITER = """
import sys
from pathlib import Path
from secret_broker.audit import Audit, KeychainAnchor
path = Path(sys.argv[1])
audit = Audit(path, KeychainAnchor("secret-broker", path), max_bytes=int(sys.argv[3]))
for _ in range(int(sys.argv[2])):
    audit.record("sign", "ok", secrets=["HMAC_KEY"], caller=sys.argv[4])
"""


def test_several_processes_write_one_chain(tmp_path) -> None:
    log = tmp_path / "audit.log"
    env = broker_env(tmp_path)
    writers = [
        subprocess.Popen(
            [sys.executable, "-c", WRITER, str(log), "30", "4000", f"p{n}"],
            env=env,
            stderr=subprocess.PIPE,
        )
        for n in range(4)
    ]
    for writer in writers:
        _, err = writer.communicate(timeout=60)
        assert writer.returncode == 0, err
    seqs = [json.loads(row)["seq"] for path in history(log) for row in lines(path)]
    assert seqs == list(range(1, 121))
    report = verify(log, None)
    assert report.intact, report.text()
    done = cli(tmp_path, "audit", "verify")  # with the anchor the writers kept
    assert done.returncode == 0, done.stdout + done.stderr
    assert "end anchored in the keychain (service secret-broker) at seq 120" in done.stdout


# Reading it --------------------------------------------------------------------------------------


def test_show_filters_and_prints_neither_hashes_nor_bodies(log) -> None:
    audit = Audit(log)
    write(audit, 1, caller="a")
    audit.record("sign", "refused", caller="b", secrets=["HMAC_KEY"], reason="sign-not-allowed")
    audit.record("generate_secret", "ok", caller="a", secrets=["NEW_WEBHOOK_SECRET"])
    seen: list[str] = []

    def shown(**wanted) -> list[str]:  # type: ignore[no-untyped-def]
        seen.clear()
        show(log, Filter(**wanted), seen.append)
        return list(seen)

    assert len(shown()) == 3
    assert [s.split()[2] for s in shown(caller="a")] == ["a", "a"]
    assert len(shown(outcome="refused")) == 1
    assert "sign-not-allowed" in shown(outcome="refused")[0]
    assert len(shown(secret="NEW_WEBHOOK_SECRET")) == 1
    assert len(shown(tool="http_request")) == 1
    assert len(shown(since=datetime.now(UTC) - timedelta(minutes=5))) == 3
    assert shown(since=datetime.now(UTC) + timedelta(minutes=5)) == []
    row = shown(tool="http_request")[0]
    assert "GET api.example.test" in row and "API_TOKEN" in row and " 200 " in row
    assert "prev" not in row and "seq" not in row
    as_json: list[str] = []
    show(log, Filter(caller="b"), as_json.append, as_json=True)
    assert [json.loads(s)["seq"] for s in as_json] == [2]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("30m", datetime(2026, 12, 8, 11, 30, tzinfo=UTC)),
        ("2h", datetime(2026, 12, 8, 10, 0, tzinfo=UTC)),
        ("7d", datetime(2026, 12, 1, 12, 0, tzinfo=UTC)),
        ("2026-12-08T09:30+00:00", datetime(2026, 12, 8, 9, 30, tzinfo=UTC)),
        ("2026-12-08T09:30Z", datetime(2026, 12, 8, 9, 30, tzinfo=UTC)),
    ],
)
def test_since_takes_an_age_or_a_time(text, expected) -> None:
    assert parse_since(text, now=datetime(2026, 12, 8, 12, 0, tzinfo=UTC)) == expected


def test_since_without_a_zone_is_local_time_and_nonsense_is_refused() -> None:
    assert parse_since("2026-12-08T09:30").tzinfo is not None
    with pytest.raises(ValueError, match="an age"):
        parse_since("yesterday")


@pytest.mark.skipif(
    WINDOWS,
    reason="Windows cannot rename a file another handle holds open: a followed log rotates only "
    "once the follower lets it go (test_a_held_log_rotates_later_and_loses_no_line)",
)
def test_follow_prints_new_lines_across_rotation(log) -> None:
    audit = Audit(log, max_bytes=500)
    write(audit, 2)
    seen: list[str] = []
    follower = threading.Thread(
        target=show,
        args=(log, Filter(), seen.append),
        kwargs={"as_json": True, "follow": True, "interval": 0.01, "stop": lambda: len(seen) >= 14},
        daemon=True,
    )
    follower.start()
    for _ in range(12):  # several rotations, some between two polls
        write(audit, 1)
        time.sleep(0.003)
    follower.join(10)
    assert not follower.is_alive()
    assert len(history(log)) >= 3
    assert [json.loads(s)["seq"] for s in seen] == list(range(1, 15))


# The command line --------------------------------------------------------------------------------


def test_audit_commands(tmp_path) -> None:
    log = tmp_path / "audit.log"
    done = cli(tmp_path, "audit", "verify")
    assert done.returncode == 0 and "no audit log yet" in done.stdout
    subprocess.run(
        [sys.executable, "-c", WRITER, str(log), "3", "4000", "ci"],
        env=broker_env(tmp_path),
        check=True,
    )
    done = cli(tmp_path, "audit", "verify")
    assert done.returncode == 0, done.stdout
    assert done.stdout.rstrip().endswith("intact")
    shown = cli(tmp_path, "audit", "show", "--caller", "ci", "--json", "--since", "1h")
    assert [json.loads(row)["seq"] for row in shown.stdout.splitlines()] == [1, 2, 3]
    assert cli(tmp_path, "audit", "show", "--caller", "nobody").stdout == ""
    assert cli(tmp_path, "audit", "show", "--since", "soon").returncode == 2
    rows = lines(log)
    put(log, [rows[0], rows[2]])
    done = cli(tmp_path, "audit", "verify")
    assert done.returncode == 1
    assert "broken: audit.log line 2 (seq 3): seq 2 missing" in done.stdout
    assert "NOT intact" in done.stdout
    assert cli(tmp_path, "audit", "verify", "--anchor", "none").returncode == 1


def test_the_anchor_uses_the_keychain_service_of_the_policy(tmp_path) -> None:
    from secret_broker.cli import audit_for

    policy = policy_module.parse({"store": {"keychain_service": "acme-broker"}})
    anchor = audit_for(tmp_path, policy).anchor
    assert isinstance(anchor, KeychainAnchor) and anchor.service == "acme-broker"
    assert audit_for(tmp_path, None).anchor.service == "secret-broker"  # type: ignore[union-attr]
    assert audit_for(tmp_path, policy, "none").anchor is None


# What the broker writes --------------------------------------------------------------------------


def test_a_call_whose_line_cannot_be_written_says_it_went_through_and_the_next_waits(
    setup,
) -> None:
    """Was a gap (review of 2026-12-08, R10): an audit write that failed after the request was
    sent escaped as a raw OSError, and the next call went ahead with no log. Now the error says
    the call went through, and nothing more is sent until the log can be written; the lines
    kept meanwhile are written then, with their own times."""
    backend = setup.backend
    api = {"X-Api-Key": "{{secret:API_TOKEN}}"}
    setup.audit_file.mkdir()  # an audit path that cannot be written
    sent = len(backend.seen)
    with pytest.raises(BrokerError, match=r"went through \(the backend answered 200\)"):
        setup.broker.http_request("GET", backend.url("/echo"), headers=api)
    assert len(backend.seen) == sent + 1
    with pytest.raises(BrokerError, match="sends nothing until it can; 1 line"):
        setup.broker.http_request("GET", backend.url("/echo"), headers=api)
    with pytest.raises(BrokerError, match="sends nothing until it can"):
        setup.broker.sign("HMAC_KEY", "hmac-sha256", "hello")
    assert len(backend.seen) == sent + 1  # closed: nothing sent while the log is down
    setup.audit_file.rmdir()
    assert setup.broker.http_request("GET", backend.url("/echo"), headers=api)["status"] == 200
    rows = [json.loads(row) for row in lines(setup.audit_file)]
    assert [(r["tool"], r["outcome"], r.get("reason")) for r in rows] == [
        ("http_request", "ok", None),
        ("http_request", "refused", "audit-unavailable"),
        ("sign", "refused", "audit-unavailable"),
        ("http_request", "ok", None),
    ]
    assert rows[0]["time"] <= rows[1]["time"] <= rows[3]["time"]  # each line kept its own time
    assert verify(setup.audit_file, None).intact


def test_a_value_in_a_field_from_a_backend_never_reaches_the_log(
    make_broker, backend, values, monkeypatch
) -> None:
    """Defence in depth for the review of 2026-12-08, R3: with a wildcard host, a backend's
    redirect to https://<value>.evil.example.test/ made the next hop's host, lowercased, the audit
    line's `host`. Every field of a line goes through the call's redactor, like the answer.

    The broker now refuses such a redirect before resolving it (test_review_findings.py, R3); the
    check is switched off here so this test still shows the log's own redaction."""
    monkeypatch.setattr(Broker, "_check_location", staticmethod(lambda *args: None))
    port = backend.port
    setup = make_broker(
        secrets={
            "API_TOKEN": {
                "hosts": [f"api.example.test:{port}", f"*.example.test:{port}"],
                "methods": ["GET"],
                "placements": ["header:X-Api-Key"],
            }
        }
    )
    setup.broker.resolver = lambda host, p: ["127.0.0.1"]
    value = values["API_TOKEN"]
    location = f"https://{value}.evil.example.test:{port}/echo"  # as a backend would echo it
    with pytest.raises(BrokerError):  # the next hop's certificate does not name that host
        setup.broker.http_request(
            "GET",
            backend.url("/redirect?to=" + quote(location, safe="")),
            headers={"X-Api-Key": "{{secret:API_TOKEN}}"},
        )
    written = setup.audit_file.read_bytes()
    for form in forms(value):
        assert form not in written
    assert json.loads(lines(setup.audit_file)[-1])["outcome"] == "error"
