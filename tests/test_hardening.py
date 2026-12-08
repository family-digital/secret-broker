"""Process hardening at start: core dumps off, and debuggers refused where the OS allows it.

The broker's own process is checked from outside, as another process of the same account would
see it: on Linux through /proc, on macOS by trying to attach. Each test also checks an ordinary
process the same way, so it fails if the hardening is missing rather than passing by accident.
"""

from __future__ import annotations

import json
import os
import re
import select
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from secret_broker import cli, hardening
from tests.test_mcp_server import approve, broker_env

posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX resource limits")
linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc")
macos = pytest.mark.skipif(sys.platform != "darwin", reason="macOS ptrace")

INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "hardening-test", "version": "0"},
    },
}
SLEEPER = [sys.executable, "-c", "import time; time.sleep(60)"]


@contextmanager
def started(argv: list[str], env: dict[str, str] | None = None) -> Iterator[subprocess.Popen]:
    process = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        yield process
    finally:
        process.kill()
        process.wait(10)
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream:
                stream.close()


@contextmanager
def serving(home: Path) -> Iterator[subprocess.Popen]:
    """`secret-broker serve` over stdio, after it has answered MCP's initialize (so it is past
    its start-up)."""
    with started([sys.executable, "-m", "secret_broker", "serve"], broker_env(home)) as server:
        assert server.stdin and server.stdout
        server.stdin.write(json.dumps(INITIALIZE).encode() + b"\n")
        server.stdin.flush()
        ready, _, _ = select.select([server.stdout], [], [], 30)
        line = server.stdout.readline() if ready else b""
        assert b'"result"' in line, line
        yield server


def minimal_home(tmp_path: Path) -> Path:
    """A broker directory `serve` starts from: an approved policy, kept with the file store."""
    (tmp_path / "passphrase").write_text("a passphrase made for this test only")
    (tmp_path / "policy.toml").write_text(
        'version = 1\n\n[store]\ndefault = "file"\nfile_key = "passphrase-file"\n'
        'passphrase_file = "passphrase"\nscrypt_n = 1024\n'
    )
    approve(tmp_path)
    return tmp_path


# Core dumps --------------------------------------------------------------------------------------


@posix
def test_apply_turns_core_dumps_off_for_good() -> None:
    """The soft and the hard limit are 0, so the process cannot raise them again."""
    code = (
        "import json, resource\n"
        "from secret_broker import hardening\n"
        "hardening.apply()\n"
        "after = resource.getrlimit(resource.RLIMIT_CORE)\n"
        "try:\n"
        "    resource.setrlimit(resource.RLIMIT_CORE, (1 << 20, 1 << 20))\n"
        "    raised = True\n"
        "except (ValueError, OSError):\n"
        "    raised = False\n"
        "print(json.dumps({'after': after, 'raised': raised}))\n"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout)
    assert seen["after"] == [0, 0]
    if os.geteuid() != 0:  # root may raise a hard limit; no other account may
        assert seen["raised"] is False


@linux
def test_serve_turns_core_dumps_off(tmp_path) -> None:
    """Was a gap: the broker kept the core limits it was started with."""
    with started(SLEEPER) as ordinary:
        ordinary_limits = Path(f"/proc/{ordinary.pid}/limits").read_text()
    with serving(minimal_home(tmp_path)) as server:
        limits = Path(f"/proc/{server.pid}/limits").read_text()
    core = re.compile(r"^Max core file size\s+0\s+0\s", re.MULTILINE)
    assert core.search(limits), limits
    assert not core.search(ordinary_limits), "the test needs a hard core limit above 0"


# Debuggers and /proc -----------------------------------------------------------------------------


@linux
def test_serve_hides_its_memory_and_environment_from_its_own_account(tmp_path) -> None:
    """Was a gap: any process of the broker's account could read /proc/<pid>/environ of the
    broker, and /proc/<pid>/mem where ptrace is allowed. Not dumpable, the broker's /proc entries
    belong to root."""
    with started(SLEEPER) as ordinary:
        Path(f"/proc/{ordinary.pid}/environ").read_bytes()  # an ordinary process: readable
    with serving(minimal_home(tmp_path)) as server:
        for name in ("environ", "mem"):
            with pytest.raises(PermissionError), open(f"/proc/{server.pid}/{name}", "rb") as f:
                f.read(1)
        assert Path(f"/proc/{server.pid}/status").stat().st_uid == 0


ATTACKER = """
import ctypes, os, signal, sys
# ptrace on a process that called PT_DENY_ATTACH sends the attacker SIGSEGV
signal.signal(signal.SIGSEGV, lambda *_: os._exit(3))
libc = ctypes.CDLL("libSystem.B.dylib", use_errno=True)
libc.ptrace.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
PT_DETACH, PT_ATTACHEXC = 11, 14
if libc.ptrace(PT_ATTACHEXC, int(sys.argv[1]), None, 0) == 0:
    libc.ptrace(PT_DETACH, int(sys.argv[1]), None, 0)
    os._exit(0)
import time; time.sleep(0.5)  # let a pending SIGSEGV arrive
os._exit(1)
"""
REFUSED = 3


def attach(pid: int) -> int:
    """Try to attach to pid as a process of this account would; REFUSED if the target denied."""
    return subprocess.run([sys.executable, "-c", ATTACKER, str(pid)], timeout=30).returncode


@macos
def test_serve_refuses_a_debugger(tmp_path) -> None:
    """Was a gap: nothing stopped a debugger of the broker's account from attaching to it."""
    with started(SLEEPER) as ordinary:
        assert attach(ordinary.pid) != REFUSED
    with serving(minimal_home(tmp_path)) as server:
        assert attach(server.pid) == REFUSED


# Order and failure -------------------------------------------------------------------------------


class Hardened(Exception):
    pass


@pytest.mark.parametrize("command", [["serve"], ["set", "API_TOKEN"]])
def test_commands_that_hold_a_value_harden_first(tmp_path, monkeypatch, command) -> None:
    """Hardening comes before the policy is read (and so before any value is)."""

    def apply() -> list[hardening.Step]:
        raise Hardened

    monkeypatch.setattr(hardening, "apply", apply)
    with pytest.raises(Hardened):  # an empty home: without hardening first, a PolicyError
        cli.main(["--home", str(tmp_path), *command])


@pytest.mark.parametrize("command", [["list"], ["policy", "path"], ["doctor"]])
def test_commands_without_values_do_not_harden(tmp_path, monkeypatch, command) -> None:
    def apply() -> list[hardening.Step]:
        raise Hardened

    monkeypatch.setattr(hardening, "apply", apply)
    try:
        cli.main(["--home", str(tmp_path), *command])
    except Hardened:
        pytest.fail(f"{command} hardened the process")


def test_a_failed_step_stops_the_command(tmp_path, monkeypatch, capsys) -> None:
    """Fail closed: a step this platform has but that fails stops `serve`."""

    def broken() -> hardening.Step:
        raise hardening.HardeningError("could not turn off core dumps (test)")

    monkeypatch.setattr(hardening, "no_core_dumps", broken)
    with pytest.raises(SystemExit) as stopped:
        cli.main(["--home", str(minimal_home(tmp_path)), "serve"])
    assert stopped.value.code == 2
    assert "refusing to start" in capsys.readouterr().err


def test_a_step_the_platform_lacks_is_skipped_with_a_warning(monkeypatch, capsys) -> None:
    monkeypatch.setattr(hardening, "no_core_dumps", lambda: hardening.Step("core dumps", True, ""))
    monkeypatch.setattr(hardening.sys, "platform", "plan9")
    hardening.apply_or_exit()
    assert "warning: debuggers" in capsys.readouterr().err
    assert len(hardening.planned()) == 2
