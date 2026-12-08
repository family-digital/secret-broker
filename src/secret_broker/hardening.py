"""Process hardening, applied first by every command that holds a value (`serve` and `set`).

- Core dumps off: RLIMIT_CORE set to 0, the soft and the hard limit, so no core file is written
  and no process of the account can raise the limit again (raising a hard limit needs privilege).
- Linux: prctl(PR_SET_DUMPABLE, 0). Other processes of the same account can no longer attach a
  debugger (ptrace) or read the process's memory or environment under /proc; root still can.
- macOS: ptrace(PT_DENY_ATTACH). A debugger that tries to attach gets SIGSEGV instead. A process
  with debugger rights can still read memory through task_for_pid; root still can.

None of this stops a program of the broker's own account from reading the store directly: see
the threat model's first section. It narrows the ways to the values in the broker's memory.

A step this platform does not have is skipped and reported. A step it has that fails stops the
command: the broker does not start half-hardened (DECISIONS.md, 2026-12-08).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
from dataclasses import dataclass

PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4
PT_DENY_ATTACH = 31


class HardeningError(RuntimeError):
    """A hardening step this platform supports failed. The command must not go on."""


@dataclass(frozen=True)
class Step:
    name: str
    done: bool
    detail: str


def _errno_text() -> str:
    err = ctypes.get_errno()
    return os.strerror(err) if err else "unknown error"


def no_core_dumps() -> Step:
    try:
        import resource
    except ImportError:
        return Step("core dumps", False, f"no resource limits on {sys.platform}")
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (OSError, ValueError) as err:
        raise HardeningError(f"could not turn off core dumps ({err})") from None
    if resource.getrlimit(resource.RLIMIT_CORE) != (0, 0):
        raise HardeningError("could not turn off core dumps (the limit did not change)")
    return Step("core dumps", True, "off (RLIMIT_CORE 0, soft and hard)")


def _libc() -> ctypes.CDLL:
    name = ctypes.util.find_library("c") if sys.platform != "darwin" else "libSystem.B.dylib"
    return ctypes.CDLL(name, use_errno=True)


def not_dumpable() -> Step:
    """Linux: no debugger and no /proc reads from other processes of this account."""
    try:
        prctl = _libc().prctl
    except (OSError, AttributeError) as err:
        raise HardeningError(f"could not find prctl ({err})") from None
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    prctl.restype = ctypes.c_int
    if prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise HardeningError(f"prctl(PR_SET_DUMPABLE, 0) failed ({_errno_text()})")
    if prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise HardeningError("prctl(PR_SET_DUMPABLE, 0) did not take effect")
    return Step("debuggers", True, "refused (PR_SET_DUMPABLE 0)")


def deny_attach() -> Step:
    """macOS: a debugger that tries to attach gets SIGSEGV."""
    try:
        ptrace = _libc().ptrace
    except (OSError, AttributeError) as err:
        raise HardeningError(f"could not find ptrace ({err})") from None
    ptrace.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    ptrace.restype = ctypes.c_int
    if ptrace(PT_DENY_ATTACH, 0, None, 0) != 0:
        raise HardeningError(f"ptrace(PT_DENY_ATTACH) failed ({_errno_text()})")
    return Step("debuggers", True, "refused (PT_DENY_ATTACH)")


def apply() -> list[Step]:
    """Harden this process. Raises HardeningError if a step this platform has fails."""
    steps = [no_core_dumps()]
    if sys.platform.startswith("linux"):
        steps.append(not_dumpable())
    elif sys.platform == "darwin":
        steps.append(deny_attach())
    else:
        steps.append(Step("debuggers", False, f"no way to refuse a debugger on {sys.platform}"))
    return steps


def planned() -> list[str]:
    """What apply() does on this platform, in words (for `doctor`); changes nothing."""
    core = "core dumps off (RLIMIT_CORE 0)"
    try:
        import resource  # noqa: F401
    except ImportError:
        core = f"core dumps: no resource limits on {sys.platform}"
    if sys.platform.startswith("linux"):
        debug = "debuggers from this account refused (PR_SET_DUMPABLE 0)"
    elif sys.platform == "darwin":
        debug = "debuggers refused (PT_DENY_ATTACH)"
    else:
        debug = f"debuggers: no way to refuse one on {sys.platform}"
    return [core, debug]


def apply_or_exit() -> None:
    """For the command line: harden, report what was skipped, stop on a failure."""
    try:
        steps = apply()
    except HardeningError as err:
        print(f"secret-broker: refusing to start: {err}", file=sys.stderr)
        raise SystemExit(2) from None
    for step in steps:
        if not step.done:
            print(f"secret-broker: warning: {step.name}: {step.detail}", file=sys.stderr)
