"""Approve the broker's policy the way docs/separated-mode.md tells a person to, for the
separated-mode CI job (run.sh). Not a pytest module.

    python3 approve.py

Runs `sudo -u secret-broker /opt/secret-broker/launch policy approve` in a pseudo-terminal and
types the code it asks for. CI has no person, so this program plays one: exactly what the threat
model says any program can do on the account that approves (a terminal can be faked).
"""

from __future__ import annotations

import os
import pty
import re
import signal
import sys

COMMAND = ["sudo", "-u", "secret-broker", "/opt/secret-broker/launch", "policy", "approve"]


def main() -> None:
    signal.alarm(60)
    pid, terminal = pty.fork()
    if pid == 0:
        os.execv("/usr/bin/sudo", COMMAND)  # noqa: S606 (a fixed command, no shell wanted)
    seen = b""
    answered = False
    while True:
        try:
            chunk = os.read(terminal, 4096)
        except OSError:  # the command closed its terminal
            break
        if not chunk:
            break
        seen += chunk
        asked = re.search(rb"type: (approve [0-9]{4})", seen)
        if asked and not answered:
            os.write(terminal, asked[1] + b"\n")
            answered = True
    _, status = os.waitpid(pid, 0)
    sys.stdout.write(seen.decode(errors="replace"))
    code = os.waitstatus_to_exitcode(status)
    if not answered or code != 0:
        raise SystemExit(f"not approved (exit {code})")


if __name__ == "__main__":
    main()
