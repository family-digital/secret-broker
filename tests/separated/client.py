"""The agent's side of the separated-mode CI job (run.sh): reach the broker through MCP only.

    python client.py stdio              through `sudo -n -u secret-broker /opt/secret-broker/launch
                                        serve --audit-anchor none`, the one command the sudoers
                                        rule allows
    python client.py http TOKEN_FILE    over HTTP on loopback, with the bearer token

Exits 0 when a call the policy allows works and comes back with the value redacted, a call it does
not allow is refused, and this account can neither read nor attach to the broker's process.
Not a pytest module.
"""

from __future__ import annotations

import ctypes
import json
import os
import pwd
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import anyio
import httpx2
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

BROKER_USER = "secret-broker"
LAUNCH = "/opt/secret-broker/launch"
BACKEND = "https://localhost:8443/echo"
MCP_URL = "http://127.0.0.1:8765/mcp"


async def calls(client: Any) -> None:
    tools = await client.list_tools()
    assert {"http_request", "list_secrets"} <= {t.name for t in tools.tools}
    allowed = await client.call_tool(
        "http_request",
        {"method": "GET", "url": BACKEND, "headers": {"X-Api-Key": "{{secret:CI_TOKEN}}"}},
    )
    assert not allowed.is_error, allowed.content
    assert allowed.structured_content["status"] == 200
    assert json.loads(allowed.structured_content["body"]) == {"echo": "[REDACTED:CI_TOKEN]"}
    refused = await client.call_tool(  # the policy allows the header only, not a query value
        "http_request", {"method": "GET", "url": BACKEND + "?k={{secret:CI_TOKEN}}"}
    )
    assert refused.is_error
    print("an allowed call: 200, the value redacted; a call the policy does not allow: refused")


def broker_pids() -> list[int]:
    """The broker's processes, found through /proc/<pid>/status (readable by everyone)."""
    uid = pwd.getpwnam(BROKER_USER).pw_uid
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            status = (entry / "status").read_text()
            command = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        real_uid = next(int(line.split()[1]) for line in status.splitlines() if line[:4] == "Uid:")
        if real_uid == uid and b"secret_broker" in command:
            found.append(int(entry.name))
    return found


def cannot_reach(pid: int) -> None:
    """This account cannot read the broker's memory or environment, attach to it or signal it."""
    for name in ("environ", "mem"):
        try:
            with open(f"/proc/{pid}/{name}", "rb") as f:
                f.read(1)
        except PermissionError:
            continue
        raise AssertionError(f"read /proc/{pid}/{name}")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long
    if libc.ptrace(16, pid, None, None) == 0:  # PTRACE_ATTACH
        raise AssertionError(f"attached to {pid}")
    try:
        os.kill(pid, 0)
    except PermissionError:
        pass
    else:
        raise AssertionError(f"could signal {pid}")
    print(f"broker process {pid}: environ, mem, ptrace and signals refused to this account")


async def over_stdio() -> None:
    params = StdioServerParameters(
        command="/usr/bin/sudo",
        args=["-n", "-u", BROKER_USER, LAUNCH, "serve", "--audit-anchor", "none"],
    )
    async with Client(stdio_client(params)) as client:
        await calls(client)
        pids = broker_pids()
        assert pids, "no broker process found"
        for pid in pids:
            cannot_reach(pid)


async def over_http(token: str) -> None:
    request = urllib.request.Request(MCP_URL, method="POST", data=b"{}")
    try:
        urllib.request.urlopen(request, timeout=10)
    except urllib.error.HTTPError as err:
        assert err.code == 401, err.code
    else:
        raise AssertionError("served a request without the token")
    headers = {"Authorization": f"Bearer {token}"}
    async with (
        httpx2.AsyncClient(headers=headers) as http,
        Client(streamable_http_client(MCP_URL, http_client=http)) as client,
    ):
        await calls(client)
    for pid in broker_pids():
        cannot_reach(pid)


def main() -> None:
    if sys.argv[1] == "stdio":
        anyio.run(over_stdio)
    else:
        anyio.run(over_http, Path(sys.argv[2]).read_text().strip())


if __name__ == "__main__":
    main()
