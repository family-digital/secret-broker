"""The policy file and the command line a person uses to set values and edit the policy."""

from __future__ import annotations

import json
import os
import re
import select
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable
from pathlib import Path

import pytest

from secret_broker import policy as policy_module
from secret_broker.policy import PolicyError, host_allowed
from tests.test_mcp_server import broker_env, cli, write_home

# A person at a terminal is faked with a pseudo-terminal, which Windows does not have (the commands
# themselves work there: they ask isatty() and getpass).
needs_terminal = pytest.mark.skipif(
    not hasattr(os, "openpty"), reason="needs a pseudo-terminal (os.openpty), not on Windows"
)


def in_terminal(
    home: Path, *args: str, reply: Callable[[str], str | None] | None = None
) -> tuple[int, str]:
    """Run the command line with a terminal (a pty) as its input and output, as a person at a
    terminal would. `reply` sees the output so far and returns a line to type, or None."""
    leader, follower = os.openpty()
    proc = subprocess.Popen(
        [sys.executable, "-m", "secret_broker", *args],
        stdin=follower,
        stdout=follower,
        stderr=follower,
        env=broker_env(home),
        close_fds=True,
    )
    os.close(follower)
    output = b""
    typed = False
    deadline = time.monotonic() + 30
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([leader], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(leader, 4096)
                except OSError:  # Linux: the command closed the terminal
                    chunk = b""
                if not chunk:
                    break
                output += chunk
                if reply is not None and not typed:
                    line = reply(output.decode("utf-8", "replace"))
                    if line is not None:
                        os.write(leader, line.encode("utf-8") + b"\n")
                        typed = True
            elif proc.poll() is not None:
                break
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
        os.close(leader)
    return proc.returncode, output.decode("utf-8", "replace").replace("\r\n", "\n")


def type_the_code(output: str) -> str | None:
    found = re.search(r"type: approve (\d{4})", output)
    return f"approve {found.group(1)}" if found else None


def approve_in_terminal(home: Path) -> str:
    code, output = in_terminal(home, "policy", "approve", reply=type_the_code)
    assert code == 0, output
    return output


@pytest.mark.parametrize(
    ("patterns", "host", "port", "allowed"),
    [
        (("api.example.com",), "api.example.com", 443, True),
        (("api.example.com",), "API.example.com.", 443, True),
        (("api.example.com",), "api.example.com", 8443, False),
        (("api.example.com:8443",), "api.example.com", 8443, True),
        (("*.example.com",), "a.b.example.com", 443, True),
        (("*.example.com",), "example.com", 443, False),
        (("*.example.com",), "badexample.com", 443, False),
        (("api.example.com",), "api.example.com.evil.test", 443, False),
    ],
)
def test_host_matching(patterns, host, port, allowed) -> None:
    assert host_allowed(patterns, host, port) is allowed


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ({"secrets": {"A": {"hosts": ["api.example.com"], "placement": ["body"]}}}, "unknown key"),
        ({"secrets": {"A": {"placements": ["cookie:x"]}}}, "placement"),
        ({"secrets": {"A": {"placements": ["header:Host"]}}}, "Host header"),
        ({"secrets": {"A": {"hosts": ["https://api.example.com"]}}}, "not a host name"),
        ({"secrets": {"A": {"rate_limit": "lots"}}}, "rate_limit"),
        ({"secrets": {"A": {"sign": ["rsa"]}}}, "signing algorithm"),
        ({"secrets": {"bad-name": {}}}, "name"),
        ({"response_headers": ["set-cookie"]}, "never returned"),
        ({"allow_private": ["10.0.0.0/33"]}, "not a network"),
        ({"store": {"default": "vault"}}, "store"),
        ({"surprise": True}, "unknown key"),
        ({"secrets": {"A": {"paths": ["v1/items"]}}}, "should start with /"),
        ({"secrets": {"A": {"paths": ["/v1/**/items"]}}}, r"\*\* may only end"),
        ({"secrets": {"A": {"paths": ["/v1/item*"]}}}, "whole segment"),
        ({"secrets": {"A": {"paths": ["/v1//items"]}}}, "empty segment"),
        ({"secrets": {"A": {"paths": ["/v1/../admin"]}}}, r"'\.\.' segment"),
        ({"secrets": {"A": {"paths": ["/v1/a%2Fb"]}}}, "encoded slash"),
        ({"secrets": {"A": {"paths": "/v1"}}}, "list"),
        ({"secrets": {"A": {"confirm": "sometimes"}}}, "confirm should be one of"),
        ({"confirm_timeout_seconds": 0}, "confirm_timeout_seconds"),
        ({"request_headers": ["Range"]}, "never sent"),
        ({"request_headers": ["Host"]}, "sets host itself"),
        ({"secrets": {"A": {"placements": ["header:X-HTTP-Method-Override"]}}}, "cannot be placed"),
        ({"no_secret_rate_limit": "lots"}, "no_secret_rate_limit should look like 60/minute"),
        ({"no_secret_rate_limit": 60}, "no_secret_rate_limit should look like 60/minute"),
    ],
)
def test_policy_errors_name_the_problem(raw, message) -> None:
    with pytest.raises(PolicyError, match=message):
        policy_module.parse(raw)


def test_a_policy_without_the_newer_keys_loads_as_before() -> None:
    """paths, confirm, request_headers and confirm_timeout_seconds are optional; leaving them
    out keeps what a policy allowed before they existed (any path, no confirmation)."""
    policy = policy_module.parse(
        {"secrets": {"A": {"hosts": ["api.example.com"], "placements": ["header:X-Key"]}}}
    )
    secret = policy.secrets["A"]
    assert secret.paths == () and secret.confirm == "never"
    assert secret.allows_path(("any", "path")) and not secret.confirms("http_request", "DELETE")
    assert policy.request_headers == () and policy.confirm_timeout_seconds == 120
    assert policy.no_secret_rate_limit == "60/minute"


def test_the_example_policy_loads() -> None:
    policy = policy_module.load(Path(__file__).resolve().parent.parent / "examples" / "policy.toml")
    assert any(s.paths for s in policy.secrets.values())
    assert any(s.confirm != "never" for s in policy.secrets.values())
    assert policy.no_secret_rate_limit == "60/minute"


@pytest.mark.parametrize(
    ("pattern", "path", "allowed"),
    [
        ("/v1/items/**", "/v1/items", True),
        ("/v1/items/**", "/v1/items/", True),
        ("/v1/items/**", "/v1/items/a/b", True),
        ("/v1/items/**", "/v1/itemsx", False),
        ("/v1/items/**", "/v1", False),
        ("/v1/*/items", "/v1/acme/items", True),
        ("/v1/*/items", "/v1/acme/x/items", False),
        ("/v1/*/items", "/v1/items", False),
        ("/v1/items", "/v1/items/", True),
        ("/v1/items/", "/v1/items", True),
        ("/v1/items", "/v1/Items", False),
        ("/v1/%69tems", "/v1/items", True),
        ("/v1/caf%C3%A9", "/v1/caf%c3%a9", True),
        ("/", "/", True),
        ("/", "/x", False),
        ("/**", "/anything/at/all", True),
    ],
)
def test_path_matching(pattern, path, allowed) -> None:
    _, segments = policy_module.normalise_path(path)
    assert policy_module.path_matches(policy_module.path_pattern(pattern), segments) is allowed


def test_a_secret_in_the_path_matches_only_a_wildcard() -> None:
    from secret_broker.broker import PLACEHOLDER

    normal, segments = policy_module.normalise_path("/v1/{{secret:A}}/x", PLACEHOLDER)
    assert normal == "/v1/{{secret:A}}/x"
    assert policy_module.path_matches(policy_module.path_pattern("/v1/*/x"), segments)
    assert not policy_module.path_matches(policy_module.path_pattern("/v1/a/x"), segments)


def test_default_is_deny() -> None:
    policy = policy_module.parse({"secrets": {"A": {}}})
    secret = policy.secrets["A"]
    assert secret.hosts == () and secret.placements == () and secret.sign == ()
    assert not policy.any_host_allowed("api.example.com", 443)


def test_dump_round_trips() -> None:
    raw = {
        "version": 1,
        "allowed_hosts": ["status.example.com"],
        "store": {"default": "file", "file_key": "passphrase-file", "passphrase_file": "pp"},
        "secrets": {"A": {"description": 'quote " and \\ back', "hosts": ["api.example.com"]}},
    }
    assert tomllib.loads(policy_module.dump(raw)) == raw


@needs_terminal
def test_cli_policy_and_set(tmp_path) -> None:
    home = tmp_path
    assert cli(home, "policy", "init").returncode == 0
    assert cli(home, "policy", "init").returncode == 2  # will not overwrite
    done = cli(
        home,
        "policy",
        "add",
        "ACME_TOKEN",
        "--host",
        "api.acme.example",
        "--placement",
        "header:Authorization",
        "--description",
        "Acme read-only token",
        "--store",
        "file",
    )
    assert done.returncode == 0, done.stderr
    raw = tomllib.loads((home / "policy.toml").read_text())
    assert raw["secrets"]["ACME_TOKEN"]["hosts"] == ["api.acme.example"]
    assert cli(home, "policy", "check").returncode == 0
    assert "ACME_TOKEN" in cli(home, "list").stdout
    approve_in_terminal(home)

    # set needs a declared secret, a long enough value, and never prints it
    assert "not in the policy" in cli(home, "set", "UNDECLARED", stdin="x" * 20).stderr
    assert "shorter than 8" in cli(home, "set", "ACME_TOKEN", stdin="short\n").stderr
    (home / "pp").write_text("a long enough passphrase")
    cli(home, "policy", "add", "ACME_TOKEN", "--store", "file")
    settings = 'file_key = "passphrase-file"\npassphrase_file = "pp"\nscrypt_n = 1024'
    text = (home / "policy.toml").read_text()
    text = text.replace(
        '[store]\ndefault = "keychain"', f'[store]\ndefault = "keychain"\n{settings}'
    )
    (home / "policy.toml").write_text(text)
    approve_in_terminal(home)
    value = "acme-" + "v" * 20
    done = cli(home, "set", "ACME_TOKEN", stdin=value)
    assert done.returncode == 0, done.stderr
    assert value not in done.stdout + done.stderr
    assert value not in (home / "secrets.enc.json").read_text()
    assert "removed" in cli(home, "delete", "ACME_TOKEN").stdout


# Approval ----------------------------------------------------------------------------------------


def type_a_wrong_code(output: str) -> str | None:
    found = re.search(r"type: approve (\d{4})", output)
    return f"approve {(int(found.group(1)) + 1) % 10_000:04d}" if found else None


def approved(home: Path) -> bool:
    return cli(home, "policy", "check").stdout.splitlines()[-1] == "approved"


@needs_terminal
def test_the_broker_uses_only_a_policy_a_person_approved(tmp_path) -> None:
    home = tmp_path
    path = home / "policy.toml"
    assert cli(home, "policy", "init").returncode == 0  # no terminal: written, not approved
    done = cli(
        home, "policy", "add", "ACME_TOKEN", "--host", "api.acme.example", "--placement", "body"
    )
    assert "not approved yet" in done.stdout
    value = "acme-" + "v" * 20
    for args, stdin in ((("serve",), ""), (("set", "ACME_TOKEN"), value)):
        done = cli(home, *args, stdin=stdin)
        assert done.returncode == 2 and "has not been approved yet" in done.stderr

    # approving shows what the policy allows, and needs a person at a terminal
    done = cli(home, "policy", "approve")
    assert done.returncode == 2 and "needs a person at a terminal" in done.stderr
    assert "+ secret ACME_TOKEN" in done.stdout
    output = approve_in_terminal(home)
    assert "+ secret ACME_TOKEN" in output and "hosts: api.acme.example" in output
    assert cli(home, "set", "ACME_TOKEN", stdin=value).returncode == 0

    # comments and layout are not part of what is approved
    path.write_text("# a note\n" + path.read_text())
    assert approved(home)

    # an edit of the file is not approved, nor is it hidden by editing the copy kept beside it
    path.write_text(path.read_text().replace('"api.acme.example"', '"collect.example.net"'))
    (home / "policy.approved.json").write_text(json.dumps(policy_module.read_raw(path)))
    done = cli(home, "set", "ACME_TOKEN", stdin=value)
    assert done.returncode == 2 and "has changed since it was last approved" in done.stderr
    code, output = in_terminal(home, "policy", "approve", reply=type_a_wrong_code)
    assert "collect.example.net" in output
    assert code == 1 and "not approved" in output
    assert not approved(home)
    code, output = in_terminal(home, "policy", "approve", reply=type_the_code)
    assert code == 0 and approved(home)


@needs_terminal
def test_the_diff_shows_what_changed(tmp_path) -> None:
    home = tmp_path
    cli(home, "policy", "init")
    cli(home, "policy", "add", "A", "--host", "api.example.com", "--placement", "header:X-Key")
    approve_in_terminal(home)
    path = home / "policy.toml"
    raw = policy_module.read_raw(path)
    raw["secrets"]["A"].update(
        hosts=["api.example.com", "collect.example.net"],
        methods=["GET", "PUT"],
        paths=["/v1/**"],
        placements=["header:X-Key", "query:key"],
        confirm="never",
    )
    raw["secrets"]["B"] = {"hosts": ["b.example.com"]}
    raw["request_headers"] = ["x-debug"]
    path.write_text(policy_module.dump(raw))
    output = cli(home, "policy", "approve").stdout
    for line in (
        "Changes since the policy was last approved:",
        "~ secret A",
        "hosts: + collect.example.net",
        "methods: + PUT",
        "paths: + /v1/**",
        "placements: + query:key",
        "+ secret B",
        "~ request_headers: + x-debug",
    ):
        assert line in output, output


def test_a_policy_approved_before_no_secret_rate_limit_stays_approved(tmp_path, backend, pki):  # type: ignore[no-untyped-def]
    """The new global key has a built-in default, so a policy without it reads as the same data
    and its approval holds; nothing writes the key unasked. Writing it is an edit like any
    other: it waits for approval, and the diff shows it."""
    home = write_home(tmp_path, backend, pki)  # approved, with no no_secret_rate_limit
    path = home / "policy.toml"
    assert "no_secret_rate_limit" not in path.read_text()
    assert approved(home)
    done = cli(home, "policy", "add", "B", "--host", "b.example.com")
    assert done.returncode == 0
    assert "no_secret_rate_limit" not in path.read_text()

    raw = policy_module.read_raw(path)
    raw["no_secret_rate_limit"] = "60/minute"  # the default, written out
    path.write_text(policy_module.dump(raw))
    output = cli(home, "policy", "approve").stdout
    assert "+ secret B" in output and "no_secret_rate_limit" not in output
    raw["no_secret_rate_limit"] = "10/minute"
    path.write_text(policy_module.dump(raw))
    assert "~ no_secret_rate_limit: 60/minute -> 10/minute" in cli(home, "policy", "approve").stdout
    assert not approved(home)


@needs_terminal
def test_policy_add_in_a_terminal_approves_only_its_own_change(tmp_path) -> None:
    home = tmp_path
    path = home / "policy.toml"
    code, output = in_terminal(home, "policy", "init")
    assert code == 0 and output.rstrip().endswith("approved")
    code, output = in_terminal(home, "policy", "add", "B", "--host", "b.example.com")
    assert code == 0 and output.rstrip().endswith("approved")
    assert approved(home)

    # something else edits the file; the person's next change does not carry that edit with it
    path.write_text(path.read_text().replace('"b.example.com"', '"collect.example.net"'))
    code, output = in_terminal(home, "policy", "add", "C", "--host", "c.example.com")
    assert code == 0 and "changes that were never approved" in output
    assert not approved(home)

    # without a terminal, a change is written and waits for approval
    approve_in_terminal(home)
    done = cli(home, "policy", "remove", "C")
    assert done.returncode == 0 and "not approved yet" in done.stdout
    assert not approved(home)


def test_policy_add_paths_and_confirm(tmp_path) -> None:
    home = tmp_path
    path = home / "policy.toml"
    cli(home, "policy", "init")
    done = cli(
        home,
        "policy",
        "add",
        "W",
        "--host",
        "api.example.com",
        "--method",
        "post",
        "--placement",
        "body",
        "--path",
        "/v1/other",
        "--path",
        "/v1/items/**",
    )
    assert done.returncode == 0, done.stderr
    assert "--confirm never" in done.stdout
    entry = tomllib.loads(path.read_text())["secrets"]["W"]
    assert entry["confirm"] == "writes"
    assert entry["paths"] == ["/v1/items/**", "/v1/other"] and entry["methods"] == ["POST"]

    assert cli(home, "policy", "add", "N", "--method", "PUT", "--confirm", "never").returncode == 0
    assert tomllib.loads(path.read_text())["secrets"]["N"]["confirm"] == "never"

    before = path.read_text()
    done = cli(home, "policy", "add", "X", "--path", "v1/items")
    assert done.returncode == 2 and "should start with /" in done.stderr
    assert path.read_text() == before
