"""The policy file and the command line a person uses to set values and edit the policy."""

from __future__ import annotations

import tomllib

import pytest

from secret_broker import policy as policy_module
from secret_broker.policy import PolicyError, host_allowed
from tests.test_mcp_server import cli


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
    ],
)
def test_policy_errors_name_the_problem(raw, message) -> None:
    with pytest.raises(PolicyError, match=message):
        policy_module.parse(raw)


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

    # set needs a declared secret, a long enough value, and never prints it
    assert cli(home, "set", "UNDECLARED", stdin="x" * 20).returncode == 2
    assert "shorter than 8" in cli(home, "set", "ACME_TOKEN", stdin="short\n").stderr
    (home / "pp").write_text("a long enough passphrase")
    cli(home, "policy", "add", "ACME_TOKEN", "--store", "file")
    settings = 'file_key = "passphrase-file"\npassphrase_file = "pp"\nscrypt_n = 1024'
    text = (home / "policy.toml").read_text()
    text = text.replace(
        '[store]\ndefault = "keychain"', f'[store]\ndefault = "keychain"\n{settings}'
    )
    (home / "policy.toml").write_text(text)
    value = "acme-" + "v" * 20
    done = cli(home, "set", "ACME_TOKEN", stdin=value)
    assert done.returncode == 0, done.stderr
    assert value not in done.stdout + done.stderr
    assert value not in (home / "secrets.enc.json").read_text()
    assert "removed" in cli(home, "delete", "ACME_TOKEN").stdout
