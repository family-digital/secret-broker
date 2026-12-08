"""`secret-broker doctor`: what an agent on this OS account could do, and never a value.

Another account is stood for by an `Account` with another uid and its own answer to "may it
read or write this?", since tests cannot create users. The CI job "secret-broker separated mode"
runs doctor as a real second account.
"""

from __future__ import annotations

import os
import secrets
import stat
import sys
from pathlib import Path

import pytest

from secret_broker import audit as audit_module
from secret_broker import doctor
from secret_broker import policy as policy_module
from secret_broker.doctor import Account
from secret_broker.redact import forms
from tests.test_mcp_server import approve, cli, write_home

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix owners and modes")
not_root = pytest.mark.skipif(
    sys.platform != "win32" and os.geteuid() == 0, reason="root opens every folder"
)
OTHER_UID = os.geteuid() + 4242 if sys.platform != "win32" else 0


def nothing(path: Path, mode: int, **_: object) -> bool:
    """An account that may neither read nor write anything here."""
    return False


def file_home(tmp_path: Path, backend, pki) -> tuple[Path, str]:  # type: ignore[no-untyped-def]
    """A same-account home with a file store, a passphrase file and one stored value."""
    home = tmp_path / "home"
    home.mkdir()
    write_home(home, backend, pki)
    value = "tok_" + secrets.token_urlsafe(24)
    assert cli(home, "set", "API_TOKEN", stdin=value + "\n").returncode == 0
    assert cli(home, "token", "new", "--name", "t", "--all-secrets").returncode == 0
    (home / "audit.log").touch(mode=0o600)  # as after a first tool call
    return home, value


def store_home(tmp_path: Path, store: dict[str, object]) -> Path:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    raw = {"store": store, "secrets": {"A_TOKEN": {"hosts": ["api.example.com"]}}}
    (home / "policy.toml").write_text(policy_module.dump(raw))
    os.chmod(home / "policy.toml", 0o600)
    return home


# The same account ------------------------------------------------------------------------------


def test_same_account_says_what_an_agent_could_do_and_never_a_value(tmp_path, backend, pki):
    home, value = file_home(tmp_path, backend, pki)
    passphrase = (home / "passphrase").read_text()

    done = cli(home, "doctor")
    strict = cli(home, "doctor", "--strict")

    assert done.returncode == 0, done.stderr
    assert strict.returncode == 1
    report = doctor.check(home)
    assert report.setup == doctor.SAME
    assert {"values", "commands", "policy", "token", "audit", "code"} <= set(report.codes)
    assert report.codes[0] == "values"  # the worst first
    blob = (done.stdout + done.stderr + strict.stdout).encode()
    for secret in (value, passphrase):
        for form in forms(secret):
            assert form not in blob


def test_whether_the_policy_is_approved_and_who_could_approve_it(tmp_path):
    """On the same account an agent can approve a policy too (a terminal can be faked); doctor
    says so, and reads the approval record when it is in the keychain (a hash, not a value)."""
    home = store_home(tmp_path, {"default": "keychain", "keychain_service": "sb-test-service"})
    report = doctor.check(home)
    assert "approve" in report.codes
    assert any("not approved" in n for n in report.notes)
    approve(home)  # in this process the keychain is the tests' keyring in memory
    assert any("The policy is approved" in n for n in doctor.check(home).notes)


def test_a_policy_in_the_file_store_keeps_its_approval_sealed(tmp_path, backend, pki):
    home, _ = file_home(tmp_path, backend, pki)
    assert any("sealed in the encrypted file" in n for n in doctor.check(home).notes)


def test_confirmations_an_agent_could_answer(tmp_path):
    """Claude Code's Elicitation hooks, in settings an agent on the same account can write, can
    answer the dialog a confirmation shows."""
    home = store_home(tmp_path, {"default": "keychain"})
    assert "confirm" not in doctor.check(home).codes
    raw = policy_module.read_raw(home / "policy.toml")
    raw["secrets"]["A_TOKEN"]["confirm"] = "writes"
    (home / "policy.toml").write_text(policy_module.dump(raw))
    report = doctor.check(home)
    found = next(f.text for f in report.findings if f.code == "confirm")
    assert "A_TOKEN" in found and "Elicitation" in found
    assert any("confirm through the MCP client's dialog: A_TOKEN" in n for n in report.notes)


def test_doctor_opens_no_file_but_the_policy(tmp_path, backend, pki):
    """It never opens the store, the passphrase file or the token file, so it cannot leak them."""
    home, _ = file_home(tmp_path, backend, pki)
    opened: list[str] = []
    watching = [True]

    def hook(event: str, args: tuple) -> None:
        if watching[0] and event == "open" and isinstance(args[0], str | Path):
            opened.append(str(args[0]))

    sys.addaudithook(hook)
    try:
        doctor.check(home, install=[])
    finally:
        watching[0] = False
    inside = {Path(p).name for p in opened if Path(p).parent == home}
    assert inside == {"policy.toml"}


@pytest.mark.parametrize(
    ("store", "found"),
    [
        ({"default": "keychain", "keychain_service": "sb-doctor-test"}, "sb-doctor-test"),
        ({"default": "file", "file_key": "keychain"}, "its key is in this account's keychain"),
        ({"default": "aws", "aws_profile": "acme-read"}, 'profile "acme-read"'),
    ],
)
def test_each_store_says_how_its_values_are_reached(tmp_path, store, found):
    report = doctor.check(store_home(tmp_path, store), install=[])
    values = [f.text for f in report.findings if f.code == "values"]
    assert len(values) == 1 and found in values[0]


def test_loose_modes_are_findings(tmp_path, backend, pki):
    home, _ = file_home(tmp_path, backend, pki)
    os.chmod(home / "passphrase", 0o644)
    os.chmod(home / "policy.toml", 0o664)
    os.chmod(home, 0o770)  # noqa: S103 (the loose mode under test)
    codes = doctor.check(home, install=[]).codes
    assert {"file-readable", "file-writable", "home-writable"} <= set(codes)


def test_a_missing_directory_is_a_finding(tmp_path):
    done = cli(tmp_path / "nowhere", "doctor", "--strict")
    assert done.returncode == 1
    assert doctor.check(tmp_path / "nowhere", install=[]).codes == ["missing"]


# Another account -------------------------------------------------------------------------------


@not_root
def test_separated_nothing_to_find(tmp_path, backend, pki):
    """An account that cannot open the broker's directory, with an install it cannot change."""
    home, _ = file_home(tmp_path, backend, pki)
    os.chmod(home, 0)
    try:
        report = doctor.check(
            home,
            account=Account(OTHER_UID, nothing),
            install=[("package", Path(doctor.__file__).parent)],
        )
        out = doctor.render(report)
    finally:
        os.chmod(home, 0o700)
    assert report.setup == doctor.SEPARATED
    assert report.findings == []
    assert {f.state for f in report.files} == {"hidden"}
    assert "nothing found" in out
    assert "--audit-anchor none" in out  # its anchor is the broker account's, not visible here


def test_the_audit_log_its_lock_its_rotations_and_its_anchor(tmp_path, backend, pki):
    """The audit files an agent on the same account could rewrite, or lock so nothing is logged,
    and its anchor, which it could rewrite too (read here from the tests' keyring in memory)."""
    home, _ = file_home(tmp_path, backend, pki)
    (home / "audit.log.1").touch(mode=0o600)
    (home / "audit.log.lock").touch(mode=0o600)
    report = doctor.check(home)
    assert {"HTTP tokens", "audit log", "audit lock", "audit log 1"} <= {
        f.label for f in report.files
    }
    audit = next(f.text for f in report.findings if f.code == "audit")
    for name in ("audit.log", "audit.log.1", "audit.log.lock", "anchor"):
        assert name in audit
    assert any("anchor: none in the keychain" in n for n in report.notes)
    service = policy_module.load(home / "policy.toml").store.keychain_service
    audit_module.KeychainAnchor(service, home / "audit.log").write(7, "0" * 64)
    assert any("anchor: in the keychain" in n and "line 7" in n for n in doctor.check(home).notes)


def test_another_accounts_directory_this_account_can_open(tmp_path, backend, pki):
    """The broker runs as someone else, but its folder and passphrase are open to this account."""
    home, _ = file_home(tmp_path, backend, pki)
    report = doctor.check(home, account=Account(OTHER_UID), install=[])
    assert report.setup == doctor.SHARED
    assert report.codes[:2] == ["values", "home-open"]
    assert "commands" not in report.codes


def test_root_is_told_it_can_read_everything(tmp_path):
    home = store_home(
        tmp_path, {"default": "file", "passphrase_file": "p", "file_key": "passphrase-file"}
    )
    report = doctor.check(home, account=Account(0, nothing), install=[])
    assert report.codes[0] == "root"


def test_a_writable_install_is_a_finding(tmp_path):
    code = tmp_path / "site-packages" / "secret_broker"
    code.mkdir(parents=True)
    (code / "cli.py").write_text("")
    home = store_home(tmp_path, {"default": "keychain"})

    def only(path: Path, mode: int, **_: object) -> bool:
        return Path(path) == code / "cli.py" and mode == os.W_OK

    assert (
        "code"
        in doctor.check(home, account=Account(OTHER_UID, only), install=[("package", code)]).codes
    )
    assert (
        "code"
        not in doctor.check(
            home, account=Account(OTHER_UID, nothing), install=[("package", code)]
        ).codes
    )
    assert "code" in doctor.check(home, install=[("package", code)]).codes  # this account's own


# What "can change" means -----------------------------------------------------------------------


def test_a_sticky_folder_protects_other_accounts_entries(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o1777)  # noqa: S103 (a sticky folder, as /tmp)
    entry = shared / "secret-broker"
    entry.mkdir()

    def shared_only(path: Path, mode: int, **_: object) -> bool:
        return Path(path) == shared

    assert not Account(OTHER_UID, shared_only).changeable(entry)  # sticky: not its entry
    assert Account(os.geteuid(), shared_only).changeable(entry)  # its own entry
    os.chmod(shared, 0o777)  # noqa: S103 (the same folder, not sticky)
    assert Account(OTHER_UID, shared_only).changeable(entry)  # not sticky: any entry
    assert Account(OTHER_UID, shared_only).changeable(shared / "not-yet")  # it can create one


def test_a_folder_above_counts(tmp_path):
    deep = tmp_path / "a" / "b" / "c"
    deep.mkdir(parents=True)

    def top_only(path: Path, mode: int, **_: object) -> bool:
        return Path(path) == tmp_path / "a"

    assert Account(OTHER_UID, top_only).changeable(deep)
    assert not Account(OTHER_UID, nothing).changeable(deep)
    assert stat.S_IMODE(deep.stat().st_mode)  # still there


@pytest.mark.skipif(
    sys.platform != "win32" and os.geteuid() == 0, reason="root can write any folder"
)
def test_what_counts_in_an_environment_it_cannot_write(tmp_path):
    # A root-owned environment, as this account sees it: bin/python is a link (its own mode
    # means nothing; on Linux every link is 0777), and uv's .lock is writable by everyone on
    # purpose (empty, never run). Neither lets this account change the code; a file it can
    # write does.
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    real = tmp_path / "python3"
    real.write_text("")
    (venv / "bin" / "python").symlink_to(real)
    (venv / ".lock").write_text("")
    os.chmod(venv / ".lock", 0o666)  # noqa: S103 (as uv makes it)
    module = venv / "module.py"
    module.write_text("")
    for path in (real, module, venv / "bin", venv, tmp_path):
        os.chmod(path, 0o500)

    def here_only(path: Path, mode: int, **kwargs: bool) -> bool:  # os.access, below tmp_path
        return tmp_path in Path(path).parents and os.access(path, mode, **kwargs)

    account = Account(os.geteuid(), here_only)
    try:
        assert not account.changeable(venv / "bin" / "python")
        assert not account.tree_changeable(venv)
        os.chmod(module, 0o600)
        assert account.tree_changeable(venv)
    finally:
        for path in (tmp_path, venv, venv / "bin"):
            os.chmod(path, 0o700)
