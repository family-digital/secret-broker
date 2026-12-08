"""`secret-broker doctor`: what an agent running as this OS account could do to the broker.

It looks at owners and modes, and reads the policy (which holds no values) when this account can.
From the keychain it reads only the audit log's anchor and the policy's approval record (a line
number and hashes, never a value), and only when the broker's directory is this account's. It
never opens the store, the passphrase file or the token file, so it cannot print a value. It runs
no other program (no `sudo`). See docs/separated-mode.md for the setup it checks.
"""

from __future__ import annotations

import os
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import secret_broker
from secret_broker import approval as approval_module
from secret_broker import audit as audit_module
from secret_broker import config, hardening
from secret_broker import policy as policy_module
from secret_broker.policy import PolicyError
from secret_broker.stores import Stores, file_store_paths

# How the broker's directory relates to this account.
SAME = "same account"
SEPARATED = "separated"
SHARED = "another account's, open to this one"
MISSING = "missing"


@dataclass(frozen=True)
class Finding:
    """One thing an agent running as this account could do. `code` is stable; `text` is for
    people."""

    code: str
    text: str


@dataclass
class FileState:
    label: str
    path: Path
    state: str  # "present", "missing", or "hidden" (this account cannot see it)
    owner: str = ""
    mode: int = 0
    readable: bool = False
    changeable: bool = False


@dataclass
class Report:
    home: Path
    account: str
    setup: str = MISSING
    findings: list[Finding] = field(default_factory=list)
    files: list[FileState] = field(default_factory=list)
    install: list[tuple[str, Path, bool]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def codes(self) -> list[str]:
        return [f.code for f in self.findings]


def _name(uid: int) -> str:
    try:
        import pwd

        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError):
        return str(uid)


def _exists(path: Path) -> bool:
    """Whether path exists; a path this account may not look at counts as not there."""
    try:
        path.lstat()
    except OSError:
        return False
    return True


Access = Callable[..., bool]


@dataclass(frozen=True)
class Account:
    """The account doctor speaks for: its uid, and how to ask what it may do (os.access, which
    tests replace to stand for another account)."""

    uid: int
    access: Access = os.access

    def changeable(self, path: Path) -> bool:
        """Whether this account can change path: write to it, create it, or replace it (or a
        folder above it) through a folder it can write. A sticky folder (such as /tmp) protects
        the entries of other accounts."""
        if _exists(path) and self._writable(path):
            return True
        child = path
        for parent in path.parents:
            try:
                parent_stat = parent.stat()
            except OSError:
                return False
            try:
                child_owner: int | None = child.lstat().st_uid
            except FileNotFoundError:
                child_owner = None  # not there yet: whoever can write the folder can create it
            except OSError:
                return False
            if self.access(parent, os.W_OK | os.X_OK):
                sticky = parent_stat.st_mode & stat.S_ISVTX
                owners = (parent_stat.st_uid, child_owner)
                if not sticky or child_owner is None or self.uid in owners:
                    return True
            child = parent
        return False

    def tree_changeable(self, path: Path) -> bool:
        """changeable(), for a folder: also true if anything inside it can be written."""
        if self.changeable(path):
            return True
        if path.is_dir():
            for root, dirs, files in os.walk(path):
                for entry in dirs + files:
                    found = Path(root) / entry
                    # uv makes an environment's lock file writable by everyone on purpose, so any
                    # account can lock a shared environment. It is empty and never run.
                    if found != path / ".lock" and self._writable(found):
                        return True
        return False

    def _writable(self, path: Path) -> bool:
        """Whether this account can write path itself. A link counts as not: its own mode means
        nothing (on Linux every link is 0777), and replacing it takes its folder."""
        if path.is_symlink():
            return False
        return self.access(path, os.W_OK, follow_symlinks=False)

    def file(self, label: str, path: Path) -> FileState:
        try:
            st = path.lstat()
        except FileNotFoundError:
            return FileState(label, path, "missing")
        except PermissionError:
            return FileState(label, path, "hidden")
        return FileState(
            label,
            path,
            "present",
            owner=_name(st.st_uid),
            mode=stat.S_IMODE(st.st_mode),
            readable=self.access(path, os.R_OK),
            changeable=self.changeable(path),
        )


def default_install() -> list[tuple[str, Path]]:
    """This copy of secret-broker: its environment (every package in it runs in the broker), the
    interpreter, and the command that ran it, each with the file a link points to."""
    package = Path(secret_broker.__file__).resolve().parent
    if sys.prefix != sys.base_prefix:
        found = [("environment", Path(sys.prefix))]
    else:
        found = [("packages", package.parent)]
    found.append(("python", Path(sys.executable)))
    command = Path(sys.argv[0]).absolute() if sys.argv and sys.argv[0] else None
    if command and command.is_file() and package not in command.resolve().parents:
        found.append(("command", command))
    for label, path in list(found[1:]):
        real = Path(os.path.realpath(path))
        if real != path:
            found.append((f"{label} (real file)", real))
    return found


def _directory(report: Report, account: Account) -> None:
    home = report.home
    add = report.findings.append
    try:
        st = home.stat()
    except FileNotFoundError:
        add(Finding("missing", f"nothing to check: there is no broker directory at {home}"))
        return
    except PermissionError:
        report.setup = SEPARATED
        return
    if st.st_uid == account.uid:
        report.setup = SAME
        add(
            Finding(
                "commands",
                "run `secret-broker set`, `delete`, `policy` and `token` on this directory, "
                "as a person would: the broker's files belong to this account",
            )
        )
    elif account.access(home, os.R_OK | os.X_OK):
        report.setup = SHARED
        add(
            Finding(
                "home-open",
                f"read the broker's files: its directory belongs to {_name(st.st_uid)}, but this "
                "account can open it",
            )
        )
    else:
        report.setup = SEPARATED
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o022:
        add(Finding("home-writable", f"change the broker's files: {home} is mode {mode:04o}"))
    if st.st_uid != account.uid and account.changeable(home):
        add(
            Finding(
                "home-replaceable",
                f"put a broker directory of its own in place of {home}: this account can write "
                "to a folder above it",
            )
        )


def _values(report: Report, policy: policy_module.Policy, by_label: dict[str, FileState]) -> None:
    """What this account could read through the stores the policy uses."""
    add = report.findings.append
    kinds = {s.store or policy.store.default for s in policy.secrets.values()}
    kinds = kinds or {policy.store.default}
    service = policy.store.keychain_service
    same = report.setup == SAME
    if "keychain" in kinds and same:
        add(
            Finding(
                "values",
                "read every value in the keychain store: the values are in this account's "
                f'keychain (service "{service}"), where a program the entry trusts, such as the '
                "broker's own Python, reads them without a prompt",
            )
        )
    if "file" in kinds:
        store = by_label["encrypted file"]
        if policy.store.file_key == "keychain" and same:
            add(
                Finding(
                    "values",
                    "read every value in the file store: its key is in this account's keychain "
                    f'(service "{service}")',
                )
            )
        passphrase = by_label.get("passphrase file")
        if (
            passphrase is not None
            and passphrase.state == store.state == "present"
            and passphrase.readable
            and store.readable
        ):
            add(
                Finding(
                    "values",
                    f"read every value in the file store: this account can read {store.path} "
                    f"and its passphrase file {passphrase.path}",
                )
            )
    if "aws" in kinds:
        if same:
            profile = policy.store.aws_profile
            which = f'profile "{profile}"' if profile else "default credentials"
            add(
                Finding(
                    "values",
                    "read the aws store's secrets directly: the broker reads them with this "
                    f"account's AWS credentials ({which}), which an agent here can use too",
                )
            )
        else:
            report.notes.append(
                "The aws store reads with the broker account's AWS credentials. A cloud instance "
                "or task role is open to every account on the machine."
            )


def check(
    home: Path,
    *,
    account: Account | None = None,
    install: list[tuple[str, Path]] | None = None,
) -> Report:
    """Look at the broker's directory and this install, as `account` (default: this process's).
    Never reads a value."""
    account = account or Account(os.geteuid())
    report = Report(home=home, account=f"{_name(account.uid)} (uid {account.uid})")
    add = report.findings.append
    _directory(report, account)

    policy_file = account.file("policy", home / config.POLICY_FILE)
    log = home / config.AUDIT_FILE
    files = [
        policy_file,
        account.file("HTTP tokens", home / config.TOKENS_FILE),
        account.file("audit log", log),
        account.file("audit lock", audit_module.lock_path(log)),
    ]
    try:
        rotated = sorted(p for p in home.glob(config.AUDIT_FILE + ".*") if p.suffix[1:].isdigit())
    except OSError:
        rotated = []  # a directory this account cannot list
    files += [account.file(f"audit log {p.suffix[1:]}", p) for p in rotated]
    old_token = account.file("HTTP token (old)", home / config.TOKEN_FILE)
    if old_token.state == "present":  # moved into the tokens file at the next serve or token
        files.append(old_token)
    policy = None
    if policy_file.state == "present" and policy_file.readable:
        try:
            policy = policy_module.load(policy_file.path)
        except (PolicyError, OSError) as err:
            report.notes.append(f"The policy could not be read: {err}")
    if policy is not None and any(
        (s.store or policy.store.default) == "file" for s in policy.secrets.values()
    ):
        store_path, passphrase_path = file_store_paths(policy.store, home)
        files.append(account.file("encrypted file", store_path))
        if passphrase_path is not None:
            files.append(account.file("passphrase file", passphrase_path))
    report.files = files
    by_label = {f.label: f for f in files}

    for f in files:
        if f.state != "present":
            continue
        if f.mode & 0o022:
            add(Finding("file-writable", f"change the {f.label}: {f.path} is mode {f.mode:04o}"))
        if f.label in ("encrypted file", "passphrase file") and f.mode & 0o044:
            add(Finding("file-readable", f"read the {f.label}: {f.path} is mode {f.mode:04o}"))
    for label, code, what in (
        ("policy", "policy", "change the policy (where each secret may go)"),
        ("HTTP tokens", "token", "add an HTTP caller with a token of its own, or change one"),
        ("HTTP token (old)", "token", "replace the old HTTP token's hash with its own"),
    ):
        f = by_label.get(label)
        if f and f.state == "present" and f.changeable:
            add(Finding(code, f"{what}: this account can change {f.path}"))
    audit_files = [f for f in files if f.label.startswith("audit") and f.state == "present"]
    changeable = [f for f in audit_files if f.changeable]
    if changeable:
        anchor = (
            "; its anchor is in this account's keychain too, so `audit verify` would pass on a "
            "rewritten log"
            if report.setup == SAME
            else ""
        )
        add(
            Finding(
                "audit",
                "rewrite or erase the audit log, or hold its lock so no call can be logged: this "
                f"account can change {', '.join(str(f.path) for f in changeable)}{anchor}",
            )
        )
    if report.setup == SAME:
        report.notes.append(_anchor(policy, log))
    elif report.setup == SEPARATED:
        report.notes.append(
            "The audit log's anchor, if any, is in the broker's account's keychain: not visible "
            "from here. Separated mode runs `serve --audit-anchor none` (docs/separated-mode.md)."
        )

    if policy is not None:
        _values(report, policy, by_label)
        _approval_and_confirmation(report, policy, policy_file.path)

    for label, path in install if install is not None else default_install():
        report.install.append((label, path, account.tree_changeable(path)))
    parts = [label for label, _, writable in report.install if writable]
    if parts:
        add(
            Finding(
                "code",
                f"change the broker's code: this account can change its {', '.join(parts)} "
                "(listed below); a broker started from this copy runs what is put there",
            )
        )
    if account.uid == 0:
        add(Finding("root", "read every account's files, the broker's included: this is root"))

    if os.environ.get("PYTHON_KEYRING_BACKEND"):
        report.notes.append(
            "PYTHON_KEYRING_BACKEND is set: a broker started with this environment uses the "
            "keyring backend it names, not the system's keychain."
        )
    ignored = sorted(k for k in os.environ if k.startswith("KEYRING_PROPERTY_"))
    keyringrc = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    keyringrc = keyringrc / "python_keyring" / "keyringrc.cfg"
    if _exists(keyringrc):
        ignored.append(str(keyringrc))
    if ignored:
        report.notes.append(
            f"{', '.join(ignored)}: the broker ignores {'it' if len(ignored) == 1 else 'them'}; "
            "other programs that use keyring follow them."
        )
    if report.setup == SEPARATED:
        report.notes.append(
            "Check what this account may run as the broker's account with `sudo -l`: at most "
            "the broker's `serve`, password-free, and nothing else."
        )
    order = [
        "root",
        "values",
        "home-open",
        "commands",
        "policy",
        "approve",
        "confirm",
        "token",
        "audit",
    ]
    report.findings.sort(key=lambda f: order.index(f.code) if f.code in order else len(order))
    return report


def _approval_and_confirmation(report: Report, policy: policy_module.Policy, path: Path) -> None:
    """Whether the policy is approved, and who could approve it or answer its confirmations."""
    add = report.findings.append
    same = report.setup == SAME
    if same:
        add(
            Finding(
                "approve",
                "approve a policy it changed: `policy approve` asks for a person at a terminal, "
                "which a program of this account can fake (`script`, `expect`)",
            )
        )
        if policy.store.default == "file":
            report.notes.append(
                "The policy's approval is sealed in the encrypted file, which doctor does not "
                "open; `secret-broker policy approve` shows whether it is approved."
            )
        else:
            try:
                raw = policy_module.read_raw(path)
                approvals = approval_module.Approvals(
                    path, policy.store, Stores(policy.store, path.parent)
                )
                approved = approvals.is_approved(raw)
            except Exception as err:  # the keychain unreadable, say
                report.notes.append(
                    f"Whether the policy is approved: unknown ({type(err).__name__})."
                )
            else:
                report.notes.append(
                    "The policy is approved (its record is in the keychain)."
                    if approved
                    else "The policy is not approved: `serve`, `set` and `delete` refuse it until "
                    "a person runs `secret-broker policy approve` in a terminal."
                )
    confirmed = sorted(name for name, s in policy.secrets.items() if s.confirm != "never")
    if not confirmed:
        report.notes.append("No secret asks the person to confirm its use (`confirm`).")
        return
    report.notes.append(
        f"Asks the person to confirm through the MCP client's dialog: {', '.join(confirmed)}."
    )
    if same:
        add(
            Finding(
                "confirm",
                f"answer the confirmations for {', '.join(confirmed)} without the person: Claude "
                "Code's `Elicitation` hooks, in settings files this account can write "
                "(~/.claude/settings.json, a project's .claude/settings.json), can reply to the "
                "dialog, and so can an MCP client of its own",
            )
        )


def _anchor(policy: policy_module.Policy | None, log: Path) -> str:
    """Where the audit log's end is anchored, read from this account's keychain."""
    service = (policy.store if policy else policy_module.StoreSettings()).keychain_service
    try:
        found = audit_module.KeychainAnchor(service, log).read()
    except audit_module.AnchorError as err:
        return f"The audit log's anchor: {err}."
    if found is None:
        return (
            f'The audit log\'s anchor: none in the keychain (service "{service}"). Either nothing '
            "has been logged, or the broker runs with `--audit-anchor none`: lines cut off the "
            "end of the log would not show."
        )
    return (
        f'The audit log\'s anchor: in the keychain (service "{service}"), at line {found[0]}. '
        "Any program of this account can rewrite it along with the log."
    )


SUMMARY = {
    SAME: (
        "same account. The broker's files belong to this account, so the broker runs as it, and "
        "anything else running as it (an agent's shell tool among them) can do what the broker "
        "can. See docs/separated-mode.md."
    ),
    SEPARATED: (
        "separated. This account cannot open the broker's directory: an agent running as it "
        "reaches the broker only through MCP, with the calls the policy allows."
    ),
    SHARED: "the broker's directory belongs to another account, but this account can open it.",
    MISSING: "no broker directory here.",
}


def _access(f: FileState) -> str:
    if f.state == "missing":
        return "missing"
    if f.state == "hidden":
        return "this account cannot see it"
    if f.changeable:
        return "this account can read and change it" if f.readable else "this account can change it"
    return "this account can read it" if f.readable else "this account cannot read it"


def render(report: Report) -> str:
    me = report.account.split(" ", 1)[0]
    lines = [
        "secret-broker doctor",
        f"Broker directory: {report.home}",
        f"This account:     {report.account}",
        f"Setup:            {SUMMARY[report.setup]}",
        "",
    ]
    if report.findings:
        lines.append(f"What an agent running as {me} could do ({len(report.findings)}):")
        lines += [f"  - {f.text}" for f in report.findings]
    else:
        lines.append(
            f"What an agent running as {me} could do: nothing found beyond the calls the policy "
            "allows through MCP."
        )
    lines += ["", "Files:"]
    for f in report.files:
        owner = f"{f.owner:<14} {f.mode:04o}" if f.state == "present" else " " * 19
        lines.append(f"  {f.label:<16} {owner}  {_access(f)}: {f.path}")
    lines += ["", "This copy of secret-broker:"]
    for label, path, writable in report.install:
        access = "this account can change it" if writable else "this account cannot change it"
        lines.append(f"  {label:<18} {access}: {path}")
    lines += ["", "At start, `serve` and `set`: " + "; ".join(hardening.planned()) + "."]
    if report.notes:
        lines += ["", "Notes:"] + [f"  - {n}" for n in report.notes]
    return "\n".join(lines) + "\n"
