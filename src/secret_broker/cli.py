"""The command line: run the server, and the things only a person does (set values, edit policy).

    secret-broker serve [--http ...]          run the MCP server (stdio by default)
    secret-broker set NAME                    store a value, read from a hidden prompt or stdin
    secret-broker delete NAME                 remove a value
    secret-broker list                        the policy's secrets (names only)
    secret-broker policy init|show|check|add|remove|approve|path
    secret-broker token new|list|revoke       the HTTP transport's callers, one token each
    secret-broker audit show|verify           read the audit log; check its hash chain
    secret-broker doctor [--strict]           what an agent on this OS account could do

Entering a value is deliberately not an MCP tool: a value typed into a conversation has already
reached the model, its provider and the harness's logs. `set` reads it outside the conversation.
`serve`, `set` and `delete` use only a policy a person approved (`policy approve`, in a terminal).
"""

from __future__ import annotations

import argparse
import copy
import getpass
import ipaddress
import os
import secrets
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from secret_broker import __version__, approval, callers, config, hardening
from secret_broker import audit as audit_module
from secret_broker import policy as policy_module
from secret_broker.audit import Audit, AuditError
from secret_broker.broker import MIN_VALUE_LENGTH, Broker
from secret_broker.http_auth import TokenError
from secret_broker.policy import PolicyError
from secret_broker.stores import StoreError, Stores, keychain_backend

MAX_VALUE_LENGTH = 64 * 1024

STARTER_POLICY: dict[str, Any] = {
    "version": 1,
    "allowed_hosts": [],
    "allow_private": [],
    "max_response_bytes": 65536,
    "store": {"default": "keychain"},
    "secrets": {},
}


def _paths(args: argparse.Namespace) -> tuple[Path, Path]:
    home = Path(args.home).expanduser() if args.home else config.home()
    return home, home / config.POLICY_FILE


def _load(args: argparse.Namespace) -> tuple[Path, policy_module.Policy]:
    home, path = _paths(args)
    return home, policy_module.load(path)


def audit_for(home: Path, policy: policy_module.Policy | None, anchor: str = "keychain") -> Audit:
    """The audit log, anchored in the keychain service the policy's store uses (or none)."""
    path = home / config.AUDIT_FILE
    if anchor == "none":
        return Audit(path)
    store = policy.store if policy else policy_module.StoreSettings()
    service = store.keychain_service
    return Audit(path, anchor=audit_module.KeychainAnchor(service, path))


def _load_approved(args: argparse.Namespace) -> tuple[Path, policy_module.Policy, Stores]:
    """The policy, read once, if it is the one a person last approved; else PolicyError saying
    what to run."""
    home, path = _paths(args)
    raw = policy_module.read_raw(path)
    policy = policy_module.parse(raw)
    stores = Stores(policy.store, home)
    approval.Approvals(path, policy.store, stores).require(raw)
    return home, policy, stores


def broker_from(args: argparse.Namespace) -> Broker:
    home, policy, stores = _load_approved(args)
    config.ensure_home(home)
    audit = audit_for(home, policy, getattr(args, "audit_anchor", "keychain"))
    return Broker(policy, stores, audit)


# serve -----------------------------------------------------------------------------------------


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def allowed_hosts(host: str, port: int, cert_file: str | None) -> list[str]:
    """The Host header values the HTTP transport accepts when no --allowed-host is given.

    On loopback, the loopback names at any port. Elsewhere, the listen address (if it is a name or
    a specific address) and every name and address in the TLS certificate, at this port: the names
    clients can reach the broker by with a certificate that checks. Wildcard names are skipped.
    """
    if is_loopback(host):
        return ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    names: list[str] = []
    try:
        if not ipaddress.ip_address(host).is_unspecified:
            names.append(str(ipaddress.ip_address(host)))
    except ValueError:
        names.append(host.lower())
    if cert_file:
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(Path(cert_file).read_bytes())
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound:
            san = None
        if san is not None:
            names += [n.lower() for n in san.get_values_for_type(x509.DNSName) if "*" not in n]
            names += [str(a) for a in san.get_values_for_type(x509.IPAddress)]
    accepted = []
    for name in dict.fromkeys(names):
        shown = f"[{name}]" if ":" in name else name
        accepted.append(f"{shown}:{port}")
        if port == 443:
            accepted.append(shown)
    return accepted


def cmd_serve(args: argparse.Namespace) -> int:
    hardening.apply_or_exit()  # before any value can be read
    from secret_broker.server import build

    broker = broker_from(args)
    mcp = build(broker)
    if not args.http:
        callers.current.set(callers.STDIO)
        mcp.run("stdio")
        return 0

    import uvicorn
    from mcp.server.transport_security import TransportSecuritySettings

    from secret_broker import http_auth

    home, _ = _paths(args)
    moved = http_auth.migrate(home)
    if moved:
        print(moved, file=sys.stderr)
    token_file = home / config.TOKENS_FILE
    if not http_auth.read(token_file):
        print(
            "no caller has a token yet: run `secret-broker token new --name NAME --secrets A,B` "
            "first",
            file=sys.stderr,
        )
        return 2
    broker.default_caller = None  # over HTTP, every call names its caller
    loopback = is_loopback(args.host)
    if not loopback and not (args.tls_cert and args.tls_key):
        print(
            f"refusing to listen on {args.host} without TLS: give --tls-cert and --tls-key, "
            "or listen on 127.0.0.1",
            file=sys.stderr,
        )
        return 2
    try:
        allowed = args.allowed_host or allowed_hosts(args.host, args.port, args.tls_cert)
    except (OSError, ValueError) as err:
        print(f"could not read the names in {args.tls_cert}: {err}", file=sys.stderr)
        return 2
    if not allowed:
        print(
            f"no host name to accept: {args.tls_cert} names none but wildcards; "
            "give --allowed-host with the name and port clients use",
            file=sys.stderr,
        )
        return 2
    if not args.allowed_host and not loopback:
        print(f"accepting Host: {', '.join(allowed)}", file=sys.stderr)
    app = mcp.streamable_http_app(
        streamable_http_path=args.path,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=allowed, allowed_origins=[]
        ),
        host=args.host,
    )
    uvicorn.run(
        http_auth.BearerAuth(app, http_auth.TokenFile(token_file)),
        host=args.host,
        port=args.port,
        ssl_certfile=args.tls_cert,
        ssl_keyfile=args.tls_key,
        log_level="warning",
        access_log=False,
    )
    return 0


# values ----------------------------------------------------------------------------------------


def read_value(name: str) -> str:
    if sys.stdin.isatty():
        first = getpass.getpass(f"Value for {name} (not shown): ")
        second = getpass.getpass("Again: ")
        if first != second:
            raise SystemExit("the two entries differ; nothing was stored")
        value = first
    else:
        value = sys.stdin.read(MAX_VALUE_LENGTH + 2)
        if value.endswith("\n"):
            value = value[:-1]
        if value.endswith("\r"):
            value = value[:-1]
    if len(value) < MIN_VALUE_LENGTH:
        raise SystemExit(
            f"the value is shorter than {MIN_VALUE_LENGTH} characters; nothing was stored "
            "(short values are guessable, and redacting them would hide ordinary text)"
        )
    if len(value) > MAX_VALUE_LENGTH:
        raise SystemExit("the value is longer than 64 KiB; nothing was stored")
    return value


def cmd_set(args: argparse.Namespace) -> int:
    hardening.apply_or_exit()  # before the value is read
    # Only an approved policy says where values go: an edited one could name a store the
    # editor can read.
    home, policy, _ = _load_approved(args)
    secret = policy.secrets.get(args.name)
    if secret is None:
        print(
            f"{args.name} is not in the policy: declare where it may go first, e.g.\n"
            f"  secret-broker policy add {args.name} --host api.example.com "
            "--placement header:Authorization",
            file=sys.stderr,
        )
        return 2
    store = Stores(policy.store, config.ensure_home(home)).for_secret(secret)
    if not store.writable:
        print(f"{args.name} lives in the {store.kind} store; set it there", file=sys.stderr)
        return 2
    store.set(args.name, read_value(args.name))
    print(f"stored {args.name} in the {store.kind} store")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    if args.name.lower().startswith(policy_module.RESERVED_PREFIX):
        print(f"{args.name} is the broker's own entry, not a secret", file=sys.stderr)
        return 2
    home, policy, _ = _load_approved(args)
    secret = policy.secrets.get(args.name) or policy_module.SecretPolicy(name=args.name)
    store = Stores(policy.store, home).for_secret(secret)
    removed = store.delete(args.name)
    print(f"removed {args.name}" if removed else f"{args.name} had no value")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    _, policy = _load(args)
    for s in policy.secrets.values():
        print(f"{s.name}\t{', '.join(s.hosts) or '-'}\t{s.description}")
    return 0


# policy ----------------------------------------------------------------------------------------


def _write_policy(path: Path, raw: dict[str, Any]) -> dict[str, Any]:
    """Write the policy, and return its data as it will read back (an empty table, for one, is
    not written), which is what an approval must cover."""
    text = policy_module.dump(raw)
    config.ensure_home(path.parent)
    config.write_private(path, text.encode("utf-8"))
    return tomllib.loads(text)


def _approvals(path: Path, raw: dict[str, Any]) -> approval.Approvals:
    settings = policy_module.parse(raw).store
    return approval.Approvals(path, settings, Stores(settings, path.parent))


def _write_and_approve(path: Path, before: dict[str, Any] | None, after: dict[str, Any]) -> None:
    """Write a change a person asked for on the command line, and approve it when they are at a
    terminal and the policy was approved before it (so no edit made by something else rides
    along). Otherwise the change waits for `policy approve`."""
    after = _write_policy(path, after)
    if not approval.person_present():
        print(
            "not approved yet: the broker uses it once a person runs "
            "`secret-broker policy approve` in a terminal"
        )
        return
    if before is not None and not _approvals(path, before).is_approved(before):
        print(
            "not approved yet: the policy also has changes that were never approved; review "
            "them all with `secret-broker policy approve`"
        )
        return
    _approvals(path, after).approve(after)
    print("approved")


def cmd_policy_approve(path: Path) -> int:
    raw = policy_module.read_raw(path)
    approvals = _approvals(path, raw)
    if approvals.is_approved(raw):
        print(f"{path} is approved; nothing changed since")
        return 0
    print("\n".join(approval.describe_changes(approvals.baseline(), raw)))
    if not approval.person_present():
        print(
            "approving needs a person at a terminal: run `secret-broker policy approve` in one",
            file=sys.stderr,
        )
        return 2
    code = f"{secrets.randbelow(10_000):04d}"
    try:
        typed = input(f"\nTo approve this policy, type: approve {code}\n> ")
    except EOFError:
        typed = ""
    if typed.strip() != f"approve {code}":
        print("not approved", file=sys.stderr)
        return 1
    if policy_module.read_raw(path) != raw:
        print(
            "the policy file changed while you were reading it; nothing was approved: run "
            "`secret-broker policy approve` again",
            file=sys.stderr,
        )
        return 1
    approvals.approve(raw)
    print(f"approved {path}")
    return 0


def cmd_policy(args: argparse.Namespace) -> int:
    _, path = _paths(args)
    if args.action == "path":
        print(path)
        return 0
    if args.action == "init":
        if path.exists() and not args.force:
            print(f"{path} exists; use --force to replace it", file=sys.stderr)
            return 2
        print(f"wrote {path}")
        _write_and_approve(path, None, STARTER_POLICY)
        return 0
    if args.action == "approve":
        return cmd_policy_approve(path)
    raw = policy_module.read_raw(path)
    if args.action == "show":
        print(path.read_text(encoding="utf-8"), end="")
        return 0
    if args.action == "check":
        policy = policy_module.parse(raw)
        print(f"{path}: {len(policy.secrets)} secret(s), no problems")
        try:
            approved = _approvals(path, raw).is_approved(raw)
        except StoreError as err:
            print(f"whether it is approved could not be read: {err}")
        else:
            print(
                "approved"
                if approved
                else "not approved: run `secret-broker policy approve` in a terminal"
            )
        return 0
    before = copy.deepcopy(raw)
    secrets_raw = raw.setdefault("secrets", {})
    if args.action == "remove":
        if secrets_raw.pop(args.name, None) is None:
            print(f"{args.name} is not in the policy", file=sys.stderr)
            return 2
        print(f"removed {args.name} from the policy (its value, if any, is still in its store)")
        _write_and_approve(path, before, raw)
        return 0
    # add: create the secret, or add to its lists
    entry = secrets_raw.setdefault(args.name, {})
    for key, values in (
        ("hosts", args.host),
        ("methods", [m.upper() for m in args.method or []]),
        ("paths", args.path),
        ("placements", args.placement),
        ("sign", args.sign),
    ):
        if values:
            entry[key] = sorted(set(entry.get(key, [])) | set(values))
    for key, value in (
        ("description", args.description),
        ("rate_limit", args.rate_limit),
        ("store", args.store),
        ("aws_secret_id", args.aws_secret_id),
        ("aws_json_key", args.aws_json_key),
        ("key_encoding", args.key_encoding),
        ("confirm", args.confirm),
    ):
        if value is not None:
            entry[key] = value
    if args.allow_generate:
        entry["allow_generate"] = True
    writes = sorted(set(entry.get("methods", [])) & policy_module.WRITE_METHODS)
    if writes and "confirm" not in entry:
        # A secret that may change things asks the person first, unless they said otherwise.
        entry["confirm"] = "writes"
        print(
            f"{args.name} may be sent with {', '.join(writes)}: each such call asks you first "
            '(confirm = "writes"); --confirm never turns that off'
        )
    policy_module.parse(raw)  # a mistake is reported before anything is written
    print(f"updated {args.name} in {path}")
    _write_and_approve(path, before, raw)
    return 0


def _policy_or_none(args: argparse.Namespace) -> policy_module.Policy | None:
    try:
        return _load(args)[1]
    except PolicyError:
        return None


def cmd_token(args: argparse.Namespace) -> int:
    from secret_broker import http_auth

    home = config.ensure_home(_paths(args)[0])
    moved = http_auth.migrate(home)
    if moved:
        print(moved, file=sys.stderr)
    path = home / config.TOKENS_FILE
    policy = _policy_or_none(args)
    audit = audit_for(home, policy)
    if args.action == "list":
        tokens = http_auth.read(path)
        if not tokens:
            print("no tokens", file=sys.stderr)
            return 0
        since = {}
        for t in tokens.values():
            try:
                created = datetime.fromisoformat(t.created)
            except ValueError:  # a hand-edited time: no "last used" rather than a wrong one
                continue
            since[t.name] = created if created.tzinfo else created.replace(tzinfo=UTC)
        used = audit_module.last_seen(home / config.AUDIT_FILE, since)
        rows = [("NAME", "SECRETS", "CREATED", "LAST USED")]
        for t in tokens.values():
            secrets = "* (every secret)" if t.secrets is None else ",".join(t.secrets)
            rows.append((t.name, secrets, t.created or "-", used.get(t.name, "never")))
        widths = [max(len(row[i]) for row in rows) for i in range(3)]
        for row in rows:
            print("  ".join(c.ljust(w) for c, w in zip(row, widths, strict=False)) + "  " + row[3])
        return 0
    if args.action == "revoke":
        if not http_auth.revoke(path, args.name):
            print(f"no token named {args.name}", file=sys.stderr)
            return 2
        audit.record("token revoke", "ok", caller="cli", token_name=args.name)
        print(f"revoked {args.name}: its next request gets 401", file=sys.stderr)
        return 0
    secrets = None
    if not args.all_secrets:
        secrets = [name.strip() for name in args.secrets.split(",") if name.strip()]
    token = http_auth.new_token(path, args.name, secrets)
    unknown = [s for s in secrets or [] if policy and s not in policy.secrets]
    if unknown:
        print(f"note: not in the policy (yet): {', '.join(unknown)}", file=sys.stderr)
    print(
        f"New bearer token for the caller {args.name}. It is shown once and only its hash is "
        "kept;\ngive it to that caller only:",
        file=sys.stderr,
    )
    print(token, flush=True)  # before the audit line: the token exists now, and is shown once
    try:
        audit.record(
            "token new", "ok", caller="cli", token_name=args.name, secrets=secrets or ["*"]
        )
    except (OSError, AuditError) as err:
        print(f"secret-broker: the audit line could not be written ({err})", file=sys.stderr)
        return 1
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    home, _ = _paths(args)
    log = home / config.AUDIT_FILE
    if args.action == "verify":
        anchor = audit_for(home, _policy_or_none(args), args.anchor).anchor
        report = audit_module.verify(log, anchor)
        print(report.text())
        return 0 if report.intact else 1
    try:
        since = audit_module.parse_since(args.since) if args.since else None
    except ValueError as err:
        print(f"secret-broker: {err}", file=sys.stderr)
        return 2
    match = audit_module.Filter(since, args.secret, args.tool, args.outcome, args.caller)
    audit_module.show(log, match, lambda line: print(line, flush=True), args.json, args.follow)
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    from secret_broker import doctor

    if not hasattr(os, "geteuid"):
        print("doctor checks Unix owners and modes, which this system does not have")
        return 1 if args.strict else 0
    home, _ = _paths(args)
    report = doctor.check(home)
    print(doctor.render(report), end="")
    return 1 if args.strict and report.findings else 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secret-broker", description=__doc__.split("\n\n")[0])
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument(
        "--home",
        help=f"the broker's directory (default ${config.HOME_ENV} or ~/.config/secret-broker)",
    )
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("serve", help="run the MCP server")
    s.add_argument("--http", action="store_true", help="streamable HTTP instead of stdio")
    s.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--path", default="/mcp")
    s.add_argument("--tls-cert", help="certificate (PEM); required off loopback")
    s.add_argument("--tls-key", help="private key (PEM); required off loopback")
    s.add_argument(
        "--allowed-host", action="append", help="Host header values to accept (DNS-rebinding guard)"
    )
    s.add_argument(
        "--audit-anchor",
        choices=["keychain", "none"],
        default="keychain",
        help="where the audit log's latest hash is kept (default keychain)",
    )
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser("set", help="store a value (hidden prompt, or stdin)")
    s.add_argument("name")
    s.set_defaults(func=cmd_set)
    s = sub.add_parser("delete", help="remove a value from its store")
    s.add_argument("name")
    s.set_defaults(func=cmd_delete)
    s = sub.add_parser("list", help="the policy's secrets, names only")
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("policy", help="read, change or approve the policy file")
    s.add_argument("action", choices=["init", "show", "check", "add", "remove", "approve", "path"])
    s.add_argument("name", nargs="?")
    s.add_argument("--force", action="store_true", help="init: replace an existing policy")
    s.add_argument("--description")
    s.add_argument(
        "--host", action="append", help="add: a host (name[:port] or *.name) it may go to"
    )
    s.add_argument("--method", action="append", help="add: an HTTP method it may be sent with")
    s.add_argument(
        "--path",
        action="append",
        help="add: a path it may be sent to: /v1/items, /v1/*/items (* is one segment) or "
        "/v1/items/** (and everything below); default any path",
    )
    s.add_argument(
        "--placement", action="append", help="add: header:<Name>, query:<param>, body or path"
    )
    s.add_argument(
        "--confirm",
        choices=policy_module.CONFIRM,
        help="add: ask the person before a call: never, writes (default when a method other "
        "than GET, HEAD or OPTIONS is allowed) or always",
    )
    s.add_argument(
        "--sign", action="append", help="add: hmac-sha256, hmac-sha512, ed25519, ml-dsa-65"
    )
    s.add_argument("--rate-limit", help="add: e.g. 60/minute")
    s.add_argument("--store", choices=sorted(policy_module.STORES))
    s.add_argument("--aws-secret-id")
    s.add_argument("--aws-json-key")
    s.add_argument("--key-encoding", choices=sorted(policy_module.KEY_ENCODINGS))
    s.add_argument("--allow-generate", action="store_true")
    s.set_defaults(func=cmd_policy)

    s = sub.add_parser("token", help="the HTTP transport's callers: one bearer token each")
    actions = s.add_subparsers(dest="action", required=True)
    t = actions.add_parser("new", help="a token for a new caller, printed once")
    t.add_argument("--name", required=True, help="the caller's name, as the audit log shows it")
    which = t.add_mutually_exclusive_group(required=True)
    which.add_argument("--secrets", help="the secrets it may use: A,B,C")
    which.add_argument("--all-secrets", action="store_true", help="every secret in the policy")
    actions.add_parser("list", help="callers, their secrets, created, last used; never a token")
    t = actions.add_parser("revoke", help="remove a caller's token (effective at once)")
    t.add_argument("name")
    s.set_defaults(func=cmd_token)

    s = sub.add_parser("audit", help="read the audit log, or check its hash chain")
    actions = s.add_subparsers(dest="action", required=True)
    t = actions.add_parser("verify", help="check every link and the anchor; exit 1 if broken")
    t.add_argument(
        "--anchor",
        choices=["keychain", "none"],
        default="keychain",
        help="where the log's latest hash was kept (as given to serve --audit-anchor)",
    )
    t = actions.add_parser("show", help="the log, readable, oldest first")
    t.add_argument("--since", help="an age (30m, 2h, 7d) or a time (2026-12-08T09:30)")
    t.add_argument("--secret", help="lines that used this secret")
    t.add_argument("--tool", help="lines of this tool (http_request, sign, ...)")
    t.add_argument("--outcome", choices=list(audit_module.OUTCOMES))
    t.add_argument("--caller", help="lines of this caller (stdio, cli, or a token's name)")
    t.add_argument("--follow", "-f", action="store_true", help="then print new lines as they come")
    t.add_argument("--json", action="store_true", help="the lines as they are in the log")
    s.set_defaults(func=cmd_audit)

    s = sub.add_parser(
        "doctor", help="what an agent on this OS account could do to the broker (no values)"
    )
    s.add_argument("--strict", action="store_true", help="exit 1 if anything is found")
    s.set_defaults(func=cmd_doctor)
    return p


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)  # every file and folder the broker creates is its account's alone
    try:
        keychain_backend()  # chosen now, before anything (the audit anchor too) asks keyring
    except Exception as err:  # PYTHON_KEYRING_BACKEND naming nothing loadable
        print(f"secret-broker: no keychain backend ({type(err).__name__})", file=sys.stderr)
        return 2
    args = parser().parse_args(argv)
    if args.command == "policy" and args.action in ("add", "remove") and not args.name:
        print(f"policy {args.action} needs a secret name", file=sys.stderr)
        return 2
    try:
        return int(args.func(args) or 0)
    except (PolicyError, StoreError, TokenError, AuditError) as err:
        print(f"secret-broker: {err}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
