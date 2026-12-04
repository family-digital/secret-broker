"""The policy: which secret may go to which host, by which method, in which part of a request.

The policy file is TOML and holds no secret values. Everything it does not allow is refused.

    allowed_hosts = ["status.example.com"]     # hosts a request without a secret may call
    allow_private = []                         # private names or networks a request may reach
    max_response_bytes = 65536

    [store]
    default = "keychain"                       # keychain | file | aws

    [secrets.ACME_TOKEN]
    description = "Acme API token, read-only scope"
    hosts = ["api.acme.example"]
    methods = ["GET"]
    placements = ["header:Authorization"]
    rate_limit = "60/minute"
"""

from __future__ import annotations

import ipaddress
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
# Names the broker uses for its own entries in a store (the encrypted file's key).
RESERVED_PREFIX = "__secret_broker"
HOST = re.compile(
    r"^(?P<host>(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)"
    r"(?::(?P<port>[0-9]{1,5}))?$"
)
HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
QUERY_NAME = re.compile(r"^[A-Za-z0-9._~-]+$")
RATE = re.compile(r"^(?P<count>[0-9]+)/(?P<unit>second|minute|hour|day)$")
RATE_SECONDS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}

METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
SIGN_ALGORITHMS = frozenset({"hmac-sha256", "hmac-sha512", "ed25519", "ml-dsa-65"})
KEY_ENCODINGS = frozenset({"utf-8", "base64", "hex"})
STORES = frozenset({"keychain", "file", "aws"})
FILE_KEYS = frozenset({"keychain", "passphrase-file"})
# Headers a policy may never return to the model, whatever it lists.
NEVER_RETURNED = frozenset({"set-cookie", "set-cookie2", "authorization", "proxy-authorization"})


class PolicyError(ValueError):
    """The policy file is missing, unreadable or wrong. The message names the problem."""


@dataclass(frozen=True)
class SecretPolicy:
    name: str
    description: str = ""
    hosts: tuple[str, ...] = ()
    methods: tuple[str, ...] = ("GET",)
    placements: tuple[str, ...] = ()
    rate_limit: str | None = None
    sign: tuple[str, ...] = ()
    key_encoding: str = "utf-8"
    allow_generate: bool = False
    store: str | None = None
    aws_secret_id: str | None = None
    aws_json_key: str | None = None

    def allows_host(self, host: str, port: int) -> bool:
        return host_allowed(self.hosts, host, port)

    def allows_placement(self, placement: str) -> bool:
        kind, _, detail = placement.partition(":")
        for allowed in self.placements:
            a_kind, _, a_detail = allowed.partition(":")
            if a_kind != kind:
                continue
            if kind == "header" and a_detail.lower() == detail.lower():
                return True
            if kind == "query" and a_detail == detail:
                return True
            if kind in ("body", "path"):
                return True
        return False

    def rate(self) -> tuple[int, int] | None:
        """The rate limit as (count, window in seconds), or None."""
        if not self.rate_limit:
            return None
        m = RATE.match(self.rate_limit)
        assert m  # checked when the policy was read
        return int(m["count"]), RATE_SECONDS[m["unit"]]


@dataclass(frozen=True)
class StoreSettings:
    default: str = "keychain"
    keychain_service: str = "secret-broker"
    file_path: str = "secrets.enc.json"
    file_key: str = "keychain"
    passphrase_file: str | None = None
    scrypt_n: int = 2**17
    aws_region: str | None = None
    aws_profile: str | None = None


@dataclass(frozen=True)
class Policy:
    secrets: dict[str, SecretPolicy] = field(default_factory=dict)
    allowed_hosts: tuple[str, ...] = ()
    allow_private: tuple[str, ...] = ()
    ca_file: str | None = None
    max_response_bytes: int = 65536
    timeout_seconds: float = 20.0
    max_redirects: int = 5
    response_headers: tuple[str, ...] = ()
    store: StoreSettings = field(default_factory=StoreSettings)

    def any_host_allowed(self, host: str, port: int) -> bool:
        """Whether the host is named anywhere in the policy (globally or for a secret)."""
        if host_allowed(self.allowed_hosts, host, port):
            return True
        return any(s.allows_host(host, port) for s in self.secrets.values())


def split_host(pattern: str) -> tuple[str, int]:
    m = HOST.match(pattern)
    if not m:
        raise PolicyError(f"not a host name: {pattern!r}")
    port = int(m["port"]) if m["port"] else 443
    if not 0 < port < 65536:
        raise PolicyError(f"not a port: {pattern!r}")
    return m["host"], port


def host_allowed(patterns: tuple[str, ...], host: str, port: int) -> bool:
    """Whether host:port matches one of the patterns (name[:port], or *.name for subdomains)."""
    host = host.lower().rstrip(".")
    for pattern in patterns:
        p_host, p_port = split_host(pattern)
        if p_port != port:
            continue
        if p_host.startswith("*."):
            if host.endswith(p_host[1:]) and host != p_host[2:]:
                return True
        elif p_host == host:
            return True
    return False


def _strings(where: str, key: str, value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise PolicyError(f"{where}: {key} should be a list of non-empty strings")
    return tuple(value)


def _string(where: str, key: str, value: Any) -> str:
    if not isinstance(value, str):
        raise PolicyError(f"{where}: {key} should be a string")
    return value


def _check_keys(where: str, raw: dict[str, Any], allowed: set[str]) -> None:
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {', '.join(unknown)}")


def _placement(where: str, placement: str) -> str:
    kind, sep, detail = placement.partition(":")
    if kind in ("body", "path") and not sep:
        return kind
    if kind == "header" and HEADER_NAME.match(detail):
        if detail.lower() in ("host", "content-length", "transfer-encoding", "connection"):
            raise PolicyError(f"{where}: a secret cannot be placed in the {detail} header")
        return placement
    if kind == "query" and QUERY_NAME.match(detail):
        return placement
    raise PolicyError(
        f"{where}: placement {placement!r} should be header:<Name>, query:<param>, body or path"
    )


def _secret(name: str, raw: Any) -> SecretPolicy:
    where = f"secrets.{name}"
    if not NAME.match(name):
        raise PolicyError(f"{where}: a secret's name is letters, digits and _, at most 64")
    if name.lower().startswith(RESERVED_PREFIX):
        raise PolicyError(f"{where}: names starting with {RESERVED_PREFIX} are reserved")
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: should be a table")
    _check_keys(
        where,
        raw,
        {
            "description",
            "hosts",
            "methods",
            "placements",
            "rate_limit",
            "sign",
            "key_encoding",
            "allow_generate",
            "store",
            "aws_secret_id",
            "aws_json_key",
        },
    )
    hosts = _strings(where, "hosts", raw.get("hosts", []))
    for h in hosts:
        split_host(h)
    methods = tuple(m.upper() for m in _strings(where, "methods", raw.get("methods", ["GET"])))
    bad = sorted(set(methods) - METHODS)
    if bad:
        raise PolicyError(f"{where}: unknown method(s) {', '.join(bad)}")
    placements = tuple(
        _placement(where, p) for p in _strings(where, "placements", raw.get("placements", []))
    )
    rate = raw.get("rate_limit")
    if rate is not None and not (isinstance(rate, str) and RATE.match(rate)):
        raise PolicyError(f"{where}: rate_limit should look like 60/minute")
    sign = _strings(where, "sign", raw.get("sign", []))
    bad = sorted(set(sign) - SIGN_ALGORITHMS)
    if bad:
        raise PolicyError(f"{where}: unknown signing algorithm(s) {', '.join(bad)}")
    key_encoding = _string(where, "key_encoding", raw.get("key_encoding", "utf-8"))
    if key_encoding not in KEY_ENCODINGS:
        raise PolicyError(
            f"{where}: key_encoding should be one of {', '.join(sorted(KEY_ENCODINGS))}"
        )
    allow_generate = raw.get("allow_generate", False)
    if not isinstance(allow_generate, bool):
        raise PolicyError(f"{where}: allow_generate should be true or false")
    store = raw.get("store")
    if store is not None and store not in STORES:
        raise PolicyError(f"{where}: store should be one of {', '.join(sorted(STORES))}")
    return SecretPolicy(
        name=name,
        description=_string(where, "description", raw.get("description", "")),
        hosts=hosts,
        methods=methods,
        placements=placements,
        rate_limit=rate,
        sign=sign,
        key_encoding=key_encoding,
        allow_generate=allow_generate,
        store=store,
        aws_secret_id=raw.get("aws_secret_id"),
        aws_json_key=raw.get("aws_json_key"),
    )


def _store(raw: Any) -> StoreSettings:
    if not isinstance(raw, dict):
        raise PolicyError("store: should be a table")
    _check_keys(
        "store",
        raw,
        {
            "default",
            "keychain_service",
            "file_path",
            "file_key",
            "passphrase_file",
            "scrypt_n",
            "aws_region",
            "aws_profile",
        },
    )
    settings = StoreSettings(**raw)
    if settings.default not in STORES:
        raise PolicyError(f"store: default should be one of {', '.join(sorted(STORES))}")
    if settings.file_key not in FILE_KEYS:
        raise PolicyError(f"store: file_key should be one of {', '.join(sorted(FILE_KEYS))}")
    if settings.file_key == "passphrase-file" and not settings.passphrase_file:
        raise PolicyError("store: file_key passphrase-file needs passphrase_file")
    n = settings.scrypt_n
    if not isinstance(n, int) or n < 2**10 or n & (n - 1):
        raise PolicyError("store: scrypt_n should be a power of two, at least 1024")
    return settings


def parse(raw: dict[str, Any]) -> Policy:
    """A policy from the TOML document's data. Raises PolicyError naming the first problem."""
    _check_keys(
        "policy",
        raw,
        {
            "version",
            "secrets",
            "allowed_hosts",
            "allow_private",
            "ca_file",
            "max_response_bytes",
            "timeout_seconds",
            "max_redirects",
            "response_headers",
            "store",
        },
    )
    if raw.get("version", 1) != 1:
        raise PolicyError("policy: version should be 1")
    secrets_raw = raw.get("secrets", {})
    if not isinstance(secrets_raw, dict):
        raise PolicyError("secrets: should be a table of tables")
    secrets = {name: _secret(name, value) for name, value in secrets_raw.items()}
    allowed_hosts = _strings("policy", "allowed_hosts", raw.get("allowed_hosts", []))
    for h in allowed_hosts:
        split_host(h)
    allow_private = _strings("policy", "allow_private", raw.get("allow_private", []))
    for entry in allow_private:
        if "/" in entry or _is_ip(entry):
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError as err:
                raise PolicyError(f"allow_private: not a network: {entry!r}") from err
        else:
            split_host(entry)
    headers = tuple(
        h.lower() for h in _strings("policy", "response_headers", raw.get("response_headers", []))
    )
    if set(headers) & NEVER_RETURNED:
        raise PolicyError(f"response_headers: never returned: {', '.join(sorted(NEVER_RETURNED))}")
    numbers = {}
    for key, default, low, high in (
        ("max_response_bytes", 65536, 1024, 10 * 1024 * 1024),
        ("timeout_seconds", 20.0, 1, 300),
        ("max_redirects", 5, 0, 20),
    ):
        value = raw.get(key, default)
        if (
            isinstance(value, bool)
            or not isinstance(value, int | float)
            or not low <= value <= high
        ):
            raise PolicyError(f"policy: {key} should be a number from {low} to {high}")
        numbers[key] = value
    ca_file = raw.get("ca_file")
    if ca_file is not None:
        _string("policy", "ca_file", ca_file)
    return Policy(
        secrets=secrets,
        allowed_hosts=allowed_hosts,
        allow_private=allow_private,
        ca_file=ca_file,
        max_response_bytes=int(numbers["max_response_bytes"]),
        timeout_seconds=float(numbers["timeout_seconds"]),
        max_redirects=int(numbers["max_redirects"]),
        response_headers=headers,
        store=_store(raw.get("store", {})),
    )


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def load(path: Path) -> Policy:
    return parse(read_raw(path))


def read_raw(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as err:
        raise PolicyError(
            f"no policy at {path}: create one with `secret-broker policy init`"
        ) from err
    except tomllib.TOMLDecodeError as err:
        raise PolicyError(f"{path}: not valid TOML: {err}") from err


# Writing ---------------------------------------------------------------------------------------

_TOP_ORDER = (
    "version",
    "allowed_hosts",
    "allow_private",
    "ca_file",
    "max_response_bytes",
    "timeout_seconds",
    "max_redirects",
    "response_headers",
)


def _value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list | tuple):
        return "[" + ", ".join(_value(v) for v in value) + "]"
    raise PolicyError(f"cannot write {type(value).__name__} to the policy")


def dump(raw: dict[str, Any]) -> str:
    """The TOML text of a policy's data (the subset of TOML a policy uses)."""
    parse(raw)  # never write a policy that would not load
    lines = [
        "# secret-broker policy. It holds no secret values: set those with `secret-broker set`."
    ]
    for key in _TOP_ORDER:
        if key in raw:
            lines.append(f"{key} = {_value(raw[key])}")
    if raw.get("store"):
        lines += ["", "[store]"]
        lines += [f"{k} = {_value(v)}" for k, v in raw["store"].items() if v is not None]
    for name, secret in raw.get("secrets", {}).items():
        lines += ["", f"[secrets.{name}]"]
        lines += [f"{k} = {_value(v)}" for k, v in secret.items() if v is not None]
    return "\n".join(lines) + "\n"
