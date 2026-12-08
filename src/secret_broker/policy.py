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
    paths = ["/v1/items/**"]                   # only these paths; default: any path
    rate_limit = "60/minute"
    confirm = "writes"                         # ask the person first: never | writes | always

A global `no_secret_rate_limit` (default 60/minute) bounds the calls each caller makes without a
secret.
"""

from __future__ import annotations

import ipaddress
import json
import re
import string
import tomllib
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Every pattern ends in \Z, not $: $ also matches before a final newline.
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
# Names the broker uses for its own entries in a store (the encrypted file's key).
RESERVED_PREFIX = "__secret_broker"
HOST = re.compile(
    r"^(?P<host>(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)"
    r"(?::(?P<port>[0-9]{1,5}))?\Z"
)
HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
QUERY_NAME = re.compile(r"^[A-Za-z0-9._~-]+\Z")
RATE = re.compile(r"^(?P<count>[0-9]+)/(?P<unit>second|minute|hour|day)\Z")
RATE_SECONDS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}
# How many calls that send no secret (an http_request without a placeholder, a tls_info) each
# caller may make, when the policy does not say. Each such answer is still checked for every
# stored value, so without a limit every "no" to a guess would be free (threat model, limit 7).
NO_SECRET_RATE_LIMIT = "60/minute"  # noqa: S105 (a rate, not a password)


def parse_rate(text: str) -> tuple[int, int]:
    """A rate limit (60/minute) as (count, window in seconds)."""
    m = RATE.match(text)
    assert m  # checked when the policy was read
    return int(m["count"]), RATE_SECONDS[m["unit"]]


# Request headers. The broker sends only headers it allows: these, the headers any secret is
# placed in, and those the policy's `request_headers` names.
DEFAULT_REQUEST_HEADERS = frozenset(
    {
        "accept",
        "accept-language",
        "cache-control",
        "content-language",
        "content-type",
        "idempotency-key",
        "if-match",
        "if-modified-since",
        "if-none-match",
        "if-unmodified-since",
        "prefer",
        "user-agent",
        "x-request-id",
    }
)
# Headers the broker sets itself.
BROKER_SETS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "te",
        "upgrade",
        "expect",
        "accept-encoding",
        "proxy-authorization",
        "proxy-connection",
    }
)
# Headers never sent, whatever the policy says, and why: a range reads a stored value back in
# pieces that redaction cannot recognise; a method override runs a request with a method the
# secret's `methods` do not allow.
NEVER_SENT = {
    "range": "a range reads a stored value back in pieces that redaction cannot recognise",
    "if-range": "a range reads a stored value back in pieces that redaction cannot recognise",
    "x-http-method-override": "it changes the method the server runs",
    "x-http-method": "it changes the method the server runs",
    "x-method-override": "it changes the method the server runs",
}

# Wildcard hosts may not stand for a public suffix: a top-level domain, a country's shared
# second level (co.uk, com.au), or a well-known domain where anyone can get a subdomain. This is
# a short rule, not the Public Suffix List (which would add a dependency and change monthly);
# limit 8 of the threat model still applies to every wildcard.
SHARED_SECOND_LEVEL = frozenset(
    {"ac", "co", "com", "edu", "go", "gob", "gov", "gv", "ltd", "mil", "ne", "net", "nic"}
    | {"or", "org", "plc"}
)
SHARED_DOMAINS = frozenset(
    {
        "amazonaws.com",
        "appspot.com",
        "azurewebsites.net",
        "blogspot.com",
        "cloudfront.net",
        "firebaseapp.com",
        "fly.dev",
        "github.io",
        "gitlab.io",
        "glitch.me",
        "herokuapp.com",
        "netlify.app",
        "ngrok-free.app",
        "ngrok.io",
        "onrender.com",
        "pages.dev",
        "vercel.app",
        "web.app",
        "workers.dev",
    }
)

METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
# Methods that change something on the server (RFC 9110 calls the others safe).
WRITE_METHODS = METHODS - {"GET", "HEAD", "OPTIONS"}
# When the broker asks the person before a call that uses the secret.
CONFIRM = ("never", "writes", "always")
SIGN_ALGORITHMS = frozenset({"hmac-sha256", "hmac-sha512", "ed25519", "ml-dsa-65"})
KEY_ENCODINGS = frozenset({"utf-8", "base64", "hex"})
STORES = frozenset({"keychain", "file", "aws"})
FILE_KEYS = frozenset({"keychain", "passphrase-file"})
# Headers a policy may never return to the model, whatever it lists.
NEVER_RETURNED = frozenset({"set-cookie", "set-cookie2", "authorization", "proxy-authorization"})


class PolicyError(ValueError):
    """The policy file is missing, unreadable or wrong. The message names the problem."""


class PathError(ValueError):
    """A request path that servers could read as different paths. The message says why."""


@dataclass(frozen=True)
class SecretPolicy:
    name: str
    description: str = ""
    hosts: tuple[str, ...] = ()
    methods: tuple[str, ...] = ("GET",)
    placements: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    rate_limit: str | None = None
    sign: tuple[str, ...] = ()
    key_encoding: str = "utf-8"
    allow_generate: bool = False
    confirm: str = "never"
    store: str | None = None
    aws_secret_id: str | None = None
    aws_json_key: str | None = None

    def allows_host(self, host: str, port: int) -> bool:
        return host_allowed(self.hosts, host, port)

    def allows_path(self, segments: tuple[str | None, ...]) -> bool:
        """Whether a request path, as normalise_path splits it, is one of this secret's paths.
        A secret with no paths may go to any path."""
        if not self.paths:
            return True
        return any(path_matches(path_pattern(p), segments) for p in self.paths)

    def confirms(self, tool: str, method: str | None = None) -> bool:
        """Whether the person is asked before `tool` uses this secret (with `method`)."""
        if self.confirm == "always":
            return True
        if self.confirm == "writes":
            return tool != "http_request" or method in WRITE_METHODS
        return False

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
        return parse_rate(self.rate_limit)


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
    request_headers: tuple[str, ...] = ()
    confirm_timeout_seconds: float = 120.0
    no_secret_rate_limit: str = NO_SECRET_RATE_LIMIT
    store: StoreSettings = field(default_factory=StoreSettings)

    def any_host_allowed(self, host: str, port: int) -> bool:
        """Whether the host is named anywhere in the policy (globally or for a secret)."""
        if host_allowed(self.allowed_hosts, host, port):
            return True
        return any(s.allows_host(host, port) for s in self.secrets.values())

    def allows_request_header(self, name: str) -> bool:
        """Whether a request may send this header: the default set, `request_headers`, or a
        header some secret is placed in. Headers in NEVER_SENT or BROKER_SETS never are."""
        lower = name.lower()
        if lower in NEVER_SENT or lower in BROKER_SETS:
            return False
        if lower in DEFAULT_REQUEST_HEADERS or lower in self.request_headers:
            return True
        return any(
            p.lower() == f"header:{lower}" for s in self.secrets.values() for p in s.placements
        )


def split_host(pattern: str) -> tuple[str, int]:
    m = HOST.match(pattern)
    if not m:
        raise PolicyError(f"not a host name: {pattern!r}")
    port = int(m["port"]) if m["port"] else 443
    if not 0 < port < 65536:
        raise PolicyError(f"not a port: {pattern!r}")
    return m["host"], port


def _host_pattern(where: str, pattern: str) -> None:
    """Check a host pattern from the policy, and refuse a wildcard over a public suffix."""
    host, _ = split_host(pattern)
    if not host.startswith("*."):
        return
    suffix = host[2:]
    labels = suffix.split(".")
    shared = (
        len(labels) == 1
        or (len(labels) == 2 and len(labels[1]) == 2 and labels[0] in SHARED_SECOND_LEVEL)
        or any(suffix == d or suffix.endswith("." + d) for d in SHARED_DOMAINS)
    )
    if shared:
        raise PolicyError(
            f"{where}: {pattern!r} stands for every name under a public suffix, where anyone "
            "can get one: name the exact host instead"
        )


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


# Paths ------------------------------------------------------------------------------------------
#
# A secret's `paths` are matched against the path the backend will see. Servers disagree about
# dot segments, repeated slashes, encoded slashes and backslashes, `;` parameters, double encoding
# and characters that fold to these, so a request whose path holds any of them is refused rather
# than guessed at. What is left is compared in one normal form: escapes of unreserved characters
# decoded (`%61` is `a`), other escapes in upper case, case otherwise kept (paths are
# case-sensitive; a server that ignores case reads an allowed path as itself, so it gains nothing),
# and one trailing slash ignored.

UNRESERVED = frozenset(string.ascii_letters + string.digits + "-._~")
# What a segment may hold as written: RFC 3986's pchar without ";" (servers that read path
# parameters cut a segment there) and "%" (read as escapes).
SEGMENT_CHARS = UNRESERVED | frozenset("!$&'()*+,=:@")
# Escapes refused in a path: an encoded slash, backslash, percent (double encoding) or semicolon,
# which servers decode differently, and control characters.
REFUSED_ESCAPES = frozenset({0x2F, 0x5C, 0x25, 0x3B, 0x7F, *range(0x20)})


def _segment(text: str, whole: bool = True) -> str:
    """A path segment (or, with whole=False, a piece of one beside a placeholder) in normal form.
    Raises PathError for anything servers read differently."""
    out: list[str] = []
    raw = bytearray()
    i = 0
    while i < len(text):
        c = text[i]
        if c == "%":
            digits = text[i + 1 : i + 3]
            if len(digits) != 2 or not all(d in string.hexdigits for d in digits):
                raise PathError("the path holds a % that is not followed by two hex digits")
            byte = int(digits, 16)
            if byte in REFUSED_ESCAPES:
                raise PathError(
                    "the path holds an encoded slash, backslash, percent sign, semicolon or "
                    "control character, which servers decode differently"
                )
            raw.append(byte)
            out.append(chr(byte) if chr(byte) in UNRESERVED else f"%{byte:02X}")
            i += 3
            continue
        if c == "\\":
            raise PathError("the path holds a backslash, which some servers read as a slash")
        if c == ";":
            raise PathError("the path holds ';', where some servers cut a segment")
        if c not in SEGMENT_CHARS:
            raise PathError("the path holds a character that does not belong in a URL path")
        raw.append(ord(c))
        out.append(c)
        i += 1
    try:
        decoded = bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        raise PathError("the path holds escapes that are not valid UTF-8") from None
    folded = unicodedata.normalize("NFKC", decoded)
    if any(c in folded for c in "/\\;"):
        raise PathError("the path holds a character that some servers read as '/', '\\' or ';'")
    if whole and not (decoded.strip(". ") and folded.strip(". ")):
        raise PathError("the path holds a '.' or '..' segment, which servers resolve differently")
    return "".join(out)


def normalise_path(
    path: str, placeholder: re.Pattern[str] | None = None
) -> tuple[str, tuple[str | None, ...]]:
    """A request path in normal form, and its segments for matching.

    A segment that holds a placeholder (found by `placeholder`) keeps it, and its entry in the
    segments is None: only `*` or `**` match it. Raises PathError for a path servers could read
    as different paths.
    """
    path = path or "/"
    if not path.startswith("/"):
        raise PathError("the path does not start with /")
    parts = path.split("/")[1:]
    out: list[str] = []
    segments: list[str | None] = []
    for index, part in enumerate(parts):
        if part == "":
            if index == len(parts) - 1:
                out.append("")  # one trailing slash: sent, and ignored for matching
                continue
            raise PathError("the path holds an empty segment (//), which servers read differently")
        if placeholder is not None and placeholder.search(part):
            pieces: list[str] = []
            last = 0
            for m in placeholder.finditer(part):
                if m.start() > last:
                    pieces.append(_segment(part[last : m.start()], whole=False))
                pieces.append(m.group(0))
                last = m.end()
            if last < len(part):
                pieces.append(_segment(part[last:], whole=False))
            out.append("".join(pieces))
            segments.append(None)
            continue
        normal = _segment(part)
        out.append(normal)
        segments.append(normal)
    return "/" + "/".join(out), tuple(segments)


def path_pattern(text: str) -> tuple[str, ...]:
    """A policy path as segments: literal (in normal form), `*` (one segment) or a last `**` (any
    number of segments, none included). Raises PolicyError naming the problem."""
    if not text.startswith("/"):
        raise PolicyError(f"path {text!r} should start with /")
    parts = text.split("/")[1:]
    if parts and parts[-1] == "":
        parts = parts[:-1]
    out: list[str] = []
    for index, part in enumerate(parts):
        if part == "**":
            if index != len(parts) - 1:
                raise PolicyError(f"path {text!r}: ** may only end a path")
        elif part == "*":
            pass
        elif "*" in part:
            raise PolicyError(f"path {text!r}: * stands for a whole segment, as in /v1/*/items")
        elif part == "":
            raise PolicyError(f"path {text!r} holds an empty segment (//)")
        else:
            try:
                part = _segment(part)
            except PathError as err:
                raise PolicyError(f"path {text!r}: {err}") from None
        out.append(part)
    return tuple(out)


def path_matches(pattern: tuple[str, ...], segments: tuple[str | None, ...]) -> bool:
    """Whether a request path's segments match a policy path's."""
    for index, p in enumerate(pattern):
        if p == "**":
            return True
        if index >= len(segments):
            return False
        if p != "*" and segments[index] != p:
            return False
    return len(pattern) == len(segments)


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
        if detail.lower() in BROKER_SETS or detail.lower() in NEVER_SENT:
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
            "paths",
            "rate_limit",
            "sign",
            "key_encoding",
            "allow_generate",
            "confirm",
            "store",
            "aws_secret_id",
            "aws_json_key",
        },
    )
    hosts = _strings(where, "hosts", raw.get("hosts", []))
    for h in hosts:
        _host_pattern(where, h)
    methods = tuple(m.upper() for m in _strings(where, "methods", raw.get("methods", ["GET"])))
    bad = sorted(set(methods) - METHODS)
    if bad:
        raise PolicyError(f"{where}: unknown method(s) {', '.join(bad)}")
    placements = tuple(
        _placement(where, p) for p in _strings(where, "placements", raw.get("placements", []))
    )
    paths = _strings(where, "paths", raw.get("paths", []))
    for p in paths:
        try:
            path_pattern(p)
        except PolicyError as err:
            raise PolicyError(f"{where}: {err}") from None
    confirm = raw.get("confirm", "never")
    if confirm not in CONFIRM:
        raise PolicyError(f"{where}: confirm should be one of {', '.join(CONFIRM)}")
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
        paths=paths,
        rate_limit=rate,
        sign=sign,
        key_encoding=key_encoding,
        allow_generate=allow_generate,
        confirm=confirm,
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
            "request_headers",
            "confirm_timeout_seconds",
            "no_secret_rate_limit",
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
        _host_pattern("allowed_hosts", h)
    allow_private = _strings("policy", "allow_private", raw.get("allow_private", []))
    for entry in allow_private:
        if "/" in entry or _is_ip(entry):
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError as err:
                raise PolicyError(f"allow_private: not a network: {entry!r}") from err
        else:
            _host_pattern("allow_private", entry)
    headers = tuple(
        h.lower() for h in _strings("policy", "response_headers", raw.get("response_headers", []))
    )
    if set(headers) & NEVER_RETURNED:
        raise PolicyError(f"response_headers: never returned: {', '.join(sorted(NEVER_RETURNED))}")
    request_headers = tuple(
        h.lower() for h in _strings("policy", "request_headers", raw.get("request_headers", []))
    )
    for h in request_headers:
        if not HEADER_NAME.match(h):
            raise PolicyError(f"request_headers: not a header name: {h!r}")
        if h in BROKER_SETS:
            raise PolicyError(f"request_headers: the broker sets {h} itself")
        if h in NEVER_SENT:
            raise PolicyError(f"request_headers: {h} is never sent: {NEVER_SENT[h]}")
    numbers = {}
    for key, default, low, high in (
        ("max_response_bytes", 65536, 1024, 10 * 1024 * 1024),
        ("timeout_seconds", 20.0, 1, 300),
        ("max_redirects", 5, 0, 20),
        ("confirm_timeout_seconds", 120, 1, 1800),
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
    # Absent, the built-in default: a policy written before the key existed reads as the same
    # data, so its approval still holds.
    no_secret_rate = raw.get("no_secret_rate_limit", NO_SECRET_RATE_LIMIT)
    if not (isinstance(no_secret_rate, str) and RATE.match(no_secret_rate)):
        raise PolicyError("policy: no_secret_rate_limit should look like 60/minute")
    return Policy(
        secrets=secrets,
        allowed_hosts=allowed_hosts,
        allow_private=allow_private,
        ca_file=ca_file,
        max_response_bytes=int(numbers["max_response_bytes"]),
        timeout_seconds=float(numbers["timeout_seconds"]),
        max_redirects=int(numbers["max_redirects"]),
        response_headers=headers,
        request_headers=request_headers,
        confirm_timeout_seconds=float(numbers["confirm_timeout_seconds"]),
        no_secret_rate_limit=no_secret_rate,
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
    "request_headers",
    "confirm_timeout_seconds",
    "no_secret_rate_limit",
)


def _value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return repr(value)
    if isinstance(value, str):
        # JSON's escapes are TOML's, but JSON leaves DEL unescaped and TOML forbids it.
        return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")
    if isinstance(value, list | tuple):
        return "[" + ", ".join(_value(v) for v in value) + "]"
    raise PolicyError(f"cannot write {type(value).__name__} to the policy")


def dump(raw: dict[str, Any]) -> str:
    """The TOML text of a policy's data (the subset of TOML a policy uses). Raises PolicyError
    rather than return text that would not load as the same policy."""
    parse(raw)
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
    text = "\n".join(lines) + "\n"
    try:
        text.encode("utf-8")
        written = tomllib.loads(text)
    except (UnicodeEncodeError, tomllib.TOMLDecodeError):
        raise PolicyError("the policy holds text that cannot be written as TOML") from None
    if parse(written) != parse(raw):
        raise PolicyError("the policy would not read back as written")
    return text
