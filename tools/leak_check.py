#!/usr/bin/env python3
"""Check that nothing private reaches this repository.

The repository is meant to be published. This check fails when a file (its path or its text),
or a commit message, contains:

- a term from a private list (names of people, organizations, products, repositories, hosts and
  account ids that must not appear), read from the hash files given (`--terms FILE`, or the
  `LEAK_TERMS` variable: paths joined by the system's path separator). None comes with this tool:
  a list of short names, even hashed, is found again by hashing a dictionary of names with its
  salt, so whoever keeps the list keeps it outside the repository it checks. Without one, every
  other rule still runs;
- a cloud account id in context: in an ARN, after a word such as "account" or "--profile", or in
  an ``amazonaws.com`` host name or path. The documented example ids are allowed;
- a home-directory path on macOS or Windows;
- an email address outside the reserved example domains (SSH algorithm names such as
  `name@openssh.com`, the `git@host` user of SSH remotes and a package at its version,
  `name@version`, are not addresses);
- a public IPv4 address (documentation, private, loopback and link-local ranges are allowed);
- a cloud resource id shaped like an instance, volume or network id.

The licensor's legal name, its website's domain (as a whole host name), its published security
mailbox, and the GitHub addresses (`owner/name`, as a whole name) of this repository and of the
one it came from are allowed, even when a word of them is on a private list. A line marked
``leak-check: allow-pattern`` is exempt from the pattern rules (never from the private terms).

Usage:
    python3 tools/leak_check.py                  # every tracked and untracked, not ignored, file
    python3 tools/leak_check.py PATH ...         # only these files or directories (recursively)
    python3 tools/leak_check.py --terms HASHES   # also the private terms in this hash file
    python3 tools/leak_check.py --commits A..B   # also the messages of the commits in A..B
    python3 tools/leak_check.py hash TERMS_FILE  # print a new hash file for a list of terms

Only the Python standard library is used, so it runs anywhere without installing anything.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import os
import re
import secrets
import subprocess
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Where the hash files of the private terms are named when no `--terms` is given.
TERMS_VARIABLE = "LEAK_TERMS"

# The longest phrase, in tokens, that the hashed list can hold.
MAX_PHRASE = 3

TOKEN = re.compile(r"[a-z0-9]+")

# A twelve-digit number in a place where it is a cloud account id.
_ID = r"(?<![0-9])([0-9]{12})(?![0-9])"
ACCOUNT_IDS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:" + _ID,
        r"(?:account|owner)[a-z_ -]{0,12}[\"']?\s*[:=]?\s*[\"']?" + _ID,
        r"--profile[= ]+\S*?" + _ID,
        _ID + r"(?=\.[a-z0-9.-]*amazonaws\.com)",
        r"amazonaws\.com(?:\.cn)?/" + _ID,
    )
)
# Account ids that cloud documentation uses in its examples, which name no one's account.
EXAMPLE_ACCOUNT_IDS = {"123456789012", "111122223333", "444455556666"}

HOME_PATH = re.compile("/" + "Users/|[A-Za-z]:" + r"\\" + "Users" + r"\\")
# A domain ends in a name of letters, so a package at its version (`name@version`, the version
# in digits, as Dependabot writes it) is no address.
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63})(?![A-Za-z0-9-])")
IPV4 = re.compile(r"(?<![0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9.])")
RESOURCE_ID = re.compile(r"\b(?:i|vol|vpc|subnet|sg|eni|ami|snap|igw|nat|rtb)-[0-9a-f]{17}\b")

# Email domains that are reserved for examples (RFC 2606, RFC 6761) and so name nobody.
EXAMPLE_DOMAINS = re.compile(
    r"(?:^|\.)(?:example\.(?:com|org|net)|example|test|invalid|localhost)$", re.IGNORECASE
)
# Things written like an email address that are not anyone's mailbox: SSH algorithm names in
# OpenSSH's namespace (`sntrup761x25519-sha512@openssh.com`) and the `git` user of SSH remotes.
NOT_A_MAILBOX = re.compile(r"^git@|@openssh\.com$", re.IGNORECASE)
# Address ranges that name no one's machine on the internet.
ALLOWED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "255.255.255.255/32",
    )
)
# The licensor, as LICENSE names it, and its website's domain.
LICENSOR = "Family Digital Foundation"
LICENSOR_DOMAIN = "familydigital.org"
# Runs of tokens that are allowed even when part of them is on a private list: the licensor's
# legal name.
ALLOWED_RUNS: tuple[tuple[str, ...], ...] = (tuple(TOKEN.findall(LICENSOR.lower())),)
# Domains, as runs of tokens, that are allowed the same way, but only as the whole host name: not
# where a "." and a letter or digit come right before or after them, so the website's subdomains
# and other domains that share a word with it stay forbidden.
ALLOWED_DOMAINS: tuple[tuple[str, ...], ...] = (tuple(TOKEN.findall(LICENSOR_DOMAIN)),)
# Repositories on GitHub, as `owner/name`: this one, and the one it was split from, which its
# history and decision log name. Allowed the same way, but only as the whole name: not where a "-"
# or "_" and a letter or digit come right before or after, so other repositories stay forbidden.
REPOSITORIES = ("family-digital/secret-broker", "family-digital/launchpad-tracker")
ALLOWED_REPOSITORIES: tuple[tuple[str, ...], ...] = tuple(
    tuple(TOKEN.findall(r)) for r in REPOSITORIES
)
# Mailboxes that are published as an organization's contact, not a person's address: the
# licensor's security mailbox, which SECURITY.md names, and the GitHub service addresses that
# GitHub's bots write in commit trailers (Dependabot's `Signed-off-by`).
ALLOWED_MAILBOXES = frozenset(
    {"security@" + LICENSOR_DOMAIN, "support" + "@github.com", "noreply" + "@github.com"}
)

# A line that holds this marker is exempt from the pattern rules (not from the private terms), for
# a value that only looks like one, such as an OID shaped like an IPv4 address.
ALLOW_PATTERN = "leak-check: allow-pattern"

SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".woff", ".woff2", ".zip"}
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}


@dataclass(frozen=True)
class Finding:
    where: str
    rule: str
    text: str

    def __str__(self) -> str:
        return f"{self.where}: {self.rule}: {self.text}"


# The private terms: each hash file's salt and its digests.
Hashes = list[tuple[bytes, set[str]]]


def load_hashes(path: Path) -> tuple[bytes, set[str]]:
    """The salt and the set of hex digests from the hash file."""
    salt = b""
    digests: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("salt "):
            salt = bytes.fromhex(line.split(" ", 1)[1])
        else:
            digests.add(line)
    if not salt:
        raise SystemExit(f"{path}: no salt line")
    return salt, digests


def digest(salt: bytes, term: str) -> str:
    return hashlib.sha256(salt + term.encode("utf-8")).hexdigest()


def normalize(term: str) -> str:
    """A term as the check sees it: its lowercase tokens, joined by one space.

    'Foo-Bar' and 'foo bar' are the phrase 'foo bar'; 'FooBar' is the single token 'foobar'.
    """
    return " ".join(TOKEN.findall(term.lower()))


def _continued(text: str, start: int, end: int, joiners: str) -> bool:
    """Whether text[start:end] runs on into a longer name: one of `joiners` and a letter or digit
    right before or right after it ("." for a host name)."""
    before = text[max(0, start - 2) : start]
    after = text[end : end + 2]
    return (len(before) == 2 and before[1] in joiners and before[0].isalnum()) or (
        len(after) == 2 and after[0] in joiners and after[1].isalnum()
    )


def allowed_positions(text: str, spans: list[tuple[int, int]], tokens: list[str]) -> set[int]:
    """The positions of tokens that are part of an allowed run."""
    covered: set[int] = set()
    runs = (
        [(run, "") for run in ALLOWED_RUNS]
        + [(run, ".") for run in ALLOWED_DOMAINS]
        + [(run, "-_") for run in ALLOWED_REPOSITORIES]
    )
    for run, joiners in runs:
        n = len(run)
        for i in range(len(tokens) - n + 1):
            if tuple(tokens[i : i + n]) != run:
                continue
            if joiners and _continued(text, spans[i][0], spans[i + n - 1][1], joiners):
                continue
            covered.update(range(i, i + n))
    return covered


def term_files(given: Iterable[Path] = (), env: dict[str, str] | None = None) -> list[Path]:
    """The hash files of the private terms: those given, else those `LEAK_TERMS` names."""
    files = list(given)
    if files:
        return files
    named = (os.environ if env is None else env).get(TERMS_VARIABLE, "")
    return [Path(p) for p in named.split(os.pathsep) if p]


def load_terms(files: Iterable[Path]) -> Hashes:
    """Each hash file's salt and digests."""
    return [load_hashes(path) for path in files]


def term_hits(text: str, hashes: Hashes) -> Iterator[str]:
    lowered = text.lower()
    matches = list(TOKEN.finditer(lowered))
    tokens = [m.group(0) for m in matches]
    covered = allowed_positions(lowered, [m.span() for m in matches], tokens)
    for i in range(len(tokens)):
        for n in range(1, MAX_PHRASE + 1):
            if i + n > len(tokens):
                break
            if all(j in covered for j in range(i, i + n)):
                continue
            phrase = " ".join(tokens[i : i + n])
            if any(digest(salt, phrase) in digests for salt, digests in hashes):
                yield phrase


def public_ipv4(match: re.Match[str]) -> bool:
    octets = [int(g) for g in match.groups()]
    if any(o > 255 for o in octets):
        return False  # not an address, e.g. a version string
    address = ipaddress.ip_address(".".join(map(str, octets)))
    return not any(address in net for net in ALLOWED_NETWORKS)


def account_ids(line: str) -> Iterator[str]:
    seen: set[int] = set()
    for pattern in ACCOUNT_IDS:
        for m in pattern.finditer(line):
            if m.start(1) not in seen and m.group(1) not in EXAMPLE_ACCOUNT_IDS:
                seen.add(m.start(1))
                yield m.group(1)


def check_text(where: str, text: str, hashes: Hashes) -> list[Finding]:
    found: list[Finding] = []
    for number, line in enumerate(text.splitlines(), start=1):
        here = f"{where}:{number}"
        for term in term_hits(line, hashes):
            found.append(Finding(here, "private term", term))
        if ALLOW_PATTERN in line:
            continue  # the pattern rules below; a private term is never allowed
        for account in account_ids(line):
            found.append(Finding(here, "cloud account id", account))
        for m in HOME_PATH.finditer(line):
            found.append(Finding(here, "home directory path", m.group(0)))
        if not line.lower().startswith("co-authored-by:"):
            for m in EMAIL.finditer(line):
                if (
                    not EXAMPLE_DOMAINS.search(m.group(1))
                    and not NOT_A_MAILBOX.search(m.group(0))
                    and m.group(0).lower() not in ALLOWED_MAILBOXES
                ):
                    found.append(Finding(here, "email address", m.group(0)))
        for m in IPV4.finditer(line):
            if public_ipv4(m):
                found.append(Finding(here, "public IPv4 address", m.group(0)))
        for m in RESOURCE_ID.finditer(line):
            found.append(Finding(here, "cloud resource id", m.group(0)))
    return found


def git_files(where: Path) -> list[Path] | None:
    """Files git knows under `where` (tracked, or untracked and not ignored); None outside git."""
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "."],
            cwd=where,
            check=True,
            capture_output=True,
        ).stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None
    return [where / p for p in out.decode("utf-8").split("\0") if p]


def walk(directory: Path) -> list[Path]:
    """Every file under a directory, through git when it is in a repository."""
    listed = git_files(directory)
    if listed is not None:
        return [p for p in listed if p.is_file()]
    files: list[Path] = []
    for base, dirs, names in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        files.extend(Path(base) / n for n in names)
    return files


def expand(paths: Iterable[Path]) -> list[Path]:
    out: list[Path] = []
    for path in paths:
        out.extend(walk(path) if path.is_dir() else [path])
    return out


def read_text(path: Path, skip: Iterable[Path] = ()) -> str | None:
    if path.suffix.lower() in SKIP_SUFFIXES or path.resolve() in {p.resolve() for p in skip}:
        return None
    try:
        data = path.read_bytes()
    except (FileNotFoundError, IsADirectoryError):
        return None
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def commit_messages(span: str) -> Iterable[tuple[str, str]]:
    out = subprocess.run(
        ["git", "log", "--format=%H%x00%B%x00", span],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    parts = out.split("\0")
    for sha, body in zip(parts[0::2], parts[1::2], strict=False):
        sha = sha.strip()
        if sha:
            yield f"commit {sha[:12]}", body


def shown(path: Path) -> str:
    resolved = path.resolve()
    return str(resolved.relative_to(ROOT)) if resolved.is_relative_to(ROOT) else str(path)


def check(paths: Iterable[Path], span: str | None, terms: Iterable[Path] = ()) -> list[Finding]:
    """What the files (and the commit messages in `span`) hold, the private terms those of the
    hash files `terms` (none: no private term is looked for). A hash file is never read as text."""
    files = list(terms)
    hashes = load_terms(files)
    found: list[Finding] = []
    for path in paths:
        name = shown(path)
        found.extend(check_text(f"{name} (path)", name, hashes))
        text = read_text(path, files)
        if text is not None:
            found.extend(check_text(name, text, hashes))
    if span:
        for where, body in commit_messages(span):
            found.extend(check_text(where, body, hashes))
    return found


def hash_terms(terms_file: Path) -> str:
    """A new hash file for the terms in a plain list, one per line, with a fresh salt."""
    salt = secrets.token_bytes(16)
    terms = sorted(
        {
            normalize(line)
            for line in terms_file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        - {""}
    )
    too_long = [t for t in terms if len(t.split()) > MAX_PHRASE]
    if too_long:
        raise SystemExit(f"{len(too_long)} term(s) longer than {MAX_PHRASE} tokens")
    lines = [
        "# Salted SHA-256 of each private term: its lowercase tokens joined by one space.",
        "# Regenerate with: python3 tools/leak_check.py hash TERMS_FILE > HASHES (kept outside"
        " the repository it checks)",
        f"salt {salt.hex()}",
        *sorted(digest(salt, t) for t in terms),
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if argv[:1] == ["hash"]:
        if len(argv) != 2:
            print("usage: leak_check.py hash TERMS_FILE", file=sys.stderr)
            return 2
        sys.stdout.write(hash_terms(Path(argv[1])))
        return 0
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument(
        "paths", nargs="*", type=Path, help="files or directories to check (default: the repo)"
    )
    parser.add_argument(
        "--terms",
        metavar="HASHES",
        type=Path,
        action="append",
        default=[],
        help=f"a hash file of private terms (repeatable; default: those {TERMS_VARIABLE} names)",
    )
    parser.add_argument("--commits", metavar="A..B", help="also check these commit messages")
    args = parser.parse_args(argv)
    paths = expand(args.paths) if args.paths else walk(ROOT)
    terms = term_files(args.terms)
    if not terms:
        print(
            f"leak check: no private terms given (--terms or {TERMS_VARIABLE}): the other rules"
            " alone",
            file=sys.stderr,
        )
    found = check(paths, args.commits, terms)
    for f in found:
        print(f)
    if found:
        print(f"leak check: {len(found)} finding(s)", file=sys.stderr)
        return 1
    print(f"leak check: clean ({len(paths)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
