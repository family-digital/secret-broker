"""Tests for the leak check. They build their own term lists, so no private term is needed.

The check comes with no term list: it reads the hash files it is given (`--terms`, or
`LEAK_TERMS`). Strings that the check would flag are built from pieces, so this file stays clean
under it.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parent.parent / "leak_check.py"
ROOT = TOOL.parent.parent
spec = importlib.util.spec_from_file_location("leak_check", TOOL)
assert spec and spec.loader
leak_check = importlib.util.module_from_spec(spec)
sys.modules["leak_check"] = leak_check
spec.loader.exec_module(leak_check)

SALT = b"test-salt-123456"
TERMS = {"acmecorp", "wile e coyote", "roadrunner"}


@pytest.fixture
def digests() -> set[str]:
    return {leak_check.digest(SALT, leak_check.normalize(t)) for t in TERMS}


def rules(text: str, digests: set[str]) -> list[str]:
    return [f.rule for f in leak_check.check_text("f", text, [(SALT, digests)])]


@pytest.mark.parametrize(
    "text",
    [
        "AcmeCorp shipped it",
        "ACMECORP",
        "Wile E. Coyote",
        "wile-e-coyote",
        "the Roadrunner.example host",
        "github.com/acmecorp/other-repo",
    ],
)
def test_private_terms_are_found_in_any_spelling(text: str, digests: set[str]) -> None:
    assert rules(text, digests) == ["private term"]


@pytest.mark.parametrize(
    "text",
    [
        "secret-broker",
        "the secret broker and its secrets",
        "a broker for rockets",
        "acme corp",  # a single-token term is not matched across two tokens
        "the acme company",
        "coyote",
        "road runner",
    ],
)
def test_allowed_text_is_clean(text: str, digests: set[str]) -> None:
    assert rules(text, digests) == []


# The licensor's allowances, shown on an invented licensor whose short name is on the list, and
# whose repository on GitHub is `<short name>/widget`.
NAME = "north" + "wind"
INVENTED = {
    "ALLOWED_RUNS": ((NAME, "foundation"),),
    "ALLOWED_DOMAINS": ((NAME, "org"),),
    "ALLOWED_REPOSITORIES": ((NAME, "widget"),),
    "ALLOWED_MAILBOXES": frozenset({"security@" + NAME + ".org", "support" + "@github.com"}),
}


@pytest.fixture
def invented(monkeypatch: pytest.MonkeyPatch) -> set[str]:
    for key, value in INVENTED.items():
        monkeypatch.setattr(leak_check, key, value)
    return {leak_check.digest(SALT, t) for t in (*TERMS, NAME)}


@pytest.mark.parametrize(
    "text",
    [
        "Copyright (c) 2026 Northwind Foundation",
        "Licensor: Northwind Foundation",
        "published by Northwind Foundation, a nonprofit.",
        "https://" + NAME + ".org/about",
        "see " + NAME + ".org.",
        "(" + NAME + ".org)",
        "report it to security@" + NAME + ".org",
        "https://github.com/" + NAME + "/widget",
        "git clone https://github.com/" + NAME + "/widget.git",
        "fixed in " + NAME + "/widget#24.",
        "[Issues](https://github.com/" + NAME + "/widget/issues)",
    ],
)
def test_the_licensors_name_domain_mailbox_and_repository_are_allowed(
    text: str, invented: set[str]
) -> None:
    assert rules(text, invented) == []


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("Northwind alone", ["private term"]),
        ("Northwind Inc.", ["private term"]),
        ("a northwind product", ["private term"]),
        (NAME + "/other-repo", ["private term"]),
        (NAME + ".ai", ["private term"]),
        ("https://www." + NAME + ".org/about", ["private term"]),  # a subdomain of the website
        ("api." + NAME + ".org", ["private term"]),
        (NAME + ".org.attacker.example", ["private term"]),
        (NAME + ".com", ["private term"]),
        ("mail someone" + "@" + NAME + ".org today", ["email address"]),
        ("mail it.security" + "@" + NAME + ".org today", ["email address"]),
        ("https://github.com/" + NAME, ["private term"]),  # the owner alone
        (NAME + "/widget-internal", ["private term"]),  # another repository
        (NAME + "/widget_2", ["private term"]),
        ("my-" + NAME + "/widget", ["private term"]),
    ],
)
def test_the_licensors_short_name_and_other_hosts_stay_forbidden(
    text: str, found: list[str], invented: set[str]
) -> None:
    assert rules(text, invented) == found


def test_the_repository_passes_a_list_that_holds_the_licensors_words() -> None:
    """A maintainer whose list holds the licensor's words, but for the last, and its domain's first
    word: every file here (the licence, the security policy, the README and pyproject.toml's
    addresses among them) still passes, and the short name alone does not."""
    words = leak_check.LICENSOR.lower().split()
    short = " ".join(words[:-1])
    domain_word = leak_check.LICENSOR_DOMAIN.split(".")[0]
    terms = {leak_check.digest(SALT, t) for t in (short, domain_word)}
    files = leak_check.walk(ROOT)
    assert {"LICENSE", "SECURITY.md", "README.md", "pyproject.toml"} <= {p.name for p in files}
    for path in files:
        text = leak_check.read_text(path)
        if text is not None:
            assert [str(f) for f in leak_check.check_text(path.name, text, [(SALT, terms)])] == []
    assert rules(short.title() + " alone", terms) == ["private term"]
    assert rules("github.com/" + short.replace(" ", "-"), terms) == ["private term"]


@pytest.mark.parametrize(
    "text",
    [
        "arn:aws:iam::" + "210987654321" + ":role/deploy",
        "aws_account_id = " + '"210987654321"',
        "AccountId: " + "210987654321",
        "--profile " + "210987654321" + "_Admin",
        "210987654321" + ".dkr.ecr.us-east-1.amazonaws.com/app:1",
        "https://sqs.us-east-1.amazonaws.com/" + "210987654321" + "/jobs",
    ],
)
def test_account_ids_in_context(text: str, digests: set[str]) -> None:
    assert rules(text, digests) == ["cloud account id"]


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("open /" + "Users/someone/file", "home directory path"),
        ("mail someone" + "@corp.dev today", "email address"),
        ("mail git.admin" + "@corp.dev today", "email address"),
        ("mail someone" + "@github.com today", "email address"),
        ("Signed-off-by: Some One <1234+someone" + "@users.noreply.github.com>", "email address"),
        ("server at 8.8." + "4.4", "public IPv4 address"),
        ("instance i-0abc123" + "def4567890 runs", "cloud resource id"),
    ],
)
def test_pattern_rules(text: str, rule: str, digests: set[str]) -> None:
    assert rules(text, digests) == [rule]


@pytest.mark.parametrize(
    "text",
    [
        "arn:aws:iam::123456789012:role/example",  # the documented example account
        "account 111122223333 in the docs",
        "a timestamp 1764720000000 and an id 210987654321 in a log line",
        "sha256:3d3c42e5aac5ba805825da76410c181273ba90b1aa",
        "docs at 192.0.2.10, 198.51.100.7 and 203.0.113.99",
        "private 10.1.2.3 172.16.0.1 192.168.1.1 127.0.0.1 169.254.169.254",
        "version 1.2.300.4",
        "write to someone@example.com or ops@api.example.org",
        "Signed-off-by: dependabot[bot] <support" + "@github.com>",
        "Author: dependabot[bot] <49699333+dependabot[bot]" + "@users.noreply.github.com>",
        "Co-Authored-By: Someone <someone" + "@corp.dev>",
        "/home/runner/work is fine",
        "KexAlgorithms sntrup761x25519-sha512" + "@openssh.com",
        "git clone git" + "@github.com:acme/app.git",
        "Bumps react-query" + "@5.108.4 and python-dateutil" + "@2.9.0.post0",
    ],
)
def test_safe_text_is_clean(text: str, digests: set[str]) -> None:
    assert rules(text, digests) == []


def test_the_allow_marker_exempts_patterns_but_never_terms(digests: set[str]) -> None:
    marker = "  # leak-check: " + "allow-pattern"
    oid = '"1.3.' + '101.112": "Ed25519",'
    assert rules(oid + marker, digests) == []
    assert rules(oid, digests) == ["public IPv4 address"]
    assert rules("AcmeCorp" + marker, digests) == ["private term"]


def test_hash_file_round_trip(tmp_path: Path) -> None:
    terms = tmp_path / "terms.txt"
    terms.write_text("# comment\nAcmeCorp\n\nwile-e-coyote\n", encoding="utf-8")
    hashes = tmp_path / "hashes"
    hashes.write_text(leak_check.hash_terms(terms), encoding="utf-8")
    salt, digests = leak_check.load_hashes(hashes)
    assert len(salt) == 16
    assert digests == {leak_check.digest(salt, t) for t in ("acmecorp", "wile e coyote")}
    assert "acme" not in hashes.read_text(encoding="utf-8").lower()


# The tests below name their files relative to their own folder: on Windows that folder is under
# the user's profile, and its full path would be a home directory path, a finding of its own.


def test_a_directory_outside_git_is_walked(tmp_path: Path) -> None:
    (tmp_path / "app" / "src").mkdir(parents=True)
    (tmp_path / "app" / "node_modules").mkdir()
    (tmp_path / "app" / "src" / "a.js").write_text("const host = '8.8." + "8.8';\n")
    (tmp_path / "app" / "node_modules" / "b.js").write_text("const host = '8.8." + "8.8';\n")
    run = subprocess.run(
        [sys.executable, str(TOOL), "app"], capture_output=True, text=True, cwd=tmp_path
    )
    assert run.returncode == 1
    lines = run.stdout.splitlines()
    assert len(lines) == 1
    assert lines[0].endswith("a.js:1: public IPv4 address: 8.8." + "8.8")


def test_no_term_list_comes_with_the_tool() -> None:
    assert not hasattr(leak_check, "HASH_FILE")
    assert "leak_terms" not in TOOL.read_text(encoding="utf-8")
    hash_files = [p for p in leak_check.walk(ROOT) if p.suffix == ".sha256"]
    assert hash_files == [], "no hash file of terms is in the repository"


def test_the_terms_are_the_files_given_else_those_the_variable_names(tmp_path: Path) -> None:
    a, b = tmp_path / "a.sha256", tmp_path / "b.sha256"
    named = {"LEAK_TERMS": f"{a}{os.pathsep}{b}"}
    assert leak_check.term_files([a], named) == [a]
    assert leak_check.term_files([], named) == [a, b]
    assert leak_check.term_files([], {}) == []
    assert leak_check.term_files([], {"LEAK_TERMS": ""}) == []


def test_terms_come_from_each_hash_file_given_and_none_without_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("one.txt").write_text("AcmeCorp\n")
    Path("two.txt").write_text("Roadrunner\n")
    one, two = Path("one.sha256"), Path("two.sha256")
    one.write_text(leak_check.hash_terms(Path("one.txt")))
    two.write_text(leak_check.hash_terms(Path("two.txt")))
    page = Path("page.js")
    page.write_text("AcmeCorp and the Roadrunner, at 8.8." + "4.4\n")

    def found(*terms: Path) -> list[str]:
        return [f"{f.rule}: {f.text}" for f in leak_check.check([page], None, terms)]

    ip = "public IPv4 address: 8.8." + "4.4"
    assert found(one, two) == ["private term: acmecorp", "private term: roadrunner", ip]
    assert found(one) == ["private term: acmecorp", ip]
    assert found() == [ip], "no list given: the other rules alone"
    listed = leak_check.check([one, page], None, [one])
    where = [f.where.rsplit("/", 1)[-1] for f in listed]
    assert where == ["page.js:1", "page.js:1"], "a list is no text"


def test_the_command_takes_terms_by_flag_or_variable_and_says_when_it_has_none(
    tmp_path: Path,
) -> None:
    (tmp_path / "terms.txt").write_text("AcmeCorp\n")
    hashes = tmp_path / "terms.sha256"
    hashes.write_text(leak_check.hash_terms(tmp_path / "terms.txt"))
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.js").write_text("const owner = 'AcmeCorp';\n")
    env = {k: v for k, v in os.environ.items() if k != "LEAK_TERMS"}

    def run(*args: str, **more: str) -> subprocess.CompletedProcess[str]:
        command = [sys.executable, str(TOOL), *args, "app"]
        return subprocess.run(
            command, capture_output=True, text=True, env={**env, **more}, cwd=tmp_path
        )

    flagged = run("--terms", str(hashes))
    assert flagged.returncode == 1
    assert flagged.stdout.split("\n")[0].endswith("a.js:1: private term: acmecorp")
    named = run(LEAK_TERMS=str(hashes))
    assert (named.returncode, named.stdout) == (flagged.returncode, flagged.stdout)
    bare = run()
    assert bare.returncode == 0
    assert "no private terms given (--terms or LEAK_TERMS)" in bare.stderr
