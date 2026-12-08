"""Tests for the archive check, on archives made here: no build, no network."""

from __future__ import annotations

import importlib.util
import io
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parent.parent / "check_dist.py"
ROOT = TOOL.parent.parent
spec = importlib.util.spec_from_file_location("check_dist", TOOL)
assert spec and spec.loader
check_dist = importlib.util.module_from_spec(spec)
sys.modules["check_dist"] = check_dist
spec.loader.exec_module(check_dist)

LICENCE = (ROOT / "LICENSE").read_bytes()
INFO = "secret_broker-0.1.0.dist-info"
TOP = "secret_broker-0.1.0"
METADATA = b"Metadata-Version: 2.4\nName: secret-broker\nLicense-File: LICENSE\n"


def wheel(dist: Path, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(dist / "secret_broker-0.1.0-py3-none-any.whl", "w") as out:
        for name, data in files.items():
            out.writestr(name, data)


def sdist(dist: Path, files: dict[str, bytes]) -> None:
    with tarfile.open(dist / "secret_broker-0.1.0.tar.gz", "w:gz") as out:
        for name, data in files.items():
            member = tarfile.TarInfo(f"{TOP}/{name}")
            member.size = len(data)
            out.addfile(member, io.BytesIO(data))


GOOD_WHEEL = {
    "secret_broker/__init__.py": b"",
    f"{INFO}/METADATA": METADATA,
    f"{INFO}/licenses/LICENSE": LICENCE,
    f"{INFO}/RECORD": b"",
}
GOOD_SDIST = {
    "PKG-INFO": METADATA,
    "pyproject.toml": b"",
    "LICENSE": LICENCE,
    "README.md": b"",
    "install.sh": b"",
    "src/secret_broker/__init__.py": b"",
    "tests/separated/run.sh": b"",
}


def problems(tmp_path: Path, wheel_files: dict[str, bytes], sdist_files: dict[str, bytes]):
    wheel(tmp_path, wheel_files)
    sdist(tmp_path, sdist_files)
    return check_dist.check(tmp_path)


def test_archives_with_the_licence_and_nothing_else_pass(tmp_path: Path) -> None:
    assert problems(tmp_path, GOOD_WHEEL, GOOD_SDIST) == []


@pytest.mark.parametrize(
    ("change", "found"),
    [
        ({f"{INFO}/licenses/LICENSE": None}, "no secret_broker-0.1.0.dist-info/licenses/LICENSE"),
        ({f"{INFO}/licenses/LICENSE": b"MIT License\n"}, "is not the repository's LICENSE"),
        ({f"{INFO}/METADATA": b"Name: secret-broker\n"}, "METADATA does not name LICENSE"),
        ({"tools/leak_check.py": b""}, "tools/leak_check.py is neither the package"),
        ({"secret_broker/ca.pem": b""}, "secret_broker/ca.pem must not be in it"),
    ],
)
def test_a_wheel_without_its_licence_or_with_more_fails(
    tmp_path: Path, change: dict[str, bytes | None], found: str
) -> None:
    files = {**GOOD_WHEEL, **change}
    files = {k: v for k, v in files.items() if v is not None}
    assert [p for p in problems(tmp_path, files, GOOD_SDIST) if found in p] != []


@pytest.mark.parametrize(
    ("change", "found"),
    [
        ({"LICENSE": None}, "no LICENSE"),
        ({"LICENSE": b"MIT License\n"}, "LICENSE is not the repository's"),
        ({"tools/leak_check.py": b""}, "tools/leak_check.py is not on the sdist include list"),
        ({".github/workflows/ci.yml": b""}, ".github/workflows/ci.yml is not on the sdist"),
        ({"DECISIONS.md": b""}, "DECISIONS.md is not on the sdist include list"),
        ({"tests/server.key": b""}, "tests/server.key must not be in it"),
        ({"docs/ca.pem": b""}, "docs/ca.pem must not be in it"),
        ({"secrets.enc.json": b"{}"}, "secrets.enc.json must not be in it"),
        ({"src/.env.local": b""}, "src/.env.local must not be in it"),
    ],
)
def test_a_source_archive_without_its_licence_or_with_a_stray_file_fails(
    tmp_path: Path, change: dict[str, bytes | None], found: str
) -> None:
    files = {**GOOD_SDIST, **change}
    files = {k: v for k, v in files.items() if v is not None}
    assert [p for p in problems(tmp_path, GOOD_WHEEL, files) if found in p] != []


def test_one_wheel_and_one_source_archive(tmp_path: Path) -> None:
    sdist(tmp_path, GOOD_SDIST)
    assert check_dist.check(tmp_path) == [
        f"{tmp_path}: 0 wheels and 1 source archives, not one of each"
    ]


def test_the_command_exits_1_on_a_problem(tmp_path: Path) -> None:
    wheel(tmp_path, GOOD_WHEEL)
    sdist(tmp_path, {**GOOD_SDIST, "tools/leak_check.py": b""})
    run = subprocess.run([sys.executable, str(TOOL), str(tmp_path)], capture_output=True, text=True)
    assert run.returncode == 1
    assert "tools/leak_check.py is not on the sdist include list" in run.stdout
