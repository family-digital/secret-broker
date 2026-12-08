"""The package's own metadata: the version the command prints, what builds the wheel, and the
licence it names."""

from __future__ import annotations

import tomllib
from importlib.metadata import version
from pathlib import Path

import pytest

from secret_broker import cli

ROOT = Path(__file__).parents[1]
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())


def test_version_is_the_package_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        cli.main(["--version"])
    assert stopped.value.code == 0
    printed = capsys.readouterr().out.strip()
    assert printed == PYPROJECT["project"]["version"]
    assert printed == version("secret-broker")


def test_the_locked_build_group_is_the_build_backend() -> None:
    # install.sh builds the wheel with the `build` group's locked, hashed packages as constraints
    # (--require-hashes): the group must ask for what [build-system] asks for.
    assert PYPROJECT["dependency-groups"]["build"] == PYPROJECT["build-system"]["requires"]


def test_the_licence_names_this_software_and_the_package_names_the_licence() -> None:
    # LICENSE is family-digital/launchpad-tracker's word for word but for the Commons Clause's
    # `Software:` line, which names this project (it named the tracker's until 2026-12-08). The
    # package's metadata names the same licence and file, and its author is the Licensor.
    fields = dict(
        line.split(": ", 1)
        for line in (ROOT / "LICENSE").read_text().splitlines()
        if line.startswith(("Software: ", "License: ", "Licensor: "))
    )
    project = PYPROJECT["project"]
    assert fields == {
        "Software": project["name"],
        "License": "MIT License",
        "Licensor": project["authors"][0]["name"],
    }
    assert project["license"] == "LicenseRef-MIT-Commons-Clause"
    assert project["license-files"] == ["LICENSE"]
