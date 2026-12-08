"""The package's own metadata: the version the command prints, and what builds the wheel."""

from __future__ import annotations

import tomllib
from importlib.metadata import version
from pathlib import Path

import pytest

from secret_broker import cli

PYPROJECT = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())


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
