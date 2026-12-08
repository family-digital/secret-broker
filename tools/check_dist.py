#!/usr/bin/env python3
"""Check the built wheel and source archive before anyone relies on them.

    python3 tools/check_dist.py DIST_DIR

DIST_DIR holds one wheel and one source archive (`uv build`). The check fails when:

- either lacks LICENSE, byte for byte the repository's: the wheel in its `.dist-info/licenses/`,
  its METADATA naming it (`License-File: LICENSE`); the source archive at its top;
- the wheel holds anything but the package and its `.dist-info`;
- the source archive holds a file outside pyproject.toml's `[tool.hatch.build.targets.sdist]`
  `include` list (and `pyproject.toml`, `.gitignore` and `PKG-INFO`, which hatchling always adds);
- either holds a file shaped like a key, an environment file or the encrypted store (`*.pem`,
  `*.key`, `.env`, `secrets.enc.json`), whatever list let it in.

Only the Python standard library is used, so it runs anywhere without installing anything.
"""

from __future__ import annotations

import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
# What hatchling puts in every source archive, whatever the include list says.
ALWAYS_IN_SDIST = frozenset({"pyproject.toml", ".gitignore", "PKG-INFO"})


def forbidden(name: str) -> bool:
    """A file no archive may hold: a key, an environment file or the encrypted store."""
    base = PurePosixPath(name).name
    return (
        base.endswith((".pem", ".key"))
        or base in {".env", "secrets.enc.json"}
        or base.startswith(".env.")
    )


def check_wheel(path: Path, package: str, licence: bytes) -> list[str]:
    problems: list[str] = []
    with zipfile.ZipFile(path) as wheel:
        names = [n for n in wheel.namelist() if not n.endswith("/")]
        info = sorted({n.split("/")[0] for n in names if n.split("/")[0].endswith(".dist-info")})
        if len(info) != 1:
            return [f"{path.name}: {len(info)} .dist-info folders, not one"]
        problems += [
            f"{path.name}: {n} is neither the package nor its .dist-info"
            for n in names
            if n.split("/")[0] not in {package, info[0]}
        ]
        problems += [f"{path.name}: {n} must not be in it" for n in names if forbidden(n)]
        licence_path = f"{info[0]}/licenses/LICENSE"
        if licence_path not in names:
            problems.append(f"{path.name}: no {licence_path}")
        elif wheel.read(licence_path) != licence:
            problems.append(f"{path.name}: {licence_path} is not the repository's LICENSE")
        metadata = wheel.read(f"{info[0]}/METADATA").decode("utf-8").splitlines()
        if "License-File: LICENSE" not in metadata:
            problems.append(f"{path.name}: METADATA does not name LICENSE (License-File)")
    return problems


def check_sdist(path: Path, include: list[str], licence: bytes) -> list[str]:
    problems: list[str] = []
    allowed = [p.strip("/") for p in include]
    with tarfile.open(path) as sdist:
        files = [m for m in sdist.getmembers() if m.isfile()]
        tops = {PurePosixPath(m.name).parts[0] for m in files}
        if len(tops) != 1:
            return [f"{path.name}: {len(tops)} top folders, not one"]
        top = tops.pop()
        found_licence = False
        for member in files:
            name = PurePosixPath(member.name).relative_to(top).as_posix()
            if forbidden(name):
                problems.append(f"{path.name}: {name} must not be in it")
            elif name not in ALWAYS_IN_SDIST and not any(
                name == p or name.startswith(p + "/") for p in allowed
            ):
                problems.append(f"{path.name}: {name} is not on the sdist include list")
            if name == "LICENSE":
                found_licence = True
                data = sdist.extractfile(member)
                if data is None or data.read() != licence:
                    problems.append(f"{path.name}: LICENSE is not the repository's")
        if not found_licence:
            problems.append(f"{path.name}: no LICENSE")
    return problems


def check(dist: Path, root: Path = ROOT) -> list[str]:
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    targets = pyproject["tool"]["hatch"]["build"]["targets"]
    package = PurePosixPath(targets["wheel"]["packages"][0]).name
    licence = (root / "LICENSE").read_bytes()
    wheels = sorted(dist.glob("*.whl"))
    sdists = sorted(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        return [f"{dist}: {len(wheels)} wheels and {len(sdists)} source archives, not one of each"]
    return check_wheel(wheels[0], package, licence) + check_sdist(
        sdists[0], targets["sdist"]["include"], licence
    )


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: check_dist.py DIST_DIR", file=sys.stderr)
        return 2
    problems = check(Path(argv[0]))
    for problem in problems:
        print(problem)
    if problems:
        print(f"check_dist: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print("check_dist: the wheel and the source archive carry LICENSE, and nothing stray")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
