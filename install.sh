#!/bin/sh
# Install secret-broker from this folder into a virtual environment of its own, with exactly the
# packages in uv.lock, each checked against its hash, and its wheel built by hatchling, also by hash.
#
#   sh install.sh [--aws] [--venv DIR] [--bin DIR]
#
#   --aws       also install the aws store's package (boto3), from the lock's `aws` extra
#   --venv DIR  where to install; made afresh each time (default ~/.local/share/secret-broker)
#   --bin DIR   where to link the `secret-broker` command (default ~/.local/bin)
#
# Needs uv and Python 3.12 or later; set UV_PYTHON to choose the Python. In order, it:
#   1. exports the locked set and the build backend from uv.lock, with hashes (uv export --locked);
#   2. builds the broker's wheel with nothing but that backend (uv build --require-hashes);
#   3. fetches every package into a scratch environment, each file checked against its hash
#      (uv pip sync --require-hashes), so that a refused file or a failed download leaves an
#      earlier install as it was;
#   4. makes the install's environment afresh (uv venv --clear, which will not clear a folder that
#      is not a virtual environment), puts the same set and the wheel in it, and checks that every
#      package's dependencies are there (uv pip check);
#   5. links the command into the --bin folder.
# Run it again to update.
set -eu

usage() { sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; }
fail() {
	echo "install.sh: $*" >&2
	exit 1
}

here=$(cd "$(dirname "$0")" && pwd)
extra=""
venv="${XDG_DATA_HOME:-$HOME/.local/share}/secret-broker"
bin="${XDG_BIN_HOME:-$HOME/.local/bin}"
while [ $# -gt 0 ]; do
	case "$1" in
	--aws) extra="aws" ;;
	--venv | --bin)
		[ $# -ge 2 ] && [ -n "$2" ] || fail "$1 needs a folder"
		if [ "$1" = --venv ]; then venv=$2; else bin=$2; fi
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*) fail "unknown argument $1 (see --help)" ;;
	esac
	shift
done
case "$venv" in /*) ;; *) venv="$PWD/$venv" ;; esac
case "$bin" in /*) ;; *) bin="$PWD/$bin" ;; esac

command -v uv >/dev/null 2>&1 || fail "needs uv: https://docs.astral.sh/uv/"
target="$venv/bin/secret-broker"
link="$bin/secret-broker"
if [ -e "$link" ] || [ -L "$link" ]; then
	[ "$(readlink "$link" || true)" = "$target" ] ||
		fail "$link is already there and is not this install's link; remove it first" \
			"(from \`uv tool install\`: \`uv tool uninstall secret-broker\`)"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM
cd "$here"

uv export --quiet --locked --no-dev --no-emit-project --hashes ${extra:+--extra "$extra"} \
	--output-file "$tmp/requirements.txt"
uv export --quiet --locked --only-group build --no-emit-project --hashes \
	--output-file "$tmp/requirements-build.txt"
uv build --quiet --wheel --build-constraints "$tmp/requirements-build.txt" --require-hashes \
	--out-dir "$tmp/dist" .
uv venv --quiet "$tmp/venv"
uv pip sync --quiet --python "$tmp/venv" --require-hashes "$tmp/requirements.txt"

uv venv --quiet --clear "$venv"
uv pip sync --quiet --python "$venv" --require-hashes "$tmp/requirements.txt"
uv pip install --quiet --python "$venv" --no-deps "$tmp"/dist/secret_broker-*.whl
uv pip check --quiet --python "$venv"

mkdir -p "$bin"
ln -sf "$target" "$link"
echo "secret-broker $("$target" --version) is installed in $venv${extra:+ (with the $extra extra)}"
echo "and linked as $link"
case ":$PATH:" in *":$bin:"*) ;; *) echo "($bin is not on your PATH: add it, or use the full path)" ;; esac
