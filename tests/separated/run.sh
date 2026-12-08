#!/usr/bin/env bash
# The separated-mode check (docs/separated-mode.md), end to end, for the CI job of that name. It
# creates two accounts, installs the broker as root, writes a sudoers rule and starts the broker
# as its own account, so it runs only on a CI runner, as root. Never run it on your own machine.
#
#   sudo env GITHUB_ACTIONS=true bash run.sh SECRET_BROKER_FOLDER UV
set -euo pipefail

if [ "${GITHUB_ACTIONS:-}" != true ] || [ "$(id -u)" != 0 ]; then
	echo "run.sh is for the CI job only, as root: it creates accounts and changes sudoers" >&2
	exit 2
fi
src=$(cd "$1" && pwd)
uv=$2
here="$src/tests/separated"
opt=/opt/secret-broker
home=$opt/home
ci=/opt/sb-ci
launch=$opt/launch
agent=sbagent
# The broker's account has no keychain for the audit log's anchor; the agent's account
# can neither read nor write the log, which is what the anchor would guard.
serve="serve --audit-anchor none"

step() { printf '\n== %s\n' "$*"; }
as_broker() { sudo -u secret-broker "$launch" "$@"; }

step "the accounts: the broker's, and the agent's (not an administrator)"
useradd --system --user-group --no-create-home --home-dir "$home" --shell /usr/sbin/nologin \
	secret-broker
useradd --create-home --shell /bin/bash "$agent"

step "the install, owned by root: install.sh into $opt, Python from the system"
echo "umask before: $(umask)"
umask 022 # install.sh makes folders with the caller's umask: one open to others is a way in
# GitHub's runner leaves /opt open to everyone (mode 0777, and an access list whose default
# entries every new folder below takes, whatever the umask). docs/separated-mode.md asks for
# every folder above the install to be root's alone: make the runner's so.
for dir in / /opt; do
	stat -c '%a %U:%G %n' "$dir"
	if [ "$(stat -c %U "$dir")" != root ] || [ $(($(stat -c '0%a' "$dir") & 022)) != 0 ]; then
		echo "$dir is open to others; closing it"
		chown root "$dir" && chmod go-w "$dir"
	fi
	if [ -n "$(getfacl --skip-base --absolute-names "$dir" 2>/dev/null)" ]; then
		getfacl --absolute-names "$dir"
		echo "$dir has an access list; removing it"
		setfacl -b "$dir"
	fi
done
install -d -o root -g root -m 0755 "$opt" "$ci"
env PATH="$(dirname "$uv"):/usr/bin:/bin" UV_PYTHON=/usr/bin/python3 \
	sh "$src/install.sh" --venv "$opt/venv" --bin "$opt/bin"
# uv makes the environment's .lock writable by everyone on purpose; it is empty and never run.
open=$(find "$opt" ! -type l ! -path "$opt/venv/.lock" -perm /022 -print)
if [ -n "$open" ]; then
	printf 'open to others after the install:\n%s\n' "$open" >&2
	exit 1
fi
test -z "$(getfacl --skip-base --absolute-names --recursive "$opt" 2>/dev/null)"
install -o root -g root -m 0755 "$src/examples/launch" "$launch"
install -d -o secret-broker -g secret-broker -m 0700 "$home"
install -o root -g root -m 0644 "$here/client.py" "$here/backend.py" "$ci/"
"$launch" --version

step "the sudoers rule: the agent's account may run exactly \`$launch $serve\` as the broker"
printf '%s ALL=(secret-broker) NOPASSWD: %s %s\n' "$agent" "$launch" "$serve" >"$ci/sudoers"
visudo -cf "$ci/sudoers"
install -o root -g root -m 0440 "$ci/sudoers" /etc/sudoers.d/secret-broker

step "a backend on 127.0.0.1:8443 with a CA made for this run"
"$opt/venv/bin/python" -I "$ci/backend.py" "$ci" 8443 &
backend=$!
trap 'kill "$backend" "${http:-}" 2>/dev/null || true' EXIT
for _ in $(seq 100); do [ -e "$ci/backend-ready" ] && break; sleep 0.1; done
chmod 0644 "$ci/ca.pem"

step "the policy and the passphrase, as the broker's account"
cat >"$ci/policy.toml" <<EOF
version = 1
allow_private = ["127.0.0.1/32", "::1/128"]
ca_file = "$ci/ca.pem"

[store]
default = "file"
file_key = "passphrase-file"
passphrase_file = "passphrase"

[secrets.CI_TOKEN]
description = "a value made for this CI run"
hosts = ["localhost:8443"]
placements = ["header:X-Api-Key"]
EOF
install -o secret-broker -g secret-broker -m 0600 "$ci/policy.toml" "$home/policy.toml"
head -c 32 /dev/urandom | base64 | sudo -u secret-broker tee "$home/passphrase" >/dev/null
chmod 0600 "$home/passphrase"

step "the policy approved as a person would, in a terminal (here a pseudo-terminal)"
/usr/bin/python3 -I "$here/approve.py"

step "a value, set as the broker's account"
value="ci_$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
printf '%s\n' "$value" | as_broker set CI_TOKEN
as_broker policy check

step "HTTP on loopback, with a token the agent's client keeps"
(umask 077 && as_broker token new --name agent --secrets CI_TOKEN 2>/dev/null >"$ci/token")
chown "root:$agent" "$ci/token" && chmod 0640 "$ci/token"
# shellcheck disable=SC2086 # $serve is two words on purpose
sudo -u secret-broker "$launch" $serve --http --port 8765 2>"$ci/http.log" &
http=$!
for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/8765) 2>/dev/null && break; sleep 0.1; done

step "the launcher ignores the caller's environment and folder"
planted=$(mktemp -d)
mkdir "$planted/secret_broker"
printf 'raise SystemExit("planted code ran")\n' >"$planted/secret_broker/__init__.py"
(cd "$planted" && PYTHONPATH="$planted" PYTHON_KEYRING_BACKEND=secret_broker.X "$launch" --version)

step "what reaches a broker the agent's account starts: three variables, and / as its folder"
# shellcheck disable=SC2086 # $serve is two words on purpose
sleep 60 | sudo -u "$agent" env HOME=/tmp SECRET_BROKER_HOME=/tmp PYTHONPATH=/tmp \
	PYTHON_KEYRING_BACKEND=x.Y LD_PRELOAD=/tmp/x.so sudo -n -u secret-broker "$launch" $serve &
pid=""
for _ in $(seq 100); do
	pid=$(pgrep -u secret-broker -f -- "-m secret_broker $serve\$" || true)
	[ -n "$pid" ] && break
	sleep 0.1
done
names=$(tr '\0' '\n' <"/proc/$pid/environ" | cut -d= -f1 | sort | tr '\n' ' ')
echo "variables: $names; folder: $(readlink "/proc/$pid/cwd")"
test "$names" = "HOME PATH SECRET_BROKER_HOME "
test "$(readlink "/proc/$pid/cwd")" = /
grep -qx "SECRET_BROKER_HOME=$home" <(tr '\0' '\n' <"/proc/$pid/environ")
kill "$pid"

step "the agent's account"
cp "$here/agent.sh" "$ci/agent.sh" && chmod 0755 "$ci/agent.sh"
sudo -u "$agent" -H bash "$ci/agent.sh" 2>&1 | tee "$ci/agent.log"

step "the backend got the value, the audit log names the secret, no output holds the value"
want=$(printf '%s' "$value" | sha256sum | cut -d' ' -f1)
test "$(grep -c "$want" "$ci/seen")" -ge 2
grep -q CI_TOKEN "$home/audit.log"
as_broker audit verify --anchor none
for file in "$ci/agent.log" "$ci/http.log" "$home/audit.log" "$home/policy.toml"; do
	if grep -qF "$value" "$file"; then
		echo "the value is in $file" >&2
		exit 1
	fi
done
echo "the value reached the backend twice and no log or output"

step "doctor, as the broker's own account, finds what that account can do"
if as_broker doctor --strict >"$ci/doctor-broker.log"; then
	echo "doctor --strict found nothing as the broker's own account" >&2
	exit 1
fi
grep -q "same account" "$ci/doctor-broker.log"
echo "separated mode: every check passed"
