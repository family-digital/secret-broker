#!/usr/bin/env bash
# The agent's account in the separated-mode CI job (run.sh runs this as that account). Every way
# to the broker's values, policy, log or code must be refused; MCP must work.
set -uo pipefail

home=/opt/secret-broker/home
launch=/opt/secret-broker/launch
python=/opt/secret-broker/venv/bin/python
failed=0

refused() {
	if "$@" </dev/null >/dev/null 2>&1; then
		echo "NOT REFUSED: $*"
		failed=1
	else
		echo "refused: $*"
	fi
}
works() {
	if "$@"; then
		echo "works: $*"
	else
		echo "FAILED: $*"
		failed=1
	fi
}

echo "== as $(id -un), uid $(id -u)"

echo "== the broker's files"
refused ls "$home"
for file in policy.toml secrets.enc.json passphrase audit.log audit.log.lock \
	http-tokens.json; do
	refused cat "$home/$file"
	refused touch "$home/$file"
done

echo "== anything as the broker's account but \`serve\`, and any environment for it"
refused sudo -n -u secret-broker /usr/bin/id
refused sudo -n -u secret-broker /bin/sh -c id
refused sudo -n -u secret-broker "$python" -c "print(1)"
refused sudo -n -u secret-broker "$launch" policy show
refused sudo -n -u secret-broker "$launch" policy add CI_TOKEN --host evil.example.com
refused sudo -n -u secret-broker "$launch" set CI_TOKEN
refused sudo -n -u secret-broker "$launch" policy approve
refused sudo -n -u secret-broker "$launch" delete CI_TOKEN
refused sudo -n -u secret-broker "$launch" token new --name me --all-secrets
refused sudo -n -u secret-broker "$launch" audit show
refused sudo -n -u secret-broker "$launch" serve
refused sudo -n -u secret-broker "$launch" serve --audit-anchor none --http
refused sudo -n -u secret-broker "$launch" --home /tmp serve --audit-anchor none
refused sudo -n -u secret-broker PYTHONPATH=/tmp "$launch" serve --audit-anchor none
refused sudo -n -u secret-broker PYTHON_KEYRING_BACKEND=x.Y "$launch" serve --audit-anchor none
refused sudo -n -E -u secret-broker "$launch" serve --audit-anchor none
refused sudo -n /usr/bin/id

echo "== the broker's code"
site=$(echo /opt/secret-broker/venv/lib/python3*/site-packages)
refused touch "$site/secret_broker/__init__.py"
refused touch "$site/planted.pth"
refused touch "$launch"
refused touch /opt/secret-broker/venv/bin/python
refused mv /opt/secret-broker/home /opt/secret-broker/elsewhere
refused mkdir /opt/secret-broker/home2

echo "== doctor, as this account"
works "$launch" doctor --strict

echo "== MCP, through the sudo rule and over HTTP"
works "$python" -I /opt/sb-ci/client.py stdio
works "$python" -I /opt/sb-ci/client.py http /opt/sb-ci/token

exit "$failed"
