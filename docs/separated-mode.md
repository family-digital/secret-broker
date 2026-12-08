# secret-broker: separated mode

The broker keeps values from the model only while the agent cannot run code as the broker's OS
account ([threat model](threat-model.md#first-an-agent-on-the-brokers-own-account)). Separated
mode takes that away on one machine: the broker runs as an account of its own, from an install
owned by root, and the agent's account reaches it through MCP and nothing else.

The Linux steps below are what the CI job `secret-broker separated mode` does on a fresh Ubuntu
runner ([tests/separated/run.sh](../tests/separated/run.sh)). It then checks, as the agent's
account, that every way in below is closed and that an allowed MCP call works, over stdio and over
HTTP. The macOS steps are the same plan in macOS's tools; CI does not run them.

## Three accounts

| Account | Who | May |
|---|---|---|
| Yours | You, an administrator | Install, write the policy, enter values (with `sudo`) |
| The broker's | Nobody logs in as it | Read its own directory: the policy, the values, the audit log |
| The agent's | The harness and everything it starts (its shell tool too) | Start the broker through one `sudo` rule, or call it over HTTP with a token |

The agent's account must not be an administrator. An agent on an administrator's account can wait
for that account's password (a line in its shell's startup files that wraps `sudo` is enough), and
then it is root. For the same reason, don't type your password into a terminal the agent's account
controls.

## What the agent's account cannot do

Each of these is checked in CI ([tests/separated/agent.sh](../tests/separated/agent.sh)):

- read or change anything in the broker's directory: the policy, the values (and the passphrase
  that seals them), the audit log and its lock, the HTTP tokens' hashes;
- run anything as the broker's account except `/opt/secret-broker/launch serve --audit-anchor
  none`: no shell, no Python, no `policy`, `set`, `delete`, `token` or `audit`, no other
  arguments, no variables (`sudo VAR=...`
  or `sudo -E`), no other account;
- change the broker's code: the install, the launcher, the Python under it, or a folder above
  them;
- read the broker's memory or environment, attach a debugger to it, or send it a signal;
- choose what reaches the broker: the launcher starts it with three variables of its own and `/`
  as its folder, whatever the caller sets.

What it can do: everything the policy allows, through MCP, as limit 1 of the threat model says.
So can every other program of the agent's account, including other agents on it.

## The launcher

[examples/launch](../examples/launch) is the one command the `sudo` rule names. It runs the
root-owned install with `env -i` (only `PATH`, `HOME` and `SECRET_BROKER_HOME`, all fixed), from
`/`, and Python with `-I`: no `PYTHON*` variable, no user site-packages, not the current folder.
Which variables `sudo` keeps depends on the system and its `sudoers`; the launcher does not
depend on it. The broker's directory is fixed there, not
taken from the caller: a broker that took `HOME` or `SECRET_BROKER_HOME` from the agent would read
a policy the agent wrote.

## The policy's approval

`serve`, `set` and `delete` use only a policy a person approved. The approval record is kept in
the store the policy's values default to: here the encrypted file,
`/opt/secret-broker/home/secrets.enc.json`, sealed with the passphrase, beside the policy and as
closed to the agent's account. To change the policy, run `policy add` or `policy remove` as the
broker's account in a terminal, or edit it with `sudoedit -u secret-broker
/opt/secret-broker/home/policy.toml` and then run `sudo -u secret-broker
/opt/secret-broker/launch policy approve`, which shows what changed. Restart the broker after: it
reads the policy at start. The agent's account can do none of this: it cannot write the policy or
run `policy` as the broker. On the broker's own account a terminal can be faked, so approval
holds against silent edits, not against that account; CI approves through a pseudo-terminal
([tests/separated/approve.py](../tests/separated/approve.py)) to show it.

## The audit log's anchor

The broker keeps the audit log's latest hash in the keychain, so that a log rewritten by whoever
can write the file, but not the keychain, fails `audit verify` (threat model, limit 11). In
separated mode the broker's account has no keychain: no Secret Service without a login session
on Linux, no login keychain for a hidden account on macOS. So it runs with `--audit-anchor none`
on both, and the `sudo` rule names that flag. Nothing is lost against the agent: its account can
neither read nor write the log, so there is no rewrite of its to catch. What is lost: lines cut
off the end of the log by the broker's account or root no longer show, and both are trusted here
anyway. Check the log with `sudo -u secret-broker /opt/secret-broker/launch audit verify
--anchor none`. `token new` and `token revoke`, which log too, have no such flag: run as the
broker's account they try the keychain, warn that the anchor could not be written, and go on.

## Linux

As an administrator, with a clone of this repository that the agent's account cannot write (read
the commit first: [Supply chain](threat-model.md#supply-chain)):

```sh
# 1. The accounts. The agent's is an ordinary one: in no sudo, wheel or admin group.
sudo useradd --system --user-group --no-create-home --home-dir /opt/secret-broker/home \
    --shell /usr/sbin/nologin secret-broker
sudo useradd --create-home agent

# 2. The install, owned by root, on the system's Python (3.12 or later) and a uv only root
#    can change (here in /usr/local/bin). Every folder above it must be root's alone: no
#    write for group or others (sudo's umask is at least 022), and no access list:
#    `getfacl -s /opt` prints nothing. A default access list on a folder above gives every
#    new folder its entries, whatever the umask. GitHub's Ubuntu runners have both on /opt.
sudo install -d -o root -g root -m 0755 /opt/secret-broker
cd secret-broker                                  # the clone
sudo -H env PATH=/usr/local/bin:/usr/bin:/bin UV_PYTHON=/usr/bin/python3 \
    sh install.sh --venv /opt/secret-broker/venv --bin /opt/secret-broker/bin
sudo install -o root -g root -m 0755 examples/launch /opt/secret-broker/launch
find /opt/secret-broker ! -type l -perm /022      # prints only venv/.lock: uv's, empty, never run

# 3. The broker's directory and its policy. A service account has no keychain, so the
#    values go in the encrypted file store, with a passphrase file (or the aws store, with
#    the broker account's own AWS credentials).
sudo install -d -o secret-broker -g secret-broker -m 0700 /opt/secret-broker/home
sudo -u secret-broker sh -c 'umask 077; head -c 32 /dev/urandom | base64 > /opt/secret-broker/home/passphrase'
sudo -u secret-broker sh -c 'umask 077; cat > /opt/secret-broker/home/policy.toml' <<'EOF'
version = 1

[store]
default = "file"
file_key = "passphrase-file"
passphrase_file = "passphrase"
EOF

# 4. Approve it, then add secrets and their values. In a terminal: sudo hands the command
#    yours, and `policy approve` shows the policy and asks you to type a code. A `policy add`
#    or `remove` run in a terminal approves its own change.
sudo -u secret-broker /opt/secret-broker/launch policy approve
sudo -u secret-broker /opt/secret-broker/launch policy add ACME_TOKEN \
    --host api.acme.example --method GET --placement header:Authorization
sudo -u secret-broker /opt/secret-broker/launch set ACME_TOKEN   # hidden prompt
sudo -u secret-broker /opt/secret-broker/launch policy check
```

Then one of the two ways in.

**Over stdio, through one `sudo` rule.** The agent's MCP client starts the broker as the broker's
account. In `/etc/sudoers.d/secret-broker` (mode 0440, checked with `visudo -cf` before it goes
there):

```text
agent ALL=(secret-broker) NOPASSWD: /opt/secret-broker/launch serve --audit-anchor none
```

A rule with arguments allows exactly those arguments. As the agent's account:

```sh
claude mcp add --scope user secret-broker -- \
    sudo -n -u secret-broker /opt/secret-broker/launch serve --audit-anchor none
sudo -l      # lists that one rule, and nothing else
```

(`-n`: if the rule is missing, fail rather than ask for a password.)

**Over HTTP on loopback.** The broker runs as a service of its own, and the agent's client holds
a token. Any account on the machine can reach loopback; the token is what lets it in.

```sh
sudo -u secret-broker /opt/secret-broker/launch token new --name agent --secrets ACME_TOKEN
```

A systemd unit for it (not run in CI), `/etc/systemd/system/secret-broker.service`:

```ini
[Unit]
Description=secret-broker, MCP over HTTP on loopback
After=network-online.target

[Service]
User=secret-broker
Group=secret-broker
ExecStart=/opt/secret-broker/launch serve --audit-anchor none --http
UMask=0077
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/opt/secret-broker/home
PrivateTmp=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

As the agent's account: `claude mcp add --transport http secret-broker
http://127.0.0.1:8765/mcp --header "Authorization: Bearer <the token>"`.

**Check it.** As the agent's account, `/opt/secret-broker/launch doctor --strict` must say
`separated` and exit 0. Run as the broker's account, it lists what that account can do, as it
should.

## macOS

The same plan; not run in CI. As an administrator:

```sh
# 1. The broker's account: hidden, no login, no password. Pick an id below 500 that no
#    account or group has (dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID).
id=480
record=/Users/_secretbroker    # a directory record, not a folder  leak-check: allow-pattern
sudo dscl . -create /Groups/_secretbroker PrimaryGroupID "$id"
sudo dscl . -create "$record" UniqueID "$id"
sudo dscl . -create "$record" PrimaryGroupID "$id"
sudo dscl . -create "$record" UserShell /usr/bin/false
sudo dscl . -create "$record" NFSHomeDirectory /opt/secret-broker/home
sudo dscl . -create "$record" Password '*'
sudo dscl . -create "$record" IsHidden 1

# 2. The agent's account: a Standard one (System Settings, Users & Groups), not an
#    Administrator. Run the harness logged in as it.

# 3. The install, owned by root. macOS's own python3 is too old; use one only
#    administrators can change, such as python.org's installer. -H: root's HOME, so uv's
#    cache is not written into yours.
sudo install -d -o root -g wheel -m 0755 /opt/secret-broker
cd secret-broker                                  # the clone
sudo -H env UV_PYTHON=/Library/Frameworks/Python.framework/Versions/3.14/bin/python3 \
    sh install.sh --venv /opt/secret-broker/venv --bin /opt/secret-broker/bin
sudo install -o root -g wheel -m 0755 examples/launch /opt/secret-broker/launch
ls -led /opt /opt/secret-broker      # root's, not writable by others, no access list (no "0:" lines)
```

Steps 3 and on of the Linux section follow with `_secretbroker` for `secret-broker` and `wheel`
for `root`'s group: the directory, the passphrase, the policy, the values, the `sudo` rule
(macOS reads `/etc/sudoers.d`). For HTTP, a launch daemon instead of a systemd unit,
`/Library/LaunchDaemons/local.secret-broker.plist` (root's, mode 0644), started with
`sudo launchctl bootstrap system /Library/LaunchDaemons/local.secret-broker.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.secret-broker</string>
  <key>UserName</key><string>_secretbroker</string>
  <key>GroupName</key><string>_secretbroker</string>
  <key>ProgramArguments</key>
  <array><string>/opt/secret-broker/launch</string><string>serve</string><string>--audit-anchor</string><string>none</string><string>--http</string></array>
  <key>Umask</key><integer>63</integer>
  <key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
  <key>HardResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
```

On macOS the broker refuses debuggers (`PT_DENY_ATTACH`). An account that is not an administrator
cannot get debugger rights over another account's process; root and administrators can.

## What separated mode does not cover

- **Root and administrators.** They can read every value. That includes an agent that gets an
  administrator's password.
- **The authority the policy gives.** The agent can still make every call the policy allows
  (threat model, limits 1 and 4).
- **Other programs of the agent's account.** They can do what the agent can: start the broker
  through the rule, or use the token.
- **A changed install.** Run `doctor --strict` as the agent's account after each install or
  update: it checks the install, the Python under it and the folders above.
- **Swap.** macOS encrypts it. On Linux, use encrypted swap or none.

Another host, or a container the agent's account cannot reach into, gives the same separation
with fewer steps; see [hosting.md](hosting.md).
