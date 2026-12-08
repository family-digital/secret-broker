# secret-broker

An MCP server that lets an AI agent call a backend that needs a secret without the secret passing
through the conversation: the agent writes a placeholder, and the broker fills it in, sends the
request and redacts the value from the answer. On the agent's own OS account it stops accidental
disclosure, not an agent that sets out to take a value; see
[An agent with a shell](#an-agent-with-a-shell).

The agent writes a placeholder, `{{secret:NAME}}`, where the value belongs. The broker checks the
request against a policy you wrote, puts the value in, sends the request itself, and returns the
answer with every copy of every stored value replaced by `[REDACTED:NAME]`: raw, and in the
encodings a backend is likely to echo it in (base64, URL encoding, hex, JSON and HTML escaping,
and others listed in the [threat model](docs/threat-model.md#redaction)). An HTTP caller sees a
secret it may not use as `[REDACTED]`, without its name. Values are entered by a person on the
command line, never through the model.

**Status: 0.1.0, not released; `main` is the supported version.** Reviewed by its maintainers on
2026-12-03 and 2026-12-08; not independently audited. Each finding is fixed, or what is left of
it is stated among the [threat model's limits](docs/threat-model.md#limits-honestly) (redaction as
a yes-or-no test of a guess: limit 7). The second review's fixes, made while the broker lived in
another repository:
[launchpad-tracker#20](https://github.com/family-digital/launchpad-tracker/pull/20),
[#22](https://github.com/family-digital/launchpad-tracker/pull/22),
[#24](https://github.com/family-digital/launchpad-tracker/pull/24) and
[#26](https://github.com/family-digital/launchpad-tracker/pull/26).

https://github.com/user-attachments/assets/4d4e5bd8-72ae-4a38-850a-a49732624a48

The video above is a real run of Claude Code against the demo's broker: it writes the
placeholder, the backend receives the token, and Claude sees it only as `[REDACTED:DEMO_TOKEN]`.

**See it.** [The demo](demo/README.md) runs the real broker in a throwaway folder, with an MCP
client in the agent's place: a local backend receives the real token, the agent gets the
backend's echo back with the token redacted, a call the policy does not allow is refused, and the
token is checked to appear in nothing the agent could read. On macOS or Linux, with
[uv](https://docs.astral.sh/uv/) and a clone:

```sh
uv sync --locked
uv run python demo/demo.py
```

```text
agent ──"GET https://api.acme.example/v1/items, Authorization: Bearer {{secret:ACME_TOKEN}}"──▶ broker
broker: https? host allowed for ACME_TOKEN? GET allowed? header:Authorization allowed? public address?
broker ──real request with the real token──▶ api.acme.example
broker ◀──200, body──
agent ◀──status, selected headers, body with every echo of the token as [REDACTED:ACME_TOKEN]──
```

Read [docs/threat-model.md](docs/threat-model.md) before you rely on it: the broker keeps values
out of the conversation, but an agent that may call a host with a secret can still use that
secret's authority there.

**The broker keeps values from the model only while the agent cannot run code as the broker's OS
account.** With a shell on that account (Claude Code's Bash tool, for one), an agent can read the
keychain or the encrypted file directly, change the policy, or replace the broker. So on the same
account the broker stops accidental disclosure, not an agent that sets out to take a value. See
[An agent with a shell](#an-agent-with-a-shell).

## Tools

| Tool | What it does | Returns a value? |
|---|---|---|
| `list_secrets` | Names, descriptions, allowed hosts, methods and placements, and usage counts | No |
| `http_request` | Sends an HTTPS request with `{{secret:NAME}}` placeholders filled in, if the policy allows each one there | No: every copy of every stored value is redacted, compressed bodies are withheld, and an answer that holds a value the request did not send is withheld whole |
| `sign` | HMAC-SHA-256/512, Ed25519 or ML-DSA-65 over bytes you supply, with a stored key the policy lets sign | No: the signature, and for Ed25519/ML-DSA the public key |
| `generate_secret` | Creates a random value for a secret the policy declares with `allow_generate`, straight into the store | No: only the name |
| `tls_info` | For a host in the policy: the TLS version and key-exchange group it negotiates, whether it picks the post-quantum hybrid `X25519MLKEM768` when offered, and its certificate | No: it sends no secret, and its answer is checked like `http_request`'s |

There is deliberately **no tool to enter or read a value**. A value typed into a conversation has
already reached the model's provider, the harness and its logs; `secret-broker set` reads it from a
hidden prompt instead.

## Install and start

Needs Python 3.12 or later and [uv](https://docs.astral.sh/uv/), on macOS or Linux ([On Windows](#on-windows) says what differs there).

```sh
git clone https://github.com/family-digital/secret-broker
cd secret-broker
sh install.sh                                  # --aws for the aws store; run it again to update
secret-broker policy init                      # writes ~/.config/secret-broker/policy.toml
secret-broker policy add ACME_TOKEN \
    --host api.acme.example --method GET --placement header:Authorization \
    --description "Acme API, read-only token" --rate-limit 60/minute
secret-broker set ACME_TOKEN                   # hidden prompt, asked twice; or pipe it on stdin
```

secret-broker is not published on PyPI: the PyPI package named `secret-broker` is an unrelated
project (checked 2026-12-08), so install with `install.sh` as above, never with
`pip install secret-broker`.

The broker runs beside your credentials, so `install.sh` puts exactly the packages in `uv.lock`
into an environment of its own (`~/.local/share/secret-broker`, made afresh each time), each file
checked against its hash. It builds the broker's wheel with a build backend pinned the same way,
and links the command into `~/.local/bin`; `--venv` and `--bin` change both. Its first lines list
the steps, to follow by hand on Windows. Don't install the broker with `uv tool install`: it takes
the newest versions, not the lock's, and checks no hashes (uv 0.13.9). To check an install, see
[Supply chain](docs/threat-model.md#supply-chain) in the threat model.

### In Claude Code

```sh
claude mcp add --scope user secret-broker -- secret-broker serve
```

Then ask the agent to call `list_secrets` and use a placeholder. (Command form checked against
`claude mcp add --help` of Claude Code 2.1.335 on 2026-12-03.)

### In another MCP client

Most clients take a JSON entry of this shape (check your client's documentation for where it
goes):

```json
{
  "mcpServers": {
    "secret-broker": { "command": "secret-broker", "args": ["serve"] }
  }
}
```

### Over HTTP (one broker for several callers)

```sh
secret-broker token new --name laptop --secrets ACME_TOKEN   # its token, shown once
secret-broker serve --http                     # 127.0.0.1:8765, path /mcp
claude mcp add --transport http secret-broker http://127.0.0.1:8765/mcp \
    --header "Authorization: Bearer <the token>"
```

The broker listens on loopback by default and refuses to listen anywhere else without
`--tls-cert` and `--tls-key`. Requests without a caller's token get 401 before they reach MCP;
each caller may use only its own secrets ([HTTP callers](#http-callers)). See
[docs/hosting.md](docs/hosting.md) for running one for a team.

Off loopback, the broker accepts requests whose `Host` is a name or address in its certificate
(not a wildcard), and prints the list at start; `--allowed-host` replaces it.

## An agent with a shell

An agent whose harness can run commands as your account (most can) can do what you can: read
your keychain, run `secret-broker set` or `policy add`, edit `audit.log`, read the HTTP token from
its client's configuration. The [threat model](docs/threat-model.md#first-an-agent-on-the-brokers-own-account)
lists what was checked. Three things help, from weakest to strongest.

**Know where you stand.** `secret-broker doctor` says whether the broker's directory belongs to
the account it runs as (`same account`) or to another (`separated`), and lists what that account
could do: read values, change the policy, the token or the log, change the broker's code. It
shows owners and modes, never a value. `secret-broker doctor --strict` exits 1 when it finds
anything, for scripts. Run it as the account the agent runs as.

**Deny the obvious ways in, in the harness.** In Claude Code, in `~/.claude/settings.json` (or a
project's `.claude/settings.json`), with the default paths:

```json
{
  "permissions": {
    "deny": [
      "Read(~/.config/secret-broker/**)",
      "Edit(~/.config/secret-broker/**)",
      "Edit(~/.local/share/secret-broker/**)",
      "Edit(~/.local/bin/secret-broker)",
      "Read(~/Library/Keychains/**)",
      "Bash(secret-broker set *)",
      "Bash(secret-broker delete *)",
      "Bash(secret-broker policy *)",
      "Bash(secret-broker token *)",
      "Bash(security find-generic-password *)",
      "Bash(security dump-keychain *)",
      "Edit(~/.claude/settings.json)",
      "Edit(~/.claude/settings.local.json)",
      "Edit(.claude/settings.json)",
      "Edit(.claude/settings.local.json)",
      "Edit(~/.claude.json)",
      "Edit(.mcp.json)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "allowUnsandboxedCommands": false,
    "filesystem": {
      "denyRead": ["~/.config/secret-broker", "~/Library/Keychains"],
      "denyWrite": ["~/.config/secret-broker", "~/.local/share/secret-broker", "~/.local/bin/secret-broker"]
    }
  }
}
```

The deny rules stop Claude Code's own tools and the commands as written; the sandbox stops
commands that read those folders some other way. On macOS 27, a keychain read from the broker's
own Python found no value under a Seatbelt rule that denies reading `~/Library/Keychains`, the
kind of rule the sandbox uses. It stops every sandboxed command's use of the login keychain, so
`gh` or git's credential helper may fail inside the sandbox.

The `Edit` rules keep the agent out of Claude Code's own settings and MCP configuration. A hook
on `Elicitation` there can answer a [confirmation](#confirmation-by-the-person) without the person,
and an MCP entry there decides which program runs as `secret-broker`. The sandbox already
refuses commands' writes to those files (Claude Code's sandboxing documentation lists them as
protected); the rules cover Claude Code's own edit tool. Check `/hooks` for an `Elicitation` hook
you did not add.

This is defence in depth, not a boundary. A command rule matches what is typed, not what runs
(`python3 -c "import keyring; ..."` is not `security find-generic-password`), and a command run
outside the sandbox, or a hole in it, gets everything again. Syntax checked with `claude doctor`
of Claude Code 2.1.339 on 2026-12-08: it reports rules it cannot read, and reported none here.

**Run the broker as another account.** [docs/separated-mode.md](docs/separated-mode.md): the
broker runs as an account of its own from an install owned by root, and the agent's account
reaches it through MCP only. CI sets this up on Linux and checks that the agent's account cannot
read the broker's files, run anything else as it, change its code or reach its process. Another
host or a container gives the same.

At start, `serve` and `set` also turn core dumps off and refuse debuggers where the system allows
it (threat model, limit 3).

## The policy

A TOML file with no values in it, `~/.config/secret-broker/policy.toml` (or
`$SECRET_BROKER_HOME/policy.toml`). Everything it does not allow is refused. See
[examples/policy.toml](examples/policy.toml).

| Per secret | Meaning |
|---|---|
| `hosts` | Where it may be sent: `api.example.com` (port 443), `api.example.com:8443`, or `*.example.com` (subdomains, not the apex; never on a domain where others can get a subdomain, and refused over a public suffix such as `*.com`, `*.co.uk` or `*.github.io`) |
| `methods` | HTTP methods it may be sent with; default `["GET"]` |
| `paths` | Paths it may be sent to on those hosts: `/v1/items` (exactly, with or without a final `/`), `/v1/*/items` (`*` is one segment), `/v1/items/**` (a last `**` is any number of segments, none included). Default: any path. Matched case-sensitively, after decoding escapes of plain characters (`%69` is `i`); a path servers could read two ways (`..`, `%2e`, `%2F`, `//`, `;`, `\`, `%25`, characters that fold to these) is refused. Every redirect hop is checked too |
| `placements` | Where in the request: `header:<Name>`, `query:<param>`, `body`, `path`. Never the host, a header name, a query parameter name or the fragment |
| `confirm` | When to ask the person before a call that uses it: `never` (default), `writes` (a request with `POST`, `PUT`, `PATCH` or `DELETE`, a signature, or generating the value) or `always`. See [Confirmation by the person](#confirmation-by-the-person) |
| `rate_limit` | e.g. `60/minute`, per broker process |
| `sign` | Signing algorithms it may be used for: `hmac-sha256`, `hmac-sha512`, `ed25519`, `ml-dsa-65` |
| `key_encoding` | How a signing key is stored: `utf-8` (default), `base64` (standard or URL-safe, padded or not; a key that is neither is refused), `hex` (raw seeds), or PEM |
| `allow_generate` | The agent may create its value with `generate_secret` (once; never replace it) |
| `store` | `keychain`, `file` or `aws`; default from `[store]` |
| `aws_secret_id`, `aws_json_key` | For the `aws` store: the AWS secret, and a key in its JSON |

| Global | Meaning |
|---|---|
| `allowed_hosts` | Hosts a request with no secret may call. Any host named for a secret may also be called without one |
| `allow_private` | Host names or networks (CIDR) that may resolve to private, loopback or link-local addresses. A cloud metadata address must be named exactly (`169.254.169.254/32`) |
| `ca_file` | Extra trust anchors (PEM), for backends with a private CA |
| `max_response_bytes`, `timeout_seconds`, `max_redirects`, `response_headers` | Limits, and extra response headers to return (`set-cookie` and authorization headers never are) |
| `request_headers` | Extra request headers a call may send. Without it a call may send `Accept`, `Accept-Language`, `Cache-Control`, `Content-Language`, `Content-Type`, `Idempotency-Key`, the `If-Match`/`If-None-Match`/`If-Modified-Since`/`If-Unmodified-Since` headers, `Prefer`, `User-Agent`, `X-Request-Id`, and the headers any secret is placed in. `Range`, `If-Range` and the method overrides (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) are never sent: a range reads a stored value back in pieces redaction cannot match, and an override runs another method than the one checked. A call that uses a secret may not name `_method` in its query or body either |
| `confirm_timeout_seconds` | How long to wait for the person's answer to a confirmation; default 120 |
| `no_secret_rate_limit` | How many calls that send no secret (an `http_request` without a placeholder, a `tls_info`) each caller may make: each HTTP caller its own count, the stdio session its own. Default `60/minute` when the key is absent, so a policy written before it existed needs no new approval. Such an answer is still checked for every stored value, so without a limit each "no" to a guess at an echoing host would be free (threat model, limit 7) |

Edit it with `secret-broker policy add|remove|check|show`, or by hand and then
`secret-broker policy check` and `secret-broker policy approve`. The broker reads it at start:
restart the server after a change.

`policy add` takes `--host`, `--method`, `--path`, `--placement` and `--sign` (each may be given
more than once, and adds to what the secret has), and `--description`, `--rate-limit`,
`--confirm`, `--store`, `--aws-secret-id`, `--aws-json-key`, `--key-encoding`,
`--allow-generate`. When it gives a secret a write
method and the secret has no `confirm` yet, it sets `confirm = "writes"` and says so; add
`--confirm never` to turn that off.

### Policy approval

The broker serves only a policy a person approved. Anything that can write the policy file (a
script, a tool, an agent following a prompt injection) could otherwise widen it, and the change
would take effect at the next start without anyone seeing it.

```sh
secret-broker policy approve      # shows what changed since the last approval, then asks for a code
```

It lists what the policy allows that differs from the last approved one: secrets added or removed,
and for each secret its hosts, methods, paths, placements, `confirm` and the rest; then global
settings and the store. To approve, type the code it shows. It runs only at a terminal. `policy
init`, `add` and `remove` run at a terminal approve their own change, if the policy was approved
before it; otherwise they say the change waits for `policy approve`. Comments and layout are not
part of what is approved.

`serve`, `set` and `delete` refuse a policy that has not been approved or has changed since, and
say which command to run. A policy from before approval existed loads as it did, and is refused
until a person approves it once.

The approval's SHA-256 is kept in the OS keychain, or, when the policy's default store is the
encrypted file, sealed in that file: an edit of the policy file alone cannot forge it. A copy of
the approved policy, `policy.approved.json` beside it, is used only to show the changes, and only
while its hash matches. This stops silent edits, not an agent that has a shell on your account,
which can fake a terminal; see the threat model, limit 4.

### Confirmation by the person

A secret with `confirm = "writes"` or `"always"` is used only after the person allows the call.
The broker asks through the MCP client (MCP elicitation): the client shows the caller (`stdio`,
or the HTTP caller's name), the tool, the method and URL (host and path), which secrets go
where, and the start of the body or message, never a value, and the person allows or declines.
The model has no tool to answer. Over HTTP each caller's client asks its own person; a caller
is asked only about secrets its token may use.

- Only an explicit allow counts. A decline, a cancel, no answer within `confirm_timeout_seconds`,
  an answer that does not fit, or a client without elicitation refuses the call, with a reason and
  an audit line (`confirm-declined`, `confirm-cancelled`, `confirm-timeout`, `confirm-invalid`,
  `confirm-unsupported`, `confirm-failed`). So does a call cancelled, or a client that goes away,
  while the question is open (`confirm-cancelled`).
- Every question goes in the audit log as it is asked (outcome `asked`, reason `confirm-asked`),
  and the call's own line follows its answer. A 2026-07-28 client that never calls again with an
  answer leaves the `asked` line alone; if that line cannot be written, the question is not asked
  and nothing is sent.
- An answer is for that one call, once (`confirm-reused` otherwise). A redirect after a confirmed
  request is not followed: the answer says where it led, and calling there asks again.
- It works with both ways MCP asks: a request to the client during the call (protocol versions
  before 2026-07-28), and the 2026-07-28 round in which the call returns the question and the
  client calls again with the answer. The SDK seals the state of that round and binds it to the
  call; the broker binds the answer to the caller too, so one caller's allow never lets another
  caller's call through.
- It trusts the client to show the question to a person. A client set to answer by itself (Claude
  Code's `Elicitation` hooks can) defeats it; so does an agent that can run its own MCP client
  against the broker. See the threat model, limit 4.

## Stores

| Store | Where values are | Notes |
|---|---|---|
| `keychain` (default) | The OS keychain, through `keyring` (macOS Keychain, Windows Credential Locker, Secret Service on Linux) | Simplest on a laptop |
| `file` | `secrets.enc.json`: each value sealed with AES-256-GCM, bound to its name | The file key comes from a passphrase file through scrypt (`file_key = "passphrase-file"`), or is a random key kept in the keychain (`file_key = "keychain"`) |
| `aws` | AWS Secrets Manager, read when a request needs it, with the credentials of whoever runs the broker | Read-only from the broker; install with `sh install.sh --aws` |

A value is read from its store for one tool call and not kept afterwards (Python cannot promise to
wipe memory; see the threat model). To check an answer, `http_request` and `tls_info` read
every value the policy names, not only those they send: with the `aws` store, that is one Secrets
Manager read per secret per call, never cached, and a value that cannot be read, or is shorter than
8 characters, stops the call.

## HTTP callers

Over HTTP, each caller (a person's agent, a CI job) has its own bearer token, and may use only
the secrets it was given:

```sh
secret-broker token new --name ci --secrets RELEASE_TOKEN,STATUS_KEY   # or --all-secrets
secret-broker token list                       # names, secrets, created, last used; never a token
secret-broker token revoke ci                  # its next request gets 401; no restart
```

`list_secrets` shows a caller only its secrets, and a call that uses any other (in a placeholder,
`sign` or `generate_secret`) is refused before anything is read or sent, with the same words as a
secret that does not exist. Nothing else names the others to it either: their values are
redacted as `[REDACTED]`, without a name, and a note or refusal about one says "another stored
value". Each audit line names its caller. `--secrets` or `--all-secrets` is
required: a token for every secret is a choice you make, not the default. Names you give that
are not in the policy yet are allowed, with a note.

Tokens are random, printed once and kept as SHA-256 hashes in `http-tokens.json` (mode 0600),
compared in constant time. The running broker reads that file again when it changes, so `new`
and `revoke` take effect at once. A token is a credential: it sits in the caller's MCP
configuration, which the caller's harness can read. The one token of earlier versions
(`http-token.sha256`) keeps working: the next `serve --http` or `token` command makes it the
caller `default`, with every secret, as before.

## Audit log

`~/.config/secret-broker/audit.log` (mode 0600): one JSON line per tool call with the time, the
caller (`stdio`, or an HTTP caller's name), tool, outcome (`ok`, `refused`, `error`, or `asked`
for a question put to the person), secret names, destination host, method, HTTP status and, for
a refusal, a reason code. Never a value, a body or a token. `token
new` and `token revoke` are logged too, as the caller `cli`.

```sh
secret-broker audit show --since 2h --outcome refused   # also --secret, --tool, --caller
secret-broker audit show --follow --json                # new lines as they come, as written
secret-broker audit verify                              # exit 1 if a line was changed or removed
```

The lines form a hash chain: each carries `seq` and `prev`, the SHA-256 of the line before. The
latest seq and hash are also kept in the keychain (the anchor, under the policy's
`keychain_service`), so lines cut off the end, or an end rewritten with a new chain, show too.
`verify` names each broken link, then notes what it could not check. Several broker processes
(one per stdio session) write one chain, taking turns through `audit.log.lock`. At 10 MiB the
file becomes `audit.log.1` (then `.2`, and so on; none is deleted) and the chain runs on across
them. Lines from older versions, without `seq`, are kept and reported as not checked.

Without a keychain (in a container using the `aws` store, say), run `serve --audit-anchor none`
and `audit verify --anchor none`: changes in the middle still show, lines cut off the end do not
([hosting.md](docs/hosting.md) says what holds instead). If
the anchor cannot be written, calls go on and the broker warns once on stderr. If the log itself
cannot be written, the call that found out says so (and that it went through), and the broker
sends nothing more until the log can be written; the lines it held are written then.

This shows tampering; it does not prevent it. Whatever runs as the broker's OS account can
rewrite the file and the anchor together ([threat model](docs/threat-model.md), limit 11).

## On Windows

CI runs the test suite on Windows (Python 3.14; not a required check), but `install.sh` is a POSIX
shell script: follow the steps its first lines list by hand. What differs there:

- Files have no POSIX modes. The broker's files are as private as their folder's access list, so
  keep its folder under your own profile (the default, `%USERPROFILE%\.config\secret-broker`).
- The audit log locks with `msvcrt` rather than `flock`. That lock has no shared mode, so two
  readers (`audit verify`) take turns, as writers do.
- A file another program holds open cannot be renamed, so the log does not rotate while one does
  (`audit show --follow`, a log shipper): it grows past 10 MiB, says so once on stderr, and
  rotates once it is free.
- The start-up steps against core dumps and debuggers are skipped, with a warning (threat model,
  limit 3), and `secret-broker doctor`, which checks Unix owners and modes, says so and stops.
- The tests that need POSIX file modes, a pseudo-terminal or Linux or macOS process controls are
  skipped, each with its reason.

## Development

From the root of a clone:

```sh
uv sync --locked
uv run pytest          # local HTTPS server with a CA made for the run; no network
uv run ruff check . && uv run ruff format --check .
python3 tools/leak_check.py
```

The tests check, among other things, that no tool result, log line (at DEBUG), audit line or
printed output contains a stored value in any encoding the redactor knows, driving every tool
through the MCP SDK's client in process, over stdio and over HTTP.

`uv.lock` is the one list of what the broker runs and is built with, each package by hash: its
`build` group is the build backend, and asks for what `[build-system]` asks for (a test checks).
After a change to `pyproject.toml`, run `uv lock`; `install.sh` reads the lock as it is and
refuses one that does not match `pyproject.toml`.

CI runs the same on Linux (Python 3.12 and 3.14) and macOS, and the suite on Windows. It also
runs `sh install.sh` as above and then the installed command, again with `--aws`, and from copies
whose `uv.lock` has one hash changed, which must stop; builds the wheel and source archive by hash
and checks them with `tools/check_dist.py`; and sets up [separated mode](docs/separated-mode.md)
end to end.

`tools/leak_check.py` comes with no list of private names: it runs its pattern rules (account ids,
home paths, email addresses, public IP addresses, cloud resource ids). If you keep a list of names
that must never appear, hash it with `python3 tools/leak_check.py hash TERMS_FILE > HASHES`, keep
the hash file outside the repository (a salted hash of a short name is found again by hashing a
dictionary of names), and give it to the check with `--terms HASHES` or `LEAK_TERMS`.

See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) to report a security
problem.

## Who publishes it

secret-broker is published by [Family Digital Foundation](https://familydigital.org/about), a
501(c)(3) nonprofit that develops open safety standards.

## Licence

[MIT License with the Commons Clause](LICENSE). In short: you may use, copy and change everything here,
including inside your own company as a tool. You may not sell it: no product or service offered to others
for a fee whose value comes entirely or substantially from this software, hosting and consulting included.
That condition makes this a source-available licence, not an open-source one. The licence text governs;
this summary does not.
