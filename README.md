# secret-broker

An MCP server that lets an AI agent call a backend that needs a secret, without the secret ever
reaching the model, the agent harness, its logs or the tool results.

The agent writes a placeholder, `{{secret:NAME}}`, where the value belongs. The broker checks the
request against a policy you wrote, puts the value in, sends the request itself, and returns the
answer with every copy of every stored value replaced by `[REDACTED:NAME]`: raw, and in the
encodings a backend is likely to echo it in (base64, URL encoding, hex, JSON and HTML escaping,
and others listed in the [threat model](docs/threat-model.md#redaction)). Values are entered by
a person on the command line, never through the model.

**Status: 0.1.0.** Reviewed once by its maintainers (2026-12-03); not independently audited. Read
the threat model's limits before you rely on it.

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

## Tools

| Tool | What it does | Returns a value? |
|---|---|---|
| `list_secrets` | Names, descriptions, allowed hosts, methods and placements, and usage counts | No |
| `http_request` | Sends an HTTPS request with `{{secret:NAME}}` placeholders filled in, if the policy allows each one there | No: every copy of every stored value is redacted, and compressed bodies are withheld |
| `sign` | HMAC-SHA-256/512, Ed25519 or ML-DSA-65 over bytes you supply, with a stored key the policy lets sign | No: the signature, and for Ed25519/ML-DSA the public key |
| `generate_secret` | Creates a random value for a secret the policy declares with `allow_generate`, straight into the store | No: only the name |
| `tls_info` | For a host in the policy: the TLS version and key-exchange group it negotiates, whether it picks the post-quantum hybrid `X25519MLKEM768` when offered, and its certificate | No secrets involved |

There is deliberately **no tool to enter or read a value**. A value typed into a conversation has
already reached the model's provider, the harness and its logs; `secret-broker set` reads it from a
hidden prompt instead.

## Install and start

Needs Python 3.12 or later and [uv](https://docs.astral.sh/uv/), on macOS or Linux.

```sh
cd secret-broker                               # in a clone of this repository
sh install.sh                                  # --aws for the aws store; run it again to update
secret-broker policy init                      # writes ~/.config/secret-broker/policy.toml
secret-broker policy add ACME_TOKEN \
    --host api.acme.example --method GET --placement header:Authorization \
    --description "Acme API, read-only token" --rate-limit 60/minute
secret-broker set ACME_TOKEN                   # hidden prompt, asked twice; or pipe it on stdin
```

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
secret-broker token new                        # prints a bearer token once; only its hash is kept
secret-broker serve --http                     # 127.0.0.1:8765, path /mcp
claude mcp add --transport http secret-broker http://127.0.0.1:8765/mcp \
    --header "Authorization: Bearer <the token>"
```

The broker listens on loopback by default and refuses to listen anywhere else without
`--tls-cert` and `--tls-key`. Requests without the token get 401 before they reach MCP. The token
is a credential for the broker (stored in the client's configuration); what it can do is bounded
by the policy. See [docs/hosting.md](docs/hosting.md) for running one for a team.

## The policy

A TOML file with no values in it, `~/.config/secret-broker/policy.toml` (or
`$SECRET_BROKER_HOME/policy.toml`). Everything it does not allow is refused. See
[examples/policy.toml](examples/policy.toml).

| Per secret | Meaning |
|---|---|
| `hosts` | Where it may be sent: `api.example.com` (port 443), `api.example.com:8443`, or `*.example.com` (subdomains, not the apex; never on a domain where others can get a subdomain) |
| `methods` | HTTP methods it may be sent with; default `["GET"]` |
| `placements` | Where in the request: `header:<Name>`, `query:<param>`, `body`, `path`. Never the host, a header name, a query parameter name or the fragment |
| `rate_limit` | e.g. `60/minute`, per broker process |
| `sign` | Signing algorithms it may be used for: `hmac-sha256`, `hmac-sha512`, `ed25519`, `ml-dsa-65` |
| `key_encoding` | How a signing key is stored: `utf-8` (default), `base64`, `hex` (raw seeds), or PEM |
| `allow_generate` | The agent may create its value with `generate_secret` (once; never replace it) |
| `store` | `keychain`, `file` or `aws`; default from `[store]` |
| `aws_secret_id`, `aws_json_key` | For the `aws` store: the AWS secret, and a key in its JSON |

| Global | Meaning |
|---|---|
| `allowed_hosts` | Hosts a request with no secret may call. Any host named for a secret may also be called without one |
| `allow_private` | Host names or networks (CIDR) that may resolve to private, loopback or link-local addresses. A cloud metadata address must be named exactly (`169.254.169.254/32`) |
| `ca_file` | Extra trust anchors (PEM), for backends with a private CA |
| `max_response_bytes`, `timeout_seconds`, `max_redirects`, `response_headers` | Limits, and extra response headers to return (`set-cookie` and authorization headers never are) |

Edit it with `secret-broker policy add|remove|check|show`, or by hand and then
`secret-broker policy check`. The broker reads it at start: restart the server after a change.

## Stores

| Store | Where values are | Notes |
|---|---|---|
| `keychain` (default) | The OS keychain, through `keyring` (macOS Keychain, Windows Credential Locker, Secret Service on Linux) | Simplest on a laptop |
| `file` | `secrets.enc.json`: each value sealed with AES-256-GCM, bound to its name | The file key comes from a passphrase file through scrypt (`file_key = "passphrase-file"`), or is a random key kept in the keychain (`file_key = "keychain"`) |
| `aws` | AWS Secrets Manager, read when a request needs it, with the credentials of whoever runs the broker | Read-only from the broker; install with `sh install.sh --aws` |

A value is read from its store for one tool call and not kept afterwards (Python cannot promise to
wipe memory; see the threat model). To check an answer, `http_request` reads every value the
policy names, not only those it sends: with the `aws` store, that is one Secrets Manager read per
secret per request.

## Audit log

`~/.config/secret-broker/audit.log`: one JSON line per tool call with the time, tool, outcome,
secret names, destination host, method, HTTP status and, for a refusal, a reason code. Never a value
and never a body.

## Development

```sh
cd secret-broker
uv sync --locked
uv run pytest          # local HTTPS server with a CA made for the run; no network
uv run ruff check . && uv run ruff format --check .
```

The tests prove, among other things, that no tool result, log line (at DEBUG), audit line or
printed output contains a stored value in any encoding the redactor knows, driving every tool
through the MCP SDK's client in process, over stdio and over HTTP.

`uv.lock` is the one list of what the broker runs and is built with, each package by hash: its
`build` group is the build backend, and asks for what `[build-system]` asks for (a test checks).
After a change to `pyproject.toml`, run `uv lock`; `install.sh` reads the lock as it is and
refuses one that does not match `pyproject.toml`.
