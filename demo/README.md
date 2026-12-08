# The demo

`demo.py` shows, in a few seconds, what the broker does. An MCP client, standing in for the agent,
calls a local HTTPS backend through the real broker with a placeholder in place of a token. The
backend receives the real token, the agent gets the backend's echo back with the token redacted,
and calls the policy does not allow are refused. Every step is checked, so the demo is also a test:
it exits 1 when a step does not behave as it shows.

## Run it

On macOS or Linux, with Python 3.12 or later and [uv](https://docs.astral.sh/uv/), from the root
of a clone:

```sh
uv sync --locked
uv run python demo/demo.py
```

It prints each step and exits 0. Its output fits 80 columns, with colour only on a terminal and
not when `NO_COLOR` is set.

## What each step shows

1. **The person writes a policy and approves it.** The policy lets `DEMO_TOKEN` go to one host
   (the demo's backend), with `GET`, to one path (`/v1/echo`), in the `Authorization` header.
   `secret-broker policy approve` runs at a pseudo-terminal and the demo types the code it shows,
   as a person would (the tests do the same; so can an agent with a shell, which is why the threat
   model's limit 4 says approval stops silent edits, not that agent). `secret-broker set
   DEMO_TOKEN` then stores the token, piped on its standard input.
2. **The agent asks what it may use.** `list_secrets` returns names, descriptions and where each
   secret may go. No tool returns a value.
3. **An allowed call.** The agent sends `Authorization: Bearer {{secret:DEMO_TOKEN}}`. The backend
   receives the real token: the demo shows its first 4 characters and its length, never the rest.
   The backend echoes the header as it came and the token base64-encoded, and the agent gets
   both back as `[REDACTED:DEMO_TOKEN]`.
4. **Calls the policy does not allow.** The same header to another path on the same backend, and
   to another host. The broker refuses each before resolving a name or reading the token, says
   why, and the backend receives nothing.
5. **The audit log.** `secret-broker audit show` lists the four calls: tool, outcome, status or
   reason, host and secret name, never a value. `secret-broker audit verify --anchor none` finds
   the hash chain intact. Its lines are wider than 80 columns: where the output is narrower
   (80 columns, or the terminal's width), they are broken where columns meet, and the demo says
   so.
6. **Checked.** The list of every check the demo made. The last one searches for the token in
   every form the broker's redaction knows (raw, base64, hex, URL and JSON escapes, and the rest
   in the [threat model](../docs/threat-model.md#redaction)) in every tool result, the server's
   instructions and tool list, every file in the broker's folder, the broker's standard error,
   every command's output and the demo's own narration, and finds it in none.

It ends by saying what it does not show: a boundary against an agent that can run code as the
broker's own OS account. Such an agent can read the store, here the passphrase file and the
encrypted file in the demo's folder, or change the policy. See
[An agent with a shell](../README.md#an-agent-with-a-shell) and limit 12 of the
[threat model](../docs/threat-model.md#limits-honestly).

## What it touches

Nothing outside a temporary folder of its own, made where Python's `tempfile` makes folders
(`TMPDIR`), shown as `$DEMO`, and removed at the end, also when a step fails or on Ctrl-C:

- **The broker's folder** is `$DEMO/broker`: its policy, the approval copy, the encrypted file
  store with a passphrase file generated for the run, and the audit log. Every broker process
  the demo starts gets `SECRET_BROKER_HOME` there, and `HOME` (and the `XDG_` folders) under
  `$DEMO/home`, so nothing is written to `~/.config` or `~/.local`. Your own broker, if you
  have one, is never read.
- **No keychain.** The file store holds the token and the policy's approval, the audit log runs
  without a keychain anchor (`serve --audit-anchor none`), and every broker process gets
  `PYTHON_KEYRING_BACKEND=keyring.backends.fail.Keyring`, keyring's backend that refuses every
  call, so a keychain could not be reached even by mistake.
- **No network beyond loopback.** The backend listens on 127.0.0.1, on a port the system picks,
  with a certificate authority made for the run. The call to `elsewhere.example` is refused before
  the name is resolved.
- **No real secret.** The token is 40 random characters made for the run
  (`secrets.token_urlsafe(30)`).

## Options

| Option | What it does |
|---|---|
| `--pause SECONDS` | Waits this long before each step (default 0), to follow it live or film it |
| `--transcript FILE` | Also writes a JSON record of each step (below) |
| `--keep` | Keeps `$DEMO`, and the backend running until Ctrl-C, and prints an MCP configuration for the demo's broker (below) |
| `--check` | Prints nothing but one line, unless a check fails; then the whole narration, on standard error |

## The transcript

`--transcript FILE` writes what each step sent, received and returned, for anything that presents
the demo (a narrated video, say). It holds real output only. Two things differ from it: the
temporary folder is written `$DEMO`, and the token, where the backend received it, is masked as
on the screen (its first 4 characters, then `…`). The demo searches the transcript for the token
in every form before writing it, and writes nothing if it finds one.

```text
{
  "format": "secret-broker-demo-transcript",
  "version": 1,
  "about": "...",
  "secret": {"name": "DEMO_TOKEN", "placeholder": "{{secret:DEMO_TOKEN}}",
             "length": 40, "masked": "AbCd…"},
  "backend": "https://127.0.0.1:PORT",
  "steps": [
    {"number": 1, "title": "The person writes a policy and approves it",
     "policy_file": "$DEMO/broker/policy.toml", "policy": "<the file>",
     "commands": [{"command": "secret-broker policy approve", "typed": "approve 1234",
                   "output": "<all of it>", "exit_code": 0},
                  {"command": "secret-broker set DEMO_TOKEN", "stdin": "the token, piped",
                   "output": "...", "exit_code": 0}]},
    {"number": 2, "title": "The agent asks what it may use: list_secrets",
     "calls": [{"agent_sent": {"tool": "list_secrets", "arguments": {}},
                "agent_got_back": <the CallToolResult, as the client received it>}]},
    {"number": 3, "title": "An allowed call: the broker puts the token in",
     "calls": [{"agent_sent": {...},
                "backend_received": {"method": "GET", "path": "/v1/echo",
                                     "authorization": "Bearer AbCd…"},
                "agent_got_back": {...}}]},
    {"number": 4, "title": "Calls the policy does not allow",
     "calls": [{"agent_sent": {...}, "refusal": "<the error text>",
                "backend_received": null, "agent_got_back": {...}}, ...]},
    {"number": 5, "title": "The audit log: every call, no values",
     "commands": [{"command": "secret-broker audit show", "output": "...",
                   "exit_code": 0, "lines": ["...", ...]},
                  {"command": "secret-broker audit verify --anchor none", "output": "...",
                   "exit_code": 0, "intact": true}]},
    {"number": 6, "title": "Checked: the token appears nowhere the agent can read",
     "checks": [{"check": "...", "passed": true}, ...],
     "token_appears_nowhere": true,
     "places_searched": ["tool result 1 (list_secrets)", ...],
     "places_holding_it": []}
  ],
  "closing": "<the closing text, as printed>"
}
```

`agent_got_back` is the whole tool result: `content` (the text the model reads),
`structuredContent`, `isError`, and the MCP fields around them.

## Watch Claude Code use the demo's broker

With `--keep`, the demo leaves its folder in place and its backend running until you press
Ctrl-C, writes `$DEMO/mcp.json` and prints it:

```json
{
  "mcpServers": {
    "secret-broker-demo": {
      "command": "<the clone>/.venv/bin/python",
      "args": ["-m", "secret_broker", "serve", "--audit-anchor", "none"],
      "env": {
        "SECRET_BROKER_HOME": "$DEMO/broker",
        "PYTHON_KEYRING_BACKEND": "keyring.backends.fail.Keyring",
        "HOME": "$DEMO/home",
        "PYTHONDONTWRITEBYTECODE": "1"
      }
    }
  }
}
```

The paths in the printed copy are real ones. In another terminal, start Claude Code with that
broker and none of your own MCP servers:

```sh
claude --strict-mcp-config --mcp-config "$DEMO/mcp.json"
```

and ask it, with the URL the demo printed:

```text
Call list_secrets, then GET https://127.0.0.1:PORT/v1/echo with the header
Authorization: Bearer {{secret:DEMO_TOKEN}}
```

`--mcp-config` and `--strict-mcp-config` were checked against `claude --help` of Claude Code
2.1.339, and the file's shape (`mcpServers`, with `command`, `args` and `env` for a server it
starts) against Claude Code's MCP documentation (https://code.claude.com/docs/en/mcp), on
2026-12-08. The configuration was checked by starting it with the MCP SDK's client, as Claude
Code does, and calling both tools; not by a Claude Code session.

That session's agent has a shell on your account, as most do. It could read
`$DEMO/broker/passphrase`, decrypt the store and print the token: the broker keeps the token out
of the conversation, not away from an agent that sets out to take it
([An agent with a shell](../README.md#an-agent-with-a-shell)). When you are done, press Ctrl-C in
the demo's terminal and remove the folder it names.

## In the tests

`tests/test_demo.py` runs the demo as above with `--check`, and in-process with a token the test
knows, so it can search the output and the transcript for every form of it. It also checks that
a step that does not behave as shown fails the demo. The tests that run it are skipped on Windows,
which has no pseudo-terminal for the approval.
