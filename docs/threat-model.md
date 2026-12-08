# secret-broker: threat model

What the broker protects, from whom, and where it stops. Read this before giving an agent a
secret through it.

## What it is for

An agent needs to call a backend that requires a credential. Without the broker, the credential
sits in the agent's context: in the prompt, in a tool's arguments or in a file the agent reads.
From there it reaches the model provider, the harness's transcript and logs, any tool output
that repeats it, and anything a prompt injection can make the agent write.

With the broker, the credential stays in a store on the broker's machine. The agent refers to it
by name, `{{secret:NAME}}`, and the broker sends the request.

**The broker's promise:** a stored value does not appear in any tool result, error message, log
line or audit line, in any encoding listed under "Redaction" below, as long as the backend does not
transform it in a way not listed there.

**What it does not promise:** that the agent cannot *use* the secret. Anything the policy allows,
the agent can do, as often as the rate limit lets it, for whatever reason it was given.

## Who and what is trusted

| Party | Trusted with values? | Why |
|---|---|---|
| The person who runs `secret-broker set` and writes the policy | Yes | They enter the values and decide where each may go |
| The machine and OS account the broker runs on, and its operator | Yes | The broker reads values there; anyone who controls that account, its keychain, its memory, its swap or its core dumps can read them too |
| The store (keychain, encrypted file, AWS Secrets Manager) and whoever can read it | Yes | It holds the values |
| The backends a secret may go to | With that secret | They receive it; that is the point |
| The model, its provider, the harness, its transcript and logs | No | The broker exists to keep values from them |
| Text the agent reads (web pages, issues, files, backend answers) | No | It may carry instructions (prompt injection) |
| Callers of the HTTP transport | Not with values; each with the authority of its own secrets | A caller with a token can make any request the policy allows with the secrets that token lists |

## Limits, honestly

1. **Authority is not hidden, only the value.** An agent that may send `ACME_TOKEN` to
   `api.acme.example` with `DELETE` can delete whatever that token can delete there. The broker
   checks host, method, path (when the policy lists `paths`) and placement, and sends only the
   request headers the policy allows; it does not check bodies or intent. Give the broker the
   narrowest token the backend offers (read-only where you can), allow only the methods and paths
   needed, ask the person before writes (`confirm`), and set a rate limit.

   `paths` bound where on a host a secret goes, not what the server does there. The broker refuses
   a path that servers read in different ways (dot segments, encoded slashes and backslashes, `;`
   parameters, double encoding, invalid or overlong UTF-8, characters that fold to `.`, `/` or `\`)
   rather than guess how one server reads it, and sends the path in one plain form. It cannot see a
   server's own routing: a rewrite, a proxy in front of another service, or an allowed path that
   is itself an open forward (`/v1/items/fetch?url=...`). A server that ignores case reads an
   allowed path as that same path, so matching with case loses nothing.

   A request's method is bounded only as far as the server takes it from the request line. The
   broker never sends the method-override headers and refuses a `_method` parameter beside a
   secret, which covers the common frameworks; an API that reads the action from the body itself
   (a JSON-RPC method, a GraphQL mutation) does what the body says.

2. **Redaction covers the encodings listed below, not every transformation.** A backend that
   echoes a value split into pieces (for example half in one JSON field and half in another),
   reversed, in mixed case, as numeric HTML entities, in a character encoding not listed below,
   encoded twice, encrypted, or compressed in a format the broker does not recognize, can leak it.
   The broker asks for an uncompressed answer and withholds a body that comes back compressed
   anyway: any `Content-Encoding` other than identity (every header and every token), any
   `Transfer-Encoding` other than chunked, and a gzip, zip, bzip2, xz, zstd, 7z, rar or compress
   file recognized by its content type or its first bytes. A compressed stream with no header
   (raw deflate, brotli) sent as plain binary is not recognized. A test documents the split-value
   case as a known limit.

3. **The broker's host and operator see the values.** So does anyone who can read the store,
   attach a debugger, read swap or a core dump. Python cannot wipe a string from memory: a value is
   held for one call and then dropped, but it stays in freed memory until reused. The encrypted
   file store keeps its derived file key in memory for the life of the process.

4. **Prompt injection can cause allowed calls.** Text the agent reads (including a backend's own
   answer) can tell it to make requests the policy allows: to read data and repeat it elsewhere,
   to delete, to send a signed webhook. The broker cannot tell an injected request from an
   intended one. What helps: narrow policies (hosts, methods and `paths`), confirmation by the
   person for anything that writes (`confirm`), separate read and write secrets, rate limits, and
   reading the audit log.

   **Confirmation trusts the MCP client.** With `confirm`, the broker asks the person through the
   client (MCP elicitation) before the call, showing the caller, tool, method, host, path, which
   secrets go where and the start of the body, never a value; only an explicit allow lets the call
   through, once, for that caller, and a redirect after it is not followed. Over HTTP the question
   goes to the calling client, so it reaches a person only if that client has one watching (a
   caller run unattended gets `confirm-unsupported` or no answer, and the call is refused). The
   broker cannot tell a person's answer from one the client made up. A client can be set to answer
   by itself (Claude Code's `Elicitation` hooks can), and an agent that can run its own MCP client
   against the broker (with a shell on the broker's account for stdio, or with the HTTP token) can
   allow its own calls. A person who allows without reading allows the call; the question shows
   what the agent wrote, cut at 300 characters. A question no one answers in time refuses the
   call; with the 2026-07-28 protocol the question goes back with the call's result, so a client
   that never calls again leaves no audit line for it.

   **Policy approval stops silent edits, not an agent with a shell.** The broker serves only a
   policy a person approved (`secret-broker policy approve`, or `policy add`/`remove` at a
   terminal), and keeps the approval's hash in the keychain or in the encrypted file, where an edit
   of the policy file alone cannot reach it. So an agent with a file-writing tool (or a prompt
   injection steering one) cannot widen the policy unseen. "A person" means someone at a terminal
   who types the code it shows. An agent with a shell on the same OS account can fake a terminal
   (`script`, `expect`) and approve, run `policy add` itself, write the keychain entry, or put back
   an older encrypted file together with the policy it approved. When that matters, run the broker
   as another OS user (limit 3).

5. **The data in answers is not hidden.** The broker redacts stored values, not the data the
   backend returns. Customer data, personal data or another credential that a backend returns
   (one not stored in the broker) reaches the model.

6. **A signing key is an oracle.** `sign` with an HMAC key lets the agent produce a valid MAC
   for any message: for a webhook key, that is the power to forge webhooks to whoever trusts it.
   Allow `sign` only for keys whose signatures you would let the agent make.

7. **Side channels are not addressed.** A backend whose answers or timing depend on a credential's
   characters could, in principle, be used to learn them a little at a time. No ordinary API
   behaves like this; the broker does nothing about it. Redaction itself is an oracle for whole
   guesses: an agent that can make an allowed host echo text it chooses can send a guess and see
   whether it comes back as `[REDACTED:NAME]`. It never confirms part of a value, so this matters
   only for values a person could guess; so does a MAC or signature from `sign`, which lets anyone
   test guesses of a weak key offline. Use random values (`generate_secret`, or the backend's own
   generated tokens), not passwords.

8. **A wildcard host trusts every subdomain.** `*.example.com` lets a secret go to any name under
   `example.com`. Never use a wildcard on a domain where other people can get a subdomain (a
   hosting platform's shared domain, a user-content domain): name the exact host. The broker
   refuses the wildcards it knows are public suffixes: a single label (`*.com`), a country's
   shared second level (`*.co.uk`, `*.com.au`), and a short list of shared hosting domains
   (`*.github.io`, `*.amazonaws.com`, `*.pages.dev` and others, with any name under them). It does
   not carry the full Public Suffix List, which changes every month and would add a dependency, so
   a shared domain not on its list is still accepted.

9. **A slow backend can hold a call.** `timeout_seconds` bounds each connect and each read, not the
   whole exchange, so a server that sends a byte at a time can keep a call open for a long time.
   This costs availability, never a value.

10. **An HTTP caller holds the authority of its secrets.** Each caller has its own token and may
    use only the secrets it was given (`token new --name NAME --secrets A,B`); within those,
    everything the policy allows (limit 1). A token made with `--all-secrets` holds the policy's
    whole authority, as the one token of earlier versions did (it becomes the caller `default`
    that way). A token lives in its client's configuration, which that client's harness can read:
    whoever holds a leaked token holds its secrets' authority until `token revoke`, which takes
    effect at its next request. Anyone who can write the broker's directory can add a token.

11. **The audit log shows tampering; it does not stop it.** Each line holds the hash of the line
    before, and the latest hash is anchored in the keychain, so an edit of the log file alone
    (a line changed, removed, inserted, or cut off the end) shows in `audit verify`. But whatever
    runs as the broker's OS account, such as an agent with a shell on that account, can rewrite
    the file and the anchor together, or delete both. Deleting a whole log, or its oldest files,
    reads like old files removed and is only noted. With `--audit-anchor none`, lines cut off the
    end do not show. Lines appended by hand after the anchor are noted, not counted as broken.
    For a record that holds against that account, run the broker as its own OS user and send
    each line to a log service as it is written ([hosting.md](hosting.md)).

## Mitigations: what each covers and what it does not

| Mitigation | Covers | Does not cover |
|---|---|---|
| Values entered with `secret-broker set` (hidden prompt or stdin), no tool to enter or read a value | The value never enters the conversation | A person pasting it into the chat anyway |
| Default-deny policy per secret: hosts, methods, placements | Sending a secret to a host, method or place you did not name; a secret in a host name, header name or query parameter name | What the agent does at an allowed host with an allowed method |
| Per-secret `paths`, matched by segment; a path servers read in different ways refused; the path sent in one plain form; every redirect hop's path checked | Sending a secret to an endpoint you did not name on an allowed host, including through `..`, `%2e%2e`, `%2F`, `//`, `;`, `\`, `%5C`, double encoding, overlong UTF-8 and characters that fold to `.` or `/` | A server's own routing of an allowed path (limit 1) |
| Request headers allow-listed: a default set, the headers a secret is placed in, and `request_headers`; `Range`, `If-Range` and method overrides never sent; no `_method` parameter beside a secret | Reading a stored value back in pieces with ranges, which redaction cannot match; running a request with a method the secret may not use; headers a backend reads in ways the policy cannot see | A header the policy adds on purpose; an API that takes its action from the body (limit 1) |
| Confirmation by the person (`confirm`), through MCP elicitation: one exact call, once, within `confirm_timeout_seconds`; anything but an explicit allow refuses; no redirect followed after it | An injected write the person did not expect, when the client shows the question | A client or hook that answers by itself; an agent with its own MCP client; a person who allows without reading (limit 4) |
| Policy approval: the broker serves only the policy a person last approved; the approval's hash kept in the keychain or sealed in the encrypted file; `policy approve` shows what changed and asks for a typed code at a terminal | An edit of the policy file (by a tool, a script or a prompt injection) taking effect without a person seeing it | An agent with a shell on the same account (limit 4) |
| Wildcard hosts refused over a public suffix: a single label, a country's shared second level, a short list of shared hosting domains | `*.com` or `*.github.io` letting a secret go to a name anyone can register | A shared domain not on the list (limit 8) |
| Names in the policy matched to the end of the text; `policy add` writes only text that reads back as the same policy | A name with a trailing newline; a description with a control character making a policy the broker cannot start with | |
| https only, certificate verified (system trust plus optional `ca_file`) | Sending a value in clear text or to an impostor | A trusted CA mis-issuing a certificate |
| Resolve once, check every address, connect to the checked address (host name kept for TLS and Host) | Private, loopback, link-local, site-local, metadata and other non-public addresses, including IPv4 inside IPv6 (mapped, compatible, NAT64, 6to4, Teredo); DNS rebinding between check and connect; the same checks on every redirect | A public address that the policy allows but that forwards to something private; a network's own NAT64 prefix other than `64:ff9b::/96` |
| Metadata addresses only when named exactly | A broad `allow_private` network that happens to contain `169.254.169.254` | A policy that names it on purpose |
| Redirects followed only to https hosts every used secret may go to, with every hop checked; a refused redirect's reason never repeats the parsed host (it is shown as the redacted `Location`) | A backend bouncing a credential-bearing request to another host | A backend that itself forwards the credential |
| Redaction of every value the policy names, in every answer of `http_request`, whatever host answers; a value that cannot be read stops the call | Echoes of a value, including one written to a host by one request and read back from the same or another host by a later one, and a shared key (a webhook secret) in a partner's answers | The transformations in limit 2 |
| Redaction before truncation, with a value that starts before the cut replaced whole | A value cut in half at the size limit | |
| Response headers allow-listed; `Set-Cookie` and authorization headers never returned; header values and the reason phrase redacted as the bytes that came (so UTF-8 in a header is found) | Session cookies and credentials in headers | A backend putting them in the body (redacted only if they are stored values) |
| Compressed bodies withheld (limit 2 lists what is recognized) | Values hidden from redaction by gzip or similar, however the answer labels it | A compressed stream with no header sent as plain binary |
| Errors described by the broker in its own words, then redacted; exceptions never passed through | Values inside library error messages (for example an invalid header value) | |
| Audit log (mode 0600) of callers, secret names, hosts, methods, statuses and reasons; every field redacted like an answer; a hash chain whose end is anchored in the keychain, written by every broker process in turn under a lock, rotated without deleting; a call whose line cannot be written is reported as done, and no call goes ahead until the log can be written | Knowing afterwards who used what where; a line changed, removed, inserted or cut off the end of the file, found by `audit verify`; a value in a field that came from a backend (a redirect's host) | Preventing misuse in the moment; whatever runs as the broker's OS account rewriting the file and the anchor together (limit 11) |
| Rate limit per secret | Bulk misuse | A few harmful calls |
| Values shorter than 8 characters refused | Guessable values, and over-broad redaction of short strings | A guessable value of 8 or more characters (limit 7) |
| A query parameter that holds a secret may not hold `;` | Servers that also split a query on `;` receiving the secret as another parameter | |
| `generate_secret` creates under a lock and never replaces a value | Two calls at once in one broker process | Two broker processes sharing one store at the same moment |
| Secret names starting `__secret_broker` reserved | The encrypted file's own key, kept in the keychain, being named, sent or replaced as a secret | |
| HTTP transport: loopback by default, TLS required elsewhere, a token per caller checked against stored hashes in constant time before MCP, the token file read again when it changes, each caller limited to its own secrets (any other refused before a value is read or a request sent, and left out of `list_secrets`), every connection that is not HTTP (WebSocket) refused, DNS-rebinding guard on the Host header | Other people on the network, and web pages in a local browser, calling the broker; a caller using another caller's secrets, or learning that they exist; a revoked or replaced token, from its next request | A caller who has a token, within its secrets (limit 10) |
| Encrypted file store: AES-256-GCM, each value bound to its name, key from scrypt or the keychain, file mode 0600 | A copied file without its passphrase or keychain; swapped or edited entries | Someone with the passphrase file or keychain access |
| AWS store read at use time with the runner's own credentials, never written | Values copied to the broker's disk | Whoever can read that AWS secret |

## Redaction

For each value the policy names, the broker replaces:

- the value itself, upper-cased and lower-cased;
- the value as a JSON string escapes it: with and without `\/`, with `<`, `>` and `&` written as
  `\u003c`, `\u003e` and `\u0026` (as Go does), and with upper- or lower-case hex in `\u` escapes;
- the value HTML-escaped (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#x27;` or `&#39;`);
- its standard and URL-safe base64, with and without padding, and the part of its base64 that does
  not depend on surrounding bytes at each of the three byte offsets (so the value is found inside
  longer base64 text, such as an HTTP Basic credential `user:value`);
- its URL encoding (`quote` with and without `/` kept, `quote_plus`, upper- or lower-case hex);
- its hex, lower and upper case;
- its bytes in UTF-16 (both byte orders) and, when it has letters outside ASCII, in ISO-8859-1;
- when the value is itself base64 or hex text, the bytes it decodes to, and those bytes in either
  base64 alphabet and in hex (an API that takes base64 and serves the bytes).

Longer matches are replaced first, in one pass, so overlapping encodings do not leave pieces.
The tests in `tests/test_attacks.py` try each way out that the review of 2026-12-03 found, and
each that was already closed.

## Supply chain

Every package the broker loads runs in its process, beside every value it reads. What is pinned,
and how:

| What | Pinned by | Checked by |
|---|---|---|
| The broker's packages, and boto3 for the `aws` store (the `aws` extra) | Version and SHA-256 of each file, in `uv.lock` | `install.sh`: `uv pip sync --require-hashes` refuses a file whose hash differs, and a package with no hash |
| The build backend that builds the broker's wheel (hatchling and what it needs) | The `build` group in `uv.lock`, by hash; it asks for what `[build-system]` asks for (a test checks) | `install.sh`: `uv build --require-hashes` refuses a build package without a matching hash |
| The lock itself | `pyproject.toml` | `install.sh` exports with `--locked`: a lock that no longer matches `pyproject.toml` is refused, never resolved again |
| GitHub Actions in CI | Full commit SHA, with the version in a comment | A CI step fails on any `uses:` pinned another way |
| Updates | Dependabot proposes new versions of the packages and actions weekly, no sooner than 7 days after their release; security updates at once | CI runs the tests and the install on each, before review |

CI installs the broker as the README says, on Linux and macOS, and runs it. It also runs the install
from copies whose `uv.lock` has one hash changed (a runtime package, the build backend, one of the
backend's dependencies): each must stop on that hash and link nothing. A failed install or update
leaves an earlier install as it was: every file is fetched and checked before the old environment
is replaced.

Not pinned:

- **Python.** Whichever Python 3.12 or later uv finds or downloads (`UV_PYTHON` chooses). Its `ssl`
  module, and the OpenSSL under it, make every TLS connection the broker makes.
- **uv.** It does the checking; a changed uv could skip it. Install it from its documented source.
  The steps here were checked with uv 0.13.9.
- **The operating system's libraries:** the keychain behind the `keychain` store (macOS Keychain,
  Windows Credential Locker, Secret Service on Linux), the system's trust store, and the C
  libraries Python uses.
- **The keychain backend, chosen at run time.** `keyring` picks its backend from the packages
  installed beside it (in `install.sh`'s environment, only the locked ones), from the
  `PYTHON_KEYRING_BACKEND` variable, and from a `keyringrc.cfg` file in the user's configuration
  folder, which can also add a folder to Python's import path (keyring 25.7.0's `core.py`). Whoever
  can set that variable or write that file can make the broker run their code. They are the same
  account limit 3 already trusts, but this way in does not change any installed file.
- **New versions.** A locked file cannot be swapped: its hash would differ. But a new lock takes
  what the package index serves at the time. Read each update's pull request; the 7-day wait gives
  time for a bad release to be found and withdrawn first.
- **What you cloned.** `install.sh` trusts the `uv.lock`, `pyproject.toml` and source in front of
  it. Install from a commit you have read, or one CI has checked.
- **Other ways to install.** `uv tool install` and `pip install` without the lock's hashes take
  whatever the index serves.

To check an install:

```sh
secret-broker --version                                # the version in the clone's pyproject.toml
uv pip list --python ~/.local/share/secret-broker      # each package and its version
uv pip check --python ~/.local/share/secret-broker     # no dependency missing
uv export --locked --no-dev --no-emit-project --no-hashes   # in the clone: what the lock holds
```

The lock also lists packages for other systems, each with a marker. Running `sh install.sh` again
makes the environment exactly the lock's, checking every hash. None of this finds a file changed
after install by someone with the account's access (limit 3).

## Reporting

Report a problem privately, as the repository's security policy (`SECURITY.md`) says: through
GitHub's private vulnerability reporting (the **Security** tab, **Report a vulnerability**), never
in a public issue. A way for a value to reach a tool result, log line or error message is in
scope, and so is a limit above that is worse than described.
