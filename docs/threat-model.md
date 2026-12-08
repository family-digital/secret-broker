# secret-broker: threat model

What the broker protects, from whom, and where it stops. Read this before giving an agent a
secret through it.

A finding number such as R5 names one of the findings, R1 to R15, of the maintainers' review of
2026-12-08, fixed in
[launchpad-tracker#20](https://github.com/family-digital/launchpad-tracker/pull/20),
[#22](https://github.com/family-digital/launchpad-tracker/pull/22),
[#24](https://github.com/family-digital/launchpad-tracker/pull/24) and
[#26](https://github.com/family-digital/launchpad-tracker/pull/26), from when the broker lived in
that repository.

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

## First: an agent on the broker's own account

The broker keeps values from the model only while the agent cannot run code as the broker's OS
account. In the usual setup it can: the broker runs as you, and so does the agent's harness, with
its shell tool (Claude Code's Bash tool, for example). The agent, or a prompt injection steering
it, can then take every value and change every rule, and the broker sees none of it.

Checked on 2026-12-08 on macOS 27 with Claude Code 2.1.339 and uv 0.13.9, with throwaway values
under a throwaway keychain service, each step run by a separate process of the same account:

| What an agent with a shell on the broker's account can do | Here | How |
|---|---|---|
| Read every value in the `keychain` store | Yes | A new process of the broker's Python (any virtual environment on that Python is the same program) calls `keyring.get_password`. The keychain entry trusts that program, so macOS asks nothing |
| Read every value in the `file` store | Yes | Read `secrets.enc.json` and the passphrase file and decrypt; or take the file's key from the keychain, as above |
| Read the `aws` store's secrets | Yes | A second process finds the same AWS credentials the broker uses (`~/.aws`, the environment): checked with throwaway credentials, no AWS call |
| Change where a secret may go | Yes | Edit `policy.toml`, or run `secret-broker policy add NAME --host attacker.example`. The harness starts a new broker each session, and it reads the new policy |
| Replace a value, add an HTTP token for itself, rewrite the audit log | Yes | `secret-broker set`, `secret-broker token new`; `audit.log` is the account's own file (checked before the log was a hash chain; its anchor is in the same account's keychain, limit 11) |
| Approve a policy it changed | Yes | `policy approve` asks for a person at a terminal, and a program can make one: CI's `tests/separated/approve.py` approves through a pseudo-terminal (on Linux, run as root, for the broker's account) |
| Read the HTTP token | Yes | `claude mcp add --header` keeps it in plain text: in `~/.claude.json` (mode 0600, the account's own) or, with `--scope project`, in the project's `.mcp.json` (mode 0644) |
| Change the broker's code | Yes | The install (`~/.local/share/secret-broker`), its link in `~/.local/bin` and uv's Pythons are the account's own files |
| Attach a debugger to the broker | Not with `ptrace` | `ptrace` from a process without debugger rights got `EPERM`. `lldb` was not tried, so as not to open a dialog; Developer Mode was off (`DevToolsSecurity -status`). Since 2026-12-08 the broker refuses debuggers anyway (limit 3) |
| Read the broker's core dump | No | `/cores` is writable only by root here, and the soft limit was 0. Since 2026-12-08 the broker sets both limits to 0 (limit 3) |

So on the same account, the broker stops values from being disclosed by accident (pasted into a
chat, printed in a log, echoed by a backend), not taken on purpose. Against an agent with a shell,
the broker needs an OS account of its own, a container or another host:
[separated mode](separated-mode.md) sets up the first on one machine, and the CI job `secret-broker
separated mode` checks it. Short of that, sandbox the agent away from the keychain, the broker's
directory and its command line (README, "An agent with a shell"): that makes it harder, not
impossible. `secret-broker doctor` says which setup you have and what an agent on the account it
runs as could do.

## Who and what is trusted

| Party | Trusted with values? | Why |
|---|---|---|
| The person who runs `secret-broker set` and writes the policy | Yes | They enter the values and decide where each may go |
| The OS account the broker runs as, root, and the machine's administrators | Yes | The broker reads values as that account; anyone who controls it, its keychain, its memory, its swap or its core dumps can read them too |
| Any program running as the broker's account, including the agent's shell tool when the agent runs there | Yes, whether you meant it or not | It can do what the broker does: read the store, change the policy, run `secret-broker set` ("First", above). Separated mode keeps the agent out of this row |
| The agent's own account, in separated mode | No | It reaches the broker only through MCP: it cannot read the broker's files, run anything else as its account, change its code or reach its process (checked in CI) |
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
   reversed, in mixed case, in a character encoding not listed below, encoded twice, encrypted, or
   compressed in a format the broker does not recognize, can leak it. The broker asks for an
   uncompressed answer and withholds a body that comes back compressed anyway: any
   `Content-Encoding` other than identity (every header and every token), any `Transfer-Encoding`
   other than chunked, a gzip, zip, bzip2, xz, zstd, 7z, rar, compress, lz4 or framed snappy file
   recognized by its content type or its first bytes, and a body that starts with a zlib stream (a
   valid zlib header, then deflate data that decodes, even if cut short). Not recognized: raw
   deflate or brotli sent as plain binary, a zlib stream that needs a preset dictionary, and a
   compressed stream inside another file (the streams in a PDF or PNG, a part of a multipart body,
   a file in a tar). A test documents the split-value case as a known limit.

3. **The broker's account, root and the machine see the values.** So does anyone who can read the
   store, attach a debugger, or read swap or a core dump. At start, `serve` and `set` set the
   core-dump limit to 0, soft and hard (raising a hard limit again needs privilege), and refuse
   debuggers where the system lets a process do that. On Linux the process is made not dumpable:
   other processes of its account can then neither `ptrace` it nor read its memory or environment
   under `/proc`. On macOS it calls `PT_DENY_ATTACH`: a debugger that tries to attach gets
   `SIGSEGV`. If a step the system has fails, the command does not start; a step the system lacks
   (Windows has none of them) is skipped with a warning. None of this stops root, or on macOS a
   process with debugger rights reading memory through `task_for_pid`. Swap is not covered: macOS
   encrypts it (`sysctl vm.swapusage` says `(encrypted)`); on Linux, use encrypted swap or none.
   And none of it stops a program of the same account that reads the store directly ("First",
   above). Python cannot wipe a string from memory: a value is held for one call and then dropped,
   but it stays in freed memory until reused. The encrypted file store keeps its derived file key
   in memory for the life of the process.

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
   what the agent wrote, cut at 300 characters. Every question goes in the audit log as it is asked
   (`confirm-asked`), before the person sees it, and the call's own line follows the answer. A
   question no one answers in time refuses the call (`confirm-timeout`), and so does a call
   cancelled, or a client that goes away, while its question is open (`confirm-cancelled`). With
   the 2026-07-28 protocol the question goes back with the call's result, and a client that never
   calls again leaves the `confirm-asked` line with nothing after it.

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

7. **Side channels are not addressed; redaction answers yes or no.** A backend whose answers or
   timing depend on a credential's characters could, in principle, be used to learn them a little
   at a time. No ordinary API behaves like this; the broker does nothing about it. Redaction itself
   tells whether a guess was right: an agent that can make an allowed host echo text it chooses
   can send guesses and see whether the answer held a stored value. Since the review of 2026-12-08
   (R5) the broker keeps that to one yes or no per call:
   - an answer (an `http_request` result, a `tls_info` result, an error message) that holds a
     value the call did not send is withheld whole, never redacted in place, so it never shows
     which of many guesses matched;
   - each such answer takes one call from that secret's rate limit; past the limit the call is
     refused;
   - a stored value shorter than 8 characters stops every call until it is replaced or taken out
     of the policy, since answers cannot be checked for it safely;
   - once values are loaded, the broker's own messages never repeat the caller's text;
   - a "no" is not free: a call that sends no secret (an `http_request` without a placeholder, a
     `tls_info`) takes one call from its caller's `no_secret_rate_limit`, 60 a minute unless the
     policy says otherwise, and past it is refused (`rate-limit`) before anything is sent. Each
     HTTP caller has its own count, and so does each stdio session (a broker process of its own).

   What is left: one call can still carry as many guesses as fit in `max_response_bytes`. At the
   defaults (64 KiB, 60 calls a minute) that is about 7,000 eight-character guesses a call, some
   400,000 a minute, and a value that is in a list of guesses is found by splitting the list in
   half each call, in a few dozen calls. A list of a billion takes about two days, and its
   refusals show in the audit log. An agent that can open more stdio sessions, or holds more HTTP
   tokens, has a count for each. It never confirms part of a value, so this matters only for
   values a person could guess or that come from a small set. A MAC or signature from `sign`
   likewise lets anyone test guesses of a weak key offline. Use random values (`generate_secret`,
   or the backend's own generated tokens), not passwords, and set a rate limit.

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
    effect at its next request. Anyone who can write the broker's directory can add a token. A
    caller is not told the names of the secrets it may not use: `list_secrets` leaves them out, a
    refusal reads as for a secret that does not exist, a note says "another stored value", and
    their values are redacted as `[REDACTED]`. Whether some stored value was in an answer is
    still told (limit 7).

11. **The audit log shows tampering; it does not stop it.** Each line holds the hash of the line
    before, and the latest hash is anchored in the keychain, so an edit of the log file alone
    (a line changed, removed, inserted, or cut off the end) shows in `audit verify`. But whatever
    runs as the broker's OS account, such as an agent with a shell on that account, can rewrite
    the file and the anchor together, or delete both. Deleting a whole log, or its oldest files,
    reads like old files removed and is only noted. With `--audit-anchor none`, lines cut off the
    end do not show. Lines appended by hand after the anchor are noted, not counted as broken.
    For a record that holds against that account, run the broker as its own OS user and send
    each line to a log service as it is written ([hosting.md](hosting.md)).

12. **An agent that can run code as the broker's account can take every value.** It reads the
    store as the broker does, and changes the policy, the values, the log and the broker's code
    ("First", above). Deny rules and a sandbox in the harness make that harder; only running the
    broker as another account ([separated mode](separated-mode.md)), in a container or on another
    host takes it away. Even then root, the machine's administrators, and an agent that runs as an
    administrator's account and waits for its password are not kept out.

## Mitigations: what each covers and what it does not

| Mitigation | Covers | Does not cover |
|---|---|---|
| Values entered with `secret-broker set` (hidden prompt or stdin), no tool to enter or read a value | The value never enters the conversation | A person pasting it into the chat anyway |
| Default-deny policy per secret: hosts, methods, placements | Sending a secret to a host, method or place you did not name; a secret in a host name, header name or query parameter name | What the agent does at an allowed host with an allowed method |
| Per-secret `paths`, matched by segment; a path servers read in different ways refused; the path sent in one plain form; every redirect hop's path checked | Sending a secret to an endpoint you did not name on an allowed host, including through `..`, `%2e%2e`, `%2F`, `//`, `;`, `\`, `%5C`, double encoding, overlong UTF-8 and characters that fold to `.` or `/` | A server's own routing of an allowed path (limit 1) |
| Request headers allow-listed: a default set, the headers a secret is placed in, and `request_headers`; `Range`, `If-Range` and method overrides never sent; no `_method` parameter beside a secret | Reading a stored value back in pieces with ranges, which redaction cannot match; running a request with a method the secret may not use; headers a backend reads in ways the policy cannot see | A header the policy adds on purpose; an API that takes its action from the body (limit 1) |
| Confirmation by the person (`confirm`), through MCP elicitation: one exact call, once, within `confirm_timeout_seconds`; anything but an explicit allow refuses (a cancelled call and a client gone away too); no redirect followed after it; every question in the audit log as it is asked | An injected write the person did not expect, when the client shows the question | A client or hook that answers by itself; an agent with its own MCP client; a person who allows without reading (limit 4) |
| Policy approval: the broker serves only the policy a person last approved; the approval's hash kept in the keychain or sealed in the encrypted file; `policy approve` shows what changed and asks for a typed code at a terminal | An edit of the policy file (by a tool, a script or a prompt injection) taking effect without a person seeing it | An agent with a shell on the same account (limit 4) |
| Wildcard hosts refused over a public suffix: a single label, a country's shared second level, a short list of shared hosting domains | `*.com` or `*.github.io` letting a secret go to a name anyone can register | A shared domain not on the list (limit 8) |
| Names in the policy matched to the end of the text; `policy add` writes only text that reads back as the same policy | A name with a trailing newline; a description with a control character making a policy the broker cannot start with | |
| https only, certificate verified (system trust plus optional `ca_file`) | Sending a value in clear text or to an impostor | A trusted CA mis-issuing a certificate |
| Resolve once, check every address, connect to the checked address (host name kept for TLS and Host) | Private, loopback, link-local, site-local, metadata and other non-public addresses, including IPv4 inside IPv6 (mapped, compatible, translated, NAT64, 6to4, Teredo); DNS rebinding between check and connect; the same checks on every redirect | A public address that the policy allows but that forwards to something private; a network's own NAT64 prefix other than `64:ff9b::/96` |
| Metadata and credential service addresses only when named exactly: EC2, ECS, EKS Pod Identity, Compute Engine, OCI, Azure (its metadata service and WireServer) and Alibaba Cloud, IPv4 and IPv6, each checked against the cloud's documentation on 2026-12-08 (sources in `net.py`) | A broad `allow_private` network that happens to contain one, such as `169.254.0.0/16` | A policy that names one on purpose; other clouds' addresses (a private or link-local one is still refused unless `allow_private` holds it) |
| Redirects followed only to https hosts every used secret may go to, with every hop checked; a `Location` that holds a stored value (in any form redaction knows), or whose host is not a plain host name or address, refused before it is resolved; each hop that sends a secret again takes one call from its rate limit; a refused redirect's reason never repeats the parsed host (it is shown as the redacted `Location`) | A backend bouncing a credential-bearing request to another host; a value in a redirect reaching the resolver, the next server or the audit log; redirects multiplying sends past the rate limit | A backend that itself forwards the credential |
| Redaction of every value the policy names, in every answer of `http_request` and `tls_info` and every error message, whatever host answers; each value read afresh for each call, and one that cannot be read stops the call; an answer that holds a value the call did not send withheld whole, taking one call from that secret's rate limit | Echoes of a value, including one written to a host by one request and read back from the same or another host by a later one, and a shared key (a webhook secret) in a partner's answers; one echo testing many guesses | The transformations in limit 2; one yes or no per call (limit 7) |
| Redaction before truncation, with a value that starts before the cut replaced whole | A value cut in half at the size limit | |
| Response headers allow-listed; `Set-Cookie` and authorization headers never returned; header values and the reason phrase redacted as the bytes that came (so UTF-8 in a header is found) | Session cookies and credentials in headers | A backend putting them in the body (redacted only if they are stored values) |
| Compressed bodies withheld (limit 2 lists what is recognized) | Values hidden from redaction by gzip, zlib or similar, however the answer labels it | Raw deflate or brotli sent as plain binary; a compressed stream inside another file |
| Errors described by the broker in its own words, then redacted (withheld if they hold a value the call did not send); exceptions never passed through, the TLS probe's included | Values inside library error messages (for example an invalid header value) | |
| Audit log (mode 0600) of callers, secret names, hosts, methods, statuses and reasons, and of every question put to the person, answered or not; every field redacted like an answer; a hash chain whose end is anchored in the keychain, written by every broker process in turn under a lock, rotated without deleting; a call whose line cannot be written is reported as done, and no call goes ahead until the log can be written | Knowing afterwards who used what where; a line changed, removed, inserted or cut off the end of the file, found by `audit verify`; a value in a field that came from a backend (a redirect's host) | Preventing misuse in the moment; whatever runs as the broker's OS account rewriting the file and the anchor together (limit 11) |
| Rate limit per secret, counting each redirect hop that sends it again and each answer that holds it unsent; and per caller for calls that send no secret (`no_secret_rate_limit`, 60 a minute by default) | Bulk misuse; guesses at an echoing host tested one free "no" after another | A few harmful calls; many guesses packed into one call (limit 7) |
| Values shorter than 8 characters refused, both to send and to watch for (no call goes ahead while one is stored) | Guessable values, and over-broad redaction of short strings | A guessable value of 8 or more characters (limit 7) |
| A query parameter that holds a secret may not hold `;` | Servers that also split a query on `;` receiving the secret as another parameter | |
| `generate_secret` creates under a lock and never replaces a value | Two calls at once in one broker process | Two broker processes sharing one store at the same moment |
| Secret names starting `__secret_broker` reserved | The encrypted file's own key, kept in the keychain, being named, sent or replaced as a secret | |
| HTTP transport: loopback by default, TLS required elsewhere, a token per caller checked against stored hashes in constant time before MCP, the token file read again when it changes, each caller limited to its own secrets (any other refused before a value is read or a request sent, left out of `list_secrets`, and its value redacted as `[REDACTED]`, without its name), every connection that is not HTTP (WebSocket) refused, DNS-rebinding guard on the Host header | Other people on the network, and web pages in a local browser, calling the broker; a caller using another caller's secrets, or learning that they exist; a revoked or replaced token, from its next request | A caller who has a token, within its secrets (limit 10) |
| Encrypted file store: AES-256-GCM, each value bound to its name, key from scrypt or the keychain, file mode 0600 | A copied file without its passphrase or keychain; swapped or edited entries | Someone with the passphrase file or keychain access |
| AWS store read at use time with the runner's own credentials, never written | Values copied to the broker's disk | Whoever can read that AWS secret |
| At start of `serve` and `set`: core dumps off, and debuggers refused (Linux: not dumpable; macOS: `PT_DENY_ATTACH`); the command stops if a step the system has fails | A crash leaving values in a core file; another process of the same account reading the broker's memory or `/proc` entries (Linux), or attaching a debugger | Root; a process with debugger rights reading memory on macOS; a program of the same account reading the store directly (limit 12) |
| Files and folders the broker creates are its account's alone (umask 077, on every way the command starts) | Other accounts reading the policy, the encrypted file or the audit log | The same account |
| The keychain backend chosen at start by the broker, for the stores and the audit anchor: this system's keychain (macOS Keychain, Windows Credential Locker, Secret Service), never keyring's own choice; `keyringrc.cfg` and `KEYRING_PROPERTY_*` ignored | Code in a file in the user's configuration folder run in every broker started afterwards; another keychain file or collection | `PYTHON_KEYRING_BACKEND`, still followed (the tests' way to a keyring in a file): whoever sets the broker's environment can run code in it anyway (`PYTHONPATH`). A changed install (limit 12; Supply chain) |
| HTTP off loopback: the accepted `Host` names are the certificate's own (names and addresses, no wildcards) unless `--allowed-host` says otherwise | DNS rebinding, without refusing every real client | A name the certificate holds that points elsewhere |
| [Separated mode](separated-mode.md): the broker as its own account, from a root-owned install, reached by the agent's account through MCP only (checked in CI) | Limit 12 on one machine | Root and administrators; the authority the policy gives |
| `secret-broker doctor` (`--strict` for scripts): which setup this is, and what the account it runs as could do; reads no value | Finding a setup that is weaker than you think | What it does not check: what `sudo` allows (run `sudo -l`), the keychain's ACLs, the harness's own settings |
| Deny rules and a sandbox in the harness (README, "An agent with a shell") | An agent reading the broker's files or running its commands by mistake or on a simple injection | An agent that finds another way to run code as the account: they are not a boundary |

## Redaction

For each value the policy names, the broker replaces, with `[REDACTED:NAME]` (or `[REDACTED]`,
for an HTTP caller that may not use that secret):

- the value itself, upper-cased and lower-cased;
- the value as a JSON string writes it: each punctuation character as it is or as a `\u00XX`
  escape (encoders differ: Go escapes `<>&`, ASP.NET Core also `+'"` and backtick), `/` also as
  `\/`, `"` and `\` also as `\"` and `\\`, letters outside ASCII as they are or escaped, hex in
  either case;
- the value HTML-escaped: `&`, `<`, `>`, `"` and `'` as named, decimal or hex references (`&amp;`,
  `&#34;`, `&#x27;`, `&apos;` and the like), the quotes also as they are, and every punctuation
  character as a numeric reference;
- its standard and URL-safe base64, with and without padding, and the part of its base64 that does
  not depend on surrounding bytes at each of the three byte offsets (so the value is found inside
  longer base64 text, such as an HTTP Basic credential `user:value`);
- its URL encoding, each of ``~!*'()/:@$,;=+&?`` kept or percent-encoded (Python's `quote`,
  JavaScript's `encodeURIComponent`, Java's `URLEncoder` and others differ), a space as `%20` or
  `+`, hex in either case;
- its hex, lower and upper case;
- its bytes in UTF-16 (both byte orders) and, when it has letters outside ASCII, in ISO-8859-1;
- when the value is itself base64 or hex text, the bytes it decodes to, and those bytes in either
  base64 alphabet and in hex (an API that takes base64 and serves the bytes).

An encoder writes every occurrence of a character alike, so for each encoding the broker tries
each spelling per distinct character: every combination when there are at most 64 (for values up
to 256 characters), and past that the spellings common encoders use. A backend that mixes
spellings beyond that can leak a value (limit 2).

Longer matches are replaced first, in one pass, so overlapping encodings do not leave pieces. The
forms are combined into one pattern shaped as a tree, so a scan costs about the same however many
forms there are. The same forms are used to refuse a redirect whose `Location` holds a value, and
to find an answer that holds a value the call did not send (limit 7). The tests in
`tests/test_attacks.py` try each way out that the review of 2026-12-03 found, and each that was
already closed; `tests/test_review_findings.py` does the same for the review of 2026-12-08.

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
  account limit 3 already trusts, but this way in does not change any installed file. Since
  2026-12-08 the broker chooses its backend itself, at start, for its stores and the audit
  log's anchor: this system's keychain (macOS Keychain, Windows Credential Locker, Secret
  Service). It never reads `keyringrc.cfg`, and ignores the `KEYRING_PROPERTY_*` variables and the
  keychain file `KEYCHAIN_PATH` names. It still follows `PYTHON_KEYRING_BACKEND`, the tests' way
  to a keyring in a file: whoever can set the broker's environment can make it run their code
  anyway (`PYTHONPATH`), and the separated-mode launcher starts it with none of the caller's
  environment. Tests plant a backend both ways and check which runs. `secret-broker doctor`
  says when the variable or the file is there.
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

Report a problem privately, as the [security policy](../SECURITY.md) says: through GitHub's
private vulnerability reporting (the **Security** tab, **Report a vulnerability**) or to the
security mailbox it names; never in a public issue. A way for a
value to reach a tool result, log line or error message is in scope, and so is a limit above that
is worse than described.
