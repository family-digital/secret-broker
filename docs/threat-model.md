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
| Callers of the HTTP transport | Not with values; with the policy's authority | A caller with the token can make any request the policy allows |

## Limits, honestly

1. **Authority is not hidden, only the value.** An agent that may send `ACME_TOKEN` to
   `api.acme.example` with `DELETE` can delete whatever that token can delete there. The broker
   checks host, method and placement; it does not check paths, bodies or intent. Give the broker
   the narrowest token the backend offers (read-only where you can), allow only the methods
   needed, and set a rate limit.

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
   intended one. What helps: narrow policies, human approval of `http_request` calls in the
   harness for anything that writes, separate read and write secrets, rate limits, and reading the
   audit log.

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
   hosting platform's shared domain, a user-content domain): name the exact host.

9. **A slow backend can hold a call.** `timeout_seconds` bounds each connect and each read, not the
   whole exchange, so a server that sends a byte at a time can keep a call open for a long time.
   This costs availability, never a value.

10. **The HTTP transport has one token for all callers.** Everyone with it has the same authority.
    The token lives in each client's configuration, which the harness can read. Rotate it with
    `secret-broker token new` (it replaces the old one).

## Mitigations: what each covers and what it does not

| Mitigation | Covers | Does not cover |
|---|---|---|
| Values entered with `secret-broker set` (hidden prompt or stdin), no tool to enter or read a value | The value never enters the conversation | A person pasting it into the chat anyway |
| Default-deny policy per secret: hosts, methods, placements | Sending a secret to a host, method or place you did not name; a secret in a host name, header name or query parameter name | What the agent does at an allowed host with an allowed method |
| https only, certificate verified (system trust plus optional `ca_file`) | Sending a value in clear text or to an impostor | A trusted CA mis-issuing a certificate |
| Resolve once, check every address, connect to the checked address (host name kept for TLS and Host) | Private, loopback, link-local, site-local, metadata and other non-public addresses, including IPv4 inside IPv6 (mapped, compatible, NAT64, 6to4, Teredo); DNS rebinding between check and connect; the same checks on every redirect | A public address that the policy allows but that forwards to something private; a network's own NAT64 prefix other than `64:ff9b::/96` |
| Metadata addresses only when named exactly | A broad `allow_private` network that happens to contain `169.254.169.254` | A policy that names it on purpose |
| Redirects followed only to https hosts every used secret may go to, with every hop checked; a refused redirect's reason never repeats the parsed host (it is shown as the redacted `Location`) | A backend bouncing a credential-bearing request to another host | A backend that itself forwards the credential |
| Redaction of every value the policy names, in every answer of `http_request`, whatever host answers; a value that cannot be read stops the call | Echoes of a value, including one written to a host by one request and read back from the same or another host by a later one, and a shared key (a webhook secret) in a partner's answers | The transformations in limit 2 |
| Redaction before truncation, with a value that starts before the cut replaced whole | A value cut in half at the size limit | |
| Response headers allow-listed; `Set-Cookie` and authorization headers never returned; header values and the reason phrase redacted as the bytes that came (so UTF-8 in a header is found) | Session cookies and credentials in headers | A backend putting them in the body (redacted only if they are stored values) |
| Compressed bodies withheld (limit 2 lists what is recognized) | Values hidden from redaction by gzip or similar, however the answer labels it | A compressed stream with no header sent as plain binary |
| Errors described by the broker in its own words, then redacted; exceptions never passed through | Values inside library error messages (for example an invalid header value) | |
| Audit log of names, hosts, methods, statuses and reasons | Knowing afterwards what was used where | Preventing misuse in the moment |
| Rate limit per secret | Bulk misuse | A few harmful calls |
| Values shorter than 8 characters refused | Guessable values, and over-broad redaction of short strings | A guessable value of 8 or more characters (limit 7) |
| A query parameter that holds a secret may not hold `;` | Servers that also split a query on `;` receiving the secret as another parameter | |
| `generate_secret` creates under a lock and never replaces a value | Two calls at once in one broker process | Two broker processes sharing one store at the same moment |
| Secret names starting `__secret_broker` reserved | The encrypted file's own key, kept in the keychain, being named, sent or replaced as a secret | |
| HTTP transport: loopback by default, TLS required elsewhere, bearer token checked against a stored hash before MCP, every connection that is not HTTP (WebSocket) refused, DNS-rebinding guard on the Host header | Other people on the network, and web pages in a local browser, calling the broker | A caller who has the token |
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

## Reporting

See the repository's [SECURITY.md](../../SECURITY.md). A way for a value to reach a tool result,
log line or error message is in scope, and so is a limit above that is worse than described.
