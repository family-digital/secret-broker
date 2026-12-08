# Decisions

Each entry: what was decided, why, and whether it can be reversed. Newest last.

The entries before "secret-broker is a repository of its own" (2026-12-08) come from the decision log of `family-digital/launchpad-tracker`, where the broker lived in `secret-broker/`: the broker's own verbatim (their paths are that repository's), the shared ones on tooling, the licence, the leak check and Dependabot reworded for this one. "This repository" in them means the tracker's.

R1 to R15 are the findings of the maintainers' review of 2026-12-08, fixed in [launchpad-tracker#20](https://github.com/family-digital/launchpad-tracker/pull/20), [#22](https://github.com/family-digital/launchpad-tracker/pull/22), [#24](https://github.com/family-digital/launchpad-tracker/pull/24) and [#26](https://github.com/family-digital/launchpad-tracker/pull/26).

## 2026-12-03

### Tooling: uv with hashed lock files, Actions pinned by commit SHA
- **What:** The broker uses uv; `uv.lock` pins every package with its hash and CI installs with
  `--locked`. Every GitHub Action is pinned to a full commit SHA with the version in a comment.
  Dependabot proposes updates for both. The build backend was at first fetched at build time
  without a hash; since 2026-12-08 it is locked by hash too ("secret-broker's build backend is
  locked in its `uv.lock`").
- **Why:** The broker runs beside credentials, so it should practise the supply-chain rule: pin by
  hash, because a hash holds even if a signature scheme falls.
- **Reversible:** Yes.

### The leak check: pattern rules, account ids in context, phrases as whole tokens
- **What:** `tools/leak_check.py` checks every file's path and text, and commit messages when
  asked, for cloud account ids in context (in an ARN, after "account"/"owner", after `--profile`,
  in an `amazonaws.com` host name or path; the ids cloud documentation uses in examples,
  `123456789012`, `111122223333` and `444455556666`, are allowed), home-directory paths, email
  addresses outside the reserved example domains, public IPv4 addresses and cloud resource ids.
  It takes files or directories (through git in a repository, otherwise by walking the directory
  and skipping `.git`, `node_modules`, virtual environments and caches). A line holding
  `leak-check: allow-pattern` is exempt from the pattern rules, never from private terms. SSH
  algorithm names in OpenSSH's namespace (`name@openssh.com`) and the `git@host` user of SSH
  remotes are not email addresses.
- **Why:** A bare twelve-digit match hits timestamps, ids and digests; matching in context keeps
  the check strict where account ids actually appear. Some code must hold strings that only look
  like an address (an OID with four parts, a cloud metadata address the broker refuses), and the
  marker is visible in review.
- **Reversible:** Yes.

### secret-broker: the standard library sends the request, to a checked and pinned address
- **What:** The broker resolves a host once, refuses if any address is private, loopback,
  link-local, a metadata service or otherwise not public (unless the policy's `allow_private`
  names it; a metadata address only by exact address), and connects to a checked address with
  `http.client` while keeping the host name for TLS and the Host header. Redirects are followed by
  hand, each hop checked the same way.
- **Why:** An HTTP client library that resolves names itself cannot promise that the address it
  connects to is the one that was checked (DNS rebinding), and its automatic redirects would carry
  credentials to hosts the policy did not name.
- **Reversible:** Yes.

### secret-broker: every answer is checked for every stored value
- **What:** `http_request` redacts every value the policy names from every answer, whatever host
  answers, in the encodings a value can come back in (as sent, case-changed, HTML-escaped,
  UTF-16, ISO-8859-1, Go-style JSON escapes, and the bytes a base64 or hex value decodes to), and
  redacts header values and the reason phrase as the bytes that came. It withholds a body that is
  compressed by any `Content-Encoding` header or token, by a `Transfer-Encoding` other than
  chunked, or as a compressed file. A refused redirect does not repeat the host. `;` is refused in
  a query parameter that holds a secret; IPv4-compatible and site-local IPv6 addresses are
  private; `generate_secret` runs under a lock; the HTTP transport refuses non-HTTP connections;
  `__secret_broker` names are reserved. `secret-broker/tests/test_attacks.py` holds a test for
  each.
- **Why:** Otherwise an agent could write a value to one host and read it back from another, or
  receive a value or a compressed copy of it by another path.
- **Cost:** Each request reads every secret from its store (one Secrets Manager call per secret
  with the `aws` store), and a secret that cannot be read stops every request until it can.
- **Reversible:** Yes, at the cost of the gaps.

### secret-broker: no tool enters or reads a value; `generate_secret` only for declared names
- **What:** Values are set with `secret-broker set` (hidden prompt or stdin). `generate_secret`
  works only for a name the policy declares with `allow_generate = true` and that has no value
  yet; it never replaces a value.
- **Why:** A value typed into a conversation has already reached the model's provider and the
  harness. Letting the agent replace values would let it rotate a credential out from under the
  people who depend on it.
- **Reversible:** Yes.

### secret-broker: one bearer token for the HTTP transport, stored as a hash
- **What:** `secret-broker token new` prints a token once and keeps its SHA-256; the HTTP
  transport refuses requests without it before they reach MCP. It listens on loopback by default
  and refuses any other address without TLS.
- **Why:** Simplest safe default for one person or one group of callers. Per-caller tokens and
  per-caller policies are described in `secret-broker/docs/hosting.md` as the next step.
- **Reversible:** Yes.

### secret-broker: the encrypted file store derives its key with scrypt, or keeps a random key in the keychain
- **What:** AES-256-GCM per value, the value's name as associated data; the key from a passphrase
  file through scrypt (n = 2^17, r = 8, p = 1 by default), or a random 32-byte key in the OS
  keychain. No passphrase from an environment variable.
- **Why:** scrypt is in Python's standard library (Argon2id would add a dependency). Environment
  variables end up in harness configuration files, which is what the broker is meant to avoid.
- **Reversible:** Yes; the file records its key derivation, so another can be added.

### The licence is MIT with the Commons Clause; the licensor is Family Digital Foundation
- **What:** `LICENSE` holds the Commons Clause License Condition v1.0 over the MIT License, with
  Family Digital Foundation as copyright holder and Licensor. The README says in plain words what
  it allows and who publishes the project; `SECURITY.md` names the foundation's published security
  mailbox beside GitHub's private reporting; the package names the foundation as author.
- **Why:** The closest thing to MIT that keeps others from selling a product or service whose value
  comes substantially from this software. MIT has no patent clause, and the Commons Clause removes
  the right to sell. A licence needs a real licensor to be enforceable and to say who may
  relicense.
- **Limits:** It forbids selling, not building: a product given away free is not covered. Silence
  on patents is not an express refusal of one. It is source-available, not open source, and the
  repository says so.
- **Reversible:** For later versions, yes; copies already taken keep the terms they were taken
  under.

### Contributions take the repository's licence
- **What:** `CONTRIBUTING.md` says contributions are accepted under the repository's licence (MIT
  with the Commons Clause), citing GitHub's Terms of Service, section D.6. `SECURITY.md` names
  `main` as the supported version.
- **Why:** Contributors need to know what licence they contribute under; "inbound = outbound" is
  GitHub's default and needs no separate agreement.
- **Reversible:** Yes.

## 2026-12-04

### The leak check comes with no term list
- **What:** `tools/leak_check.py` reads private terms only from salted SHA-256 hash files a user
  names (`--terms FILE`, repeatable, or `LEAK_TERMS`, paths joined by the system's path
  separator), made with `python3 tools/leak_check.py hash TERMS_FILE` and kept outside the
  repository they check. Without one, every other rule runs and the tool says that no private
  terms were given. No hash file of terms is in the repository, and a test holds that. CI and the
  pre-commit hook run the pattern rules alone, or the terms of a list a maintainer names with
  `LEAK_TERMS`. The licensor's legal name, its website's domain (only as a whole host name, not a
  subdomain) and its published security mailbox are allowed even where a word of them is on a
  list, and so are GitHub's two service mailboxes (its support and no-reply addresses at
  `github.com`), which Dependabot writes in commit trailers.
- **Why:** A salted hash hides nothing when the salt is in the same file: hashing a dictionary of
  names, company names and short strings with it finds the terms of a list of short names. A
  published hash file publishes the very names it exists to keep out.
- **Reversible:** Yes, by keeping a list as a CI secret written to a file at run time; never by
  committing one.

### A package at a version is not an email address
- **What:** The leak check's email rule needs a domain that ends in a name of letters, so a
  package at its version (`name@version`, the version in digits) in a Dependabot commit
  message is no finding; an address at a company's domain still is.
- **Why:** The rule failed the leak check of a dependency update's pull request on a package's
  version.
- **Reversible:** Yes.

## 2026-12-08

### secret-broker moves to a repository of its own once this hardening lands
- **What:** After the hardening pull requests merge, `secret-broker/` moves to its own repository
  with its history, its own CI, Dependabot, security policy and a copy of the licence. This
  repository then points to it rather than carrying a copy, and only once the new one is public,
  so nobody loses access.
- **Why:** It is a separate product with its own Python project, its own users (anyone giving an
  agent a credential, not only people running a migration), its own security reports and its own
  releases. Nothing else in this repository calls it.
- **Reversible:** Yes, until this repository drops its copy.

### secret-broker installs from its lock, by hash, with `install.sh`
- **What:** The README's install is `sh install.sh` in `secret-broker/` (`--aws` for the `aws`
  extra). It exports the locked set from `uv.lock` with hashes (`uv export --locked`), builds the
  broker's wheel with the locked build backend (`uv build --require-hashes`), fetches and checks
  every file in a scratch environment, then makes `~/.local/share/secret-broker` afresh
  (`uv venv --clear`, which will not clear a folder that is not an environment), fills it with
  `uv pip sync --require-hashes`, adds the wheel with `--no-deps`, runs `uv pip check` and links
  the command into `~/.local/bin`. `uv tool install ./secret-broker` is no longer documented. No
  exported requirements file is committed: the script exports from the lock each time. CI runs the
  script as the README says on Linux (Python 3.12 and 3.14) and macOS (3.14), runs the installed
  command (`--help`, `--version`, `policy init`, `policy add`, `policy check`, `list`), installs
  again with `--aws`, and runs it from copies of the folder with one hash changed in `uv.lock`
  (idna, hatchling, pathspec), each of which must stop on that hash and link nothing.
- **Why:** The broker runs beside credentials, so what it loads should be what was locked. With uv
  0.13.9, `uv tool install ./secret-broker` ignores `uv.lock`: it installed cryptography 51.0.1,
  uvicorn 0.56.0 and idna 3.21 where the lock has 51.0.0, 0.55.0 and 3.20. It checks no hash of a
  runtime package either: a wrong hash passed through `--constraints`, `--with-requirements` and
  `UV_REQUIRE_HASHES` alike, with uv's cache and without. `uv pip sync --require-hashes` (also
  with the file already in uv's cache), `uv sync --locked` and `uv build --require-hashes` each
  refused a wrong hash.
  A committed export would go stale with every Dependabot update of `uv.lock` and fail CI until
  someone remade it; exporting at install time keeps `uv.lock` the one list.
- **Reversible:** Yes.

### secret-broker's build backend is locked in its `uv.lock`
- **What:** A `build` dependency group in `secret-broker/pyproject.toml` asks for what
  `[build-system]` asks for (`hatchling>=1.33.0`; a test holds the two equal), so `uv.lock` pins
  hatchling and what it needs by hash. `install.sh` and CI export that group and build the wheel and
  sdist with it as `--build-constraints ... --require-hashes`. For the broker this closes the
  2026-12-03 entry's "the build backend is fetched at build time and is not pinned by hash"; the
  root's command line keeps `tools/requirements-build.txt`.
- **Why:** One lock, kept current by Dependabot, rather than a second hashed file that nothing
  updates; and the broker needs nothing from outside its folder.
- **Reversible:** Yes.

### Dependabot waits 7 days before proposing any new release
- **What:** `cooldown: default-days: 7` on both entries of `.github/dependabot.yml`: GitHub
  Actions, and `uv` (the broker's packages, the `aws` extra, the development tools and the build
  backend's `build` group, all in `uv.lock`). Security updates are not delayed. Both ecosystems
  support `default-days` (verified 2026-12-08,
  https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference).
- **Why:** A malicious release of a package or an action is often found and withdrawn within days.
  Waiting keeps it out of the broker, which runs beside credentials, and out of CI.
- **Reversible:** Yes.

### CI fails on an action not pinned by commit SHA
- **What:** The `secret-broker` job fails if any `uses:` in any workflow is not pinned to a full
  40-character commit SHA. The job also runs on macOS (Python 3.14), as
  `secret-broker (Python 3.14, macOS)`; the Linux runs keep their names, which the ruleset
  requires, and the macOS run is not a required check.
- **Why:** CONTRIBUTING.md asks for SHA pins; a check keeps them. Most people run the broker on a
  laptop, often a Mac.
- **Reversible:** Yes.

### secret-broker: the audit log is a hash chain, its end anchored in the keychain
- **What:** Each audit line carries `seq` and `prev`, the SHA-256 of the line before it (of
  nothing, for the first). The latest seq and line hash are kept in the keychain, under the
  policy's `keychain_service`, in an entry whose name starts `__secret_broker` (reserved) and
  depends on the log's path. `secret-broker audit verify` checks every link and the anchor and
  exits 1 on a broken link, a cut-off end or a changed last line. A writer that finds the anchor
  ahead of the file continues the chain from the anchor, so the next call never hides a cut.
  `serve --audit-anchor none` (and `audit verify --anchor none`) is for hosts without a keychain.
  A failing anchor never fails a call: the broker warns once on stderr, and the next line that
  can move it records how many lines it missed (`unanchored`).
- **Why:** A plain chain shows an edit in the middle, not lines cut off the end; the anchor needs
  a second place an edit of the file alone does not reach. A keyed chain (HMAC) would hide no
  more from someone who can read the keychain, and would stop anyone verifying a shipped copy
  without the key. The limit is stated in the threat model (limit 11): whatever runs as the
  broker's account can rewrite both.
- **Reversible:** Yes.

### secret-broker: one chain for every broker process, by a lock file; rotation deletes nothing
- **What:** Every append takes an exclusive `flock` on `audit.log.lock` (waiting up to 10
  seconds), reads the end of the chain, appends one line and moves the anchor; `audit verify`
  takes a shared lock, so the anchor matches the files it reads. At 10 MiB the file is renamed
  `audit.log.N` (N one more than the highest), never deleted, and the chain runs on in a new file.
  Lines appended after a partial line start on a new line. Windows uses `msvcrt.locking` (tested in
  CI on Windows since a later entry of this day).
- **Why:** Over stdio there is one broker process per client session, all writing one file. One
  chain keeps `verify` simple and the order of lines true; per-process chains would need merging.
  `flock` locks belong to an open file, so threads exclude each other like processes do.
  Deleting old files is left to a person, because a deletion by the broker would look the same as
  one by someone hiding lines.
- **Reversible:** Yes.

### secret-broker: audit lines from before the chain are kept and reported, not checked
- **What:** Lines without `seq` (from earlier versions) stay where they are. The first chained
  line links to the last of them, and `verify` reports how many there are as not checked.
- **Why:** They were never tamper-evident, and rewriting them would change the record. Linking to
  the last one keeps a cut at that point visible.
- **Reversible:** Yes.

### secret-broker: a call whose audit line cannot be written is an error, and the broker stops
- **What:** If an audit line cannot be written (an `OSError` or a lock that does not come), the
  call's error says so in the broker's words; for a call that went through it says that, and to
  not repeat it. The line is kept in memory (up to 1000; further ones are counted), and every
  later call first writes the kept lines: while it cannot, the call is refused before anything is
  read or sent (`audit-unavailable`, kept too). Kept lines keep their own times.
- **Why:** The review of 2026-12-08 (R10) found a raw `OSError` reaching the MCP SDK after the
  request was sent, and later calls going ahead with no record. Failing closed keeps the log
  complete; a broker whose log cannot be written should not be sending credentials.
- **Reversible:** Yes.

### secret-broker: every audit field goes through the call's redactor
- **What:** The broker passes each audit line's fields (host, method, secret names, reason,
  caller) through the redactor that checks the call's answer before writing them.
- **Why:** Defence in depth for the review's R3: a redirect to `https://<value>.evil.example.test/`
  under a wildcard host put the value, lowercased, in the line's `host`. The source is fixed
  separately; the log is shipped to log services on the promise that it never holds a value.
- **Reversible:** Yes.

### secret-broker: one token per HTTP caller, each limited to the secrets it lists
- **What:** `token new --name NAME (--secrets A,B | --all-secrets)` (one of the two is required),
  `token list` (names, secrets, created, last used from the audit log; never a token) and
  `token revoke NAME`. `http-tokens.json` (mode 0600) holds each caller's SHA-256, secrets
  (`"*"` for all) and creation time; a presented token is compared with every hash in constant
  time. A caller's request that uses another secret, in a placeholder, `sign` or
  `generate_secret`, is refused before a value is read or anything is sent, with the same words
  as a secret that does not exist (the audit reason tells them apart: `caller-not-allowed`);
  `list_secrets` shows it only its secrets. The caller reaches the broker through a context
  variable the MCP SDK carries from the HTTP request to the tool call; over HTTP a call with no
  caller is refused (`no-caller`). Every audit line names its caller: `stdio`, `cli` (token
  commands) or the token's name; both are reserved. Names not yet in the policy are allowed, with
  a note.
- **Why:** The HTTP transport's one token gave every caller the policy's full authority (limit 10,
  and `docs/hosting.md`'s next step). Requiring `--secrets` or `--all-secrets` makes the broad
  token a stated choice, while still letting one person's broker serve everything. Limits stay
  with the tokens, not in the policy: the policy says where a secret may go, the token file says
  who may use it.
- **Reversible:** Yes.

### secret-broker: the token file is read again when it changes
- **What:** The HTTP transport looks at the token file's identity, size and time on each request
  and reads it again when they change; a file it cannot read refuses every caller.
- **Why:** `token revoke` and `token new` take effect at the next request without a restart. The
  review's R15 found a replaced token still accepted until a restart.
- **Reversible:** Yes.

### secret-broker: the one token of earlier versions becomes the caller `default`
- **What:** When `http-token.sha256` exists and `http-tokens.json` does not, the next
  `serve --http` or `token` command moves the hash into `http-tokens.json` as the caller
  `default` with every secret, removes the old file and says so on stderr.
- **Why:** Existing setups keep working with the authority they had, and the change is visible in
  `token list` and in every audit line (`default`). Refusing to start would break running setups
  for no gain in safety. This replaces the 2026-12-03 entry "one bearer token for the HTTP
  transport".
- **Reversible:** Yes: the hash can be written back to `http-token.sha256` by hand.

### secret-broker: the tests never touch the real keychain
- **What:** Every test runs with a keyring in memory (an autouse fixture), and every broker the
  tests start in another process uses `tests/file_keyring.py`, a keyring in a file in the test's
  folder, through `PYTHON_KEYRING_BACKEND`.
- **Why:** The audit anchor writes to the keychain on every call; without this, a test run on a
  laptop would write entries into the person's own keychain.
- **Reversible:** Yes.

### secret-broker: a secret's `paths` are matched by segment, and ambiguous paths are refused
- **What:** A secret may list `paths`: `/v1/items` (exact, one trailing `/` ignored), `*` for one
  segment, a last `**` for any number (none included). No `paths` means any path, as before. A
  request path is decoded only where that is safe (escapes of unreserved characters, `%69` is `i`;
  other escapes upper-cased), matched case-sensitively, and sent in that normal form. Refused
  outright, with reason code `path`: dot segments (also when escaped or folded: `%2e`, fullwidth
  `．`, `‥`), empty segments (`//`), raw or escaped `\` and `;`, escaped `/`, `%`, control
  characters, invalid or overlong UTF-8, and characters whose NFKC form holds `/`, `\` or `;`. A
  path outside the list is `path-not-allowed`. Every redirect hop's path is checked the same way.
  Reasons never repeat the path.
- **Why:** The review asked for an allow-list that a server cannot read as a different path. No
  one normalisation matches every server (Tomcat reads `;`, IIS reads `\`, some proxies decode
  twice), so the broker refuses what servers disagree on instead of choosing one reading. Matching
  with case loses nothing: a request is allowed only when it spells an allowed path.
- **Reversible:** Yes; loosening a refused form later is safe, tightening breaks callers.

### secret-broker: the broker serves only a policy a person approved
- **What:** `serve`, `set` and `delete` refuse a policy whose data (comments and layout aside)
  differs from the last approved one, with an exact message naming `secret-broker policy approve`.
  The approval is the policy's SHA-256 in the OS keychain, or sealed in the encrypted file when the
  policy's default store is `file`; a copy, `policy.approved.json`, is used only to show changes and
  only while its hash matches. `policy approve` lists what changed (secrets; their hosts, methods,
  paths, placements, confirm and the rest; globals; the store) and asks for a 4-digit code it
  prints; it runs only when standard input and output are terminals. `policy init`, `add` and
  `remove` at a terminal approve their own change when the policy was approved before it. A
  policy written before this change loads as it did and is refused until approved once. The
  approval covers the data as it reads back from the file, not the data the command meant to
  write (an empty `secrets` table is not written).
- **Why:** An edit of the policy file (a file-writing tool, a prompt injection) could otherwise
  widen it unseen. A person is "someone at a terminal who types a code": the strongest check
  available without a second account or device. The threat model says it stops silent edits, not
  an agent with a shell on the same account.
- **Reversible:** Yes.

### secret-broker: confirmation by the person, through MCP elicitation
- **What:** A secret's `confirm` is `never` (default), `writes` (an `http_request` with POST, PUT,
  PATCH or DELETE, any `sign`, any `generate_secret`) or `always`. Before such a call the broker
  asks through the MCP client: tool, method, URL, which secret goes where, and the agent's body or
  message (unprintable characters escaped, cut at 300 characters), never a value. Only a strict
  boolean `allow: true` lets the call through. A decline, cancel, timeout, invalid answer, failed
  request or a client without form elicitation refuses with an audit line (`confirm-declined`,
  `-cancelled`, `-timeout`, `-invalid`, `-failed`, `-unsupported`). Before protocol 2026-07-28 the
  broker sends `elicitation/create` during the call and waits `confirm_timeout_seconds` (new
  global key, default 120, 1 to 1800); from 2026-07-28 the call returns an `InputRequiredResult`
  whose state the SDK seals (AES-GCM, a key for this process, time to live of the timeout plus 300
  seconds) and binds to the call, and the broker adds the time asked and a one-time number
  (`confirm-reused` on a second use). The broker itself refuses an unconfirmed call
  (`confirm-required`) or an answer for another call (`confirm-mismatch`), whatever calls it. A
  confirmed request does not follow redirects. `policy add` sets `confirm = "writes"` when it gives
  a secret a write method and no `confirm` is set, and says so.
- **Why:** Limit 4 recommended a person approving writes in the harness; this puts the question
  where the broker can enforce the answer. `never` stays the default so existing policies behave
  as before. A redirect would send the secret where the person did not look. Checked against MCP
  SDK 2.3.0 and Claude Code 2.1.339 (which speaks both forms and shows a dialog; its `Elicitation`
  hooks can answer by themselves, which the threat model says).
- **Reversible:** Yes.

### secret-broker: request headers are allow-listed; ranges and method overrides are never sent
- **What:** A request may send only: a default set (`Accept`, `Accept-Language`, `Cache-Control`,
  `Content-Language`, `Content-Type`, `Idempotency-Key`, `If-Match`, `If-None-Match`,
  `If-Modified-Since`, `If-Unmodified-Since`, `Prefer`, `User-Agent`, `X-Request-Id`), the headers
  any secret is placed in, and the new global key `request_headers`. `Range`, `If-Range`,
  `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override` are never sent and cannot be
  added or used as a placement. A request that uses a secret may not name `_method` in a query
  parameter name or anywhere in its body, whatever the content type (code `method-override`); a
  request without a secret may. No per-secret header key: a header a secret needs is its placement.
- **Why:** The review found that forwarding any other header let `Range` read a stored value back
  in pieces redaction cannot match (R1) and let overrides run a method `methods` forbids (R2). An
  allow-list closes the class rather than the two cases. `If-Range` only matters with `Range`, and
  overrides change what `methods` checks, so no policy may allow them. Frameworks read `_method`
  from form, JSON and query alike, and some ignore the content type, so the body check is textual;
  without a secret the policy bounds no method, so nothing is gained by refusing it there.
- **Reversible:** Yes; adding a header to the default set later is safe.

### secret-broker: a wildcard over a public suffix is refused, by a short rule
- **What:** A `*.` host in `hosts`, `allowed_hosts` or `allow_private` is refused when what
  follows is a single label (`*.com`), a two-letter country code under a common shared second
  level (`*.co.uk`, `*.com.au`, `*.gov.uk`), or at or under a short list of shared hosting domains
  (`github.io`, `amazonaws.com`, `pages.dev`, `vercel.app`, `herokuapp.com` and others).
- **Why:** The full Public Suffix List would add a runtime dependency or a vendored file that
  changes monthly; the short rule covers the cases that matter. Limit 8 says a shared domain not on
  the list is still accepted.
- **Reversible:** Yes.

### secret-broker: policy names end at `\Z`, and `dump` writes only what reads back
- **What:** The name, host, header, query and rate patterns end in `\Z`, not `$`. `dump` escapes
  DEL and then checks its own text: it must be UTF-8, load as TOML and parse to the same policy,
  or `dump` raises.
- **Why:** Review R9 and R9b: `$` matched before a final newline, and JSON leaves DEL unescaped,
  which TOML forbids, so `policy add` could write a policy the broker could not start with.
- **Reversible:** Yes.

### secret-broker: a confirmation names its caller, and is bound to it
- **What:** Since HTTP callers have their own tokens, the question the person sees starts with
  `Caller: <name>` (`stdio` for the stdio session), and the caller is part of the question's
  digest. An answer given for one caller's call never lets another caller's identical call
  through. A caller is never asked about a secret its token may not use: that call is refused
  first (`caller-not-allowed`). The policy approval record keeps its own reserved name,
  `__secret_broker_policy_approval__.<16 hex of the policy path>`, apart from the audit anchor's.
- **Why:** The SDK binds the 2026-07-28 request state to the tool and its arguments but not to the
  bearer-token caller (the broker's HTTP check sits outside the SDK's own auth), so without the
  caller in the digest a second caller holding the first one's state and an allow could make the
  call. A test shows that: it fails with the caller left out.
- **Reversible:** Yes.

### secret-broker: an answer that holds a value the call did not send is withheld whole
- **What:** Review of 2026-12-08, R5. Redaction no longer works as a bulk guessing oracle. An
  `http_request` answer, a `tls_info` answer or an error message that holds a stored value the
  call did not send is withheld whole (status and TLS kept; headers, body and redirects dropped;
  a note names the secret, or "another stored value" to a caller not allowed to use it). Each
  such answer takes one call from that secret's rate limit, and past the limit the call is
  refused. A stored value shorter than 8 characters, which used to be redacted like the rest,
  now stops every call until it is replaced or removed from the policy. Once values are loaded,
  the broker's own messages no longer repeat the caller's text (a header line-break refusal no
  longer names the header), and `tls_info` returns the caller's host as given rather than run
  through redaction. A value the call sent is still redacted in place, as before.
- **Why:** An echo of 10,000 guesses came back with the right one replaced, so one call tested
  them all, and short values made that practical. Withholding gives one yes or no per call and
  never a position. Fully closing it would need no echo at all: one call can still carry many
  guesses and a "no" is free, so threat model limit 7 says what is left. A rate limit for calls
  that send no secret would be a policy key, which this change does not add.
- **Reversible:** Yes. Withholding changes what callers see for answers that held an unsent
  value; going back would reopen the oracle.

### secret-broker: redaction tries each spelling per character, in one tree-shaped pattern
- **What:** Review of 2026-12-08, R6. For JSON, HTML and URL encodings, redaction now tries each
  way to write each distinct punctuation character (as it is, or escaped as that encoder may),
  every combination up to 64 per encoding for values up to 256 characters, and the common
  encoders' choices past that. This covers ASP.NET Core's `+`, Go and Java's `&#34;`,
  JavaScript's `encodeURIComponent` and Java's `URLEncoder`. The forms are compiled into one
  pattern shaped as a prefix tree. `Redactor` gained `matched` (the names it replaced) and
  `names_in` (the names a text holds, without replacing).
- **Why:** Each encoder writes every occurrence of a character the same way but encoders differ,
  so listing a few whole-value styles missed real backends. The tree keeps scans fast: a 64 KiB
  answer against 10 secrets takes about 0.5 ms, against 4 ms before. Building the redactor, once
  per call, takes about 5 ms against 3 ms before (55 ms against 32 ms for 24 secrets with a long
  PEM key), measured on a laptop with Python's pattern cache cleared.
- **Reversible:** Yes.

### secret-broker: a redirect that holds a stored value is not followed, and each hop counts
- **What:** Review of 2026-12-08, R3, R3b and R4. Before a redirect is resolved, the broker
  refuses one whose `Location`, whole URL or lower-cased host holds a stored value in any form
  redaction knows, or whose host is not a plain host name or address. The next hop's host goes
  into the audit line only after that check. Each hop that sends a secret again (every header
  secret; a body secret only when the body is kept) takes one call from its rate limit; past the
  limit the redirect is not followed.
- **Why:** A wildcard host let a backend put a value in a redirect's host, which was resolved
  (sent to DNS) and logged before anything checked it, and a chain of redirects sent a secret
  many times for one counted call. The audit log's own redaction stays as defence in depth.
- **Reversible:** Yes.

### secret-broker: stored values are read afresh for each call, never cached
- **What:** Every call that checks answers (`http_request`, `tls_info`) reads every value the
  policy names from its store, as before; nothing is cached between calls. A value that cannot
  be read still stops the call.
- **Why:** A cache would keep values in memory for longer (limit 3) and would miss a rotation;
  failing closed on an unreadable value keeps "every answer is checked for every value" true. The
  cost is one Secrets Manager read per AWS secret per call, which the README states.
- **Reversible:** Yes: a short-lived cache could be added if AWS reads become too slow.

### secret-broker: metadata and credential service addresses, checked against each cloud's docs
- **What:** Review of 2026-12-08, R13 and R12. Besides the addresses already listed, the EKS Pod
  Identity Agent (IPv4 and IPv6), Compute Engine's IPv6 metadata address, OCI's IPv6 metadata
  address and Azure's WireServer must be named exactly in `allow_private`. Each address is
  checked against its cloud's documentation on 2026-12-08, with the link in `net.py`. IPv4
  inside an IPv4-translated IPv6 address (SIIT, `::ffff:0:a.b.c.d`) is checked as that IPv4
  address. Tencent Cloud's documentation names only a host name, so no address was added for it.
- **Why:** These services hand out credentials to whatever runs on the machine; a broad
  `allow_private` network should never reach them by accident.
- **Reversible:** Yes.

### secret-broker: a base64 signing key may use either alphabet, never both
- **What:** Review of 2026-12-08, R8 and R8b. A `key_encoding = "base64"` key may be standard or
  URL-safe base64, padded or not, and wrapped over lines; one that mixes the alphabets or holds
  any other character is refused. A `base64url` message must be valid base64url.
- **Why:** The decoder dropped characters outside the standard alphabet without a word, so a
  URL-safe key signed with the wrong bytes. Accepting both alphabets explicitly is what people
  expect; dropping characters silently is never right.
- **Reversible:** Yes.

### secret-broker: smaller fixes from the review of 2026-12-08
- **What:** R7: the TLS probe reads a ServerHello field by field and reports a short or odd one
  as a probe error; `tls_info` describes any probe failure in its own words. R11: names the
  policy does not hold no longer get a row in the usage table. Bodies that start with a zlib
  stream, an lz4 frame or a framed snappy stream are withheld as compressed. An IPv6 address is
  sent in brackets in the Host header.
- **Why:** Each was found by the review; each has a test in `tests/test_review_findings.py`.
- **Reversible:** Yes.

### secret-broker has no user interface of its own
- **What:** No web or desktop UI. The moments a person acts are: values entered with
  `secret-broker set` (hidden prompt); approvals shown by the MCP client through elicitation (a
  secret's `confirm`); what happened, with `secret-broker audit show` and `secret-broker doctor`.
- **Why:** A local page that can set values or change the policy is new attack surface, reachable
  from web pages in the person's browser and from the agent's own account. The client's dialog is
  where the person already is, and the model can't answer it.
- **Reversible:** Yes. A read-only status view can be added later if people need one.

### secret-broker says first that an agent on its own OS account can take every value
- **What:** The threat model opens with it, after the promise, and the README says it in bold
  under the status: the broker keeps values from the model only while the agent cannot run code as
  the broker's OS account. On the same account it stops accidental disclosure only. Every claim is
  one checked on macOS with throwaway values, and the table says how. Against an agent with a
  shell, the answer is another OS account (separated mode), a container or another host; harness
  rules only make it harder.
- **Why:** In the usual setup the agent's shell tool runs as the person, and the review of
  2026-12-08 read the keychain with no prompt, rewrote the policy and swapped a value that way.
  The old trust table put "the OS account" among the trusted without saying the agent is on it.
- **Reversible:** Yes, as documentation.

### secret-broker hardens its process at start, and refuses to start if a step fails
- **What:** `serve` and `set`, the commands that hold values, set the core-dump limit to 0 (soft
  and hard), and on Linux make the process not dumpable (`PR_SET_DUMPABLE` 0), on macOS refuse
  debuggers (`PT_DENY_ATTACH`). A step the system has that fails stops the command (exit 2); a
  step the system lacks (Windows) is skipped with a warning. Other commands are left alone.
- **Why:** Fail closed: a broker that quietly runs without the protection a person was told it
  has is worse than one that says so. `list`, `policy` and `doctor` hold no value, and a
  debugger on them is harmless.
- **Reversible:** Yes: one function, `hardening.apply_or_exit`.

### secret-broker's separated mode: a root-owned install, one launcher, one sudo rule
- **What:** `docs/separated-mode.md`: the broker runs as an account of its own from
  `/opt/secret-broker` (installed by `install.sh` as root, on a Python and a uv only root can
  change), through `/opt/secret-broker/launch`, which starts it with `env -i`, three fixed
  variables, `/` as its folder and Python `-I`. The agent's account, not an administrator's, gets
  one sudoers rule for exactly `launch serve --audit-anchor none`, or an HTTP token. Values go
  in the file store with a passphrase file, and the audit log is not anchored, on Linux and
  macOS alike: the broker's account has no keychain (no login session for the Secret Service, no
  login keychain on macOS). The anchor guards against a rewrite by whoever can write the log; the
  agent's account cannot even read it, and the broker's account and root, who could cut its end
  unseen, are trusted. The policy's approval is sealed in that encrypted file too; a person
  approves a change with `sudo -u secret-broker /opt/secret-broker/launch policy approve` in a
  terminal. The CI job `secret-broker separated mode` does all of this on Ubuntu (approving
  through a pseudo-terminal) and checks every way in from the agent's account. macOS steps are
  written out but not run in CI.
- **Why:** It is the one setup on a single machine where the agent's shell cannot reach the
  values. The launcher fixes the environment because what `sudo` keeps varies (and a broker that
  took the caller's `HOME` would read the caller's policy). An agent on an administrator's account
  can wait for that password, so it must not be one.
- **Reversible:** Yes.

### `secret-broker doctor` reads no value and runs no sudo
- **What:** It says `same account`, `separated` or another account's directory open to this one,
  and lists what the account it runs as could do: read values (per store), change the policy, the
  token, the log, the broker's code (the environment, the Python, the command, and each link's
  real file), or replace a folder above any of them. It checks the HTTP tokens file, the audit
  log, its lock and its rotations, and, when the directory is this account's, reads the audit
  anchor and, for a policy kept with the keychain, the approval record from the keychain (hashes,
  not values). It says that on the same account an agent can approve a policy too (a terminal
  can be faked) and, for secrets with `confirm`, answer the dialog (Claude Code's `Elicitation`
  hooks). It shows owners and modes, opens no file but the policy, and points to `sudo -l` rather
  than running it. `--strict` exits 1 on any finding. A link's own mode and uv's `.lock`
  (writable by everyone on purpose, never run) do not count.
  It does not look for values shorter than 8 characters: that needs the values, and the broker
  itself refuses every call once one is stored (`short-value`).
- **Why:** People need to see which setup they have without handing a tool their values or their
  password. It found the CI runner's world-writable `/opt` on its first run.
- **Reversible:** Yes.

### secret-broker picks its keychain backend itself, but still follows `PYTHON_KEYRING_BACKEND`
- **What:** At start, the command line sets the `keyring` backend for the whole process, for the
  stores and the audit log's anchor alike: this system's keychain (macOS Keychain, Windows
  Credential Locker, Secret Service). It never lets keyring choose, so a `keyringrc.cfg` (and the
  folder of code its `keyring-path` names) is never read, and `KEYRING_PROPERTY_*` and
  `KEYCHAIN_PATH` are ignored. `PYTHON_KEYRING_BACKEND` is still followed. `doctor` notes the
  variable and the file when present.
- **Why:** The file is a way to run code in every broker started afterwards from outside its
  environment, and nothing needs it. The variable is the tests' way to a keyring in a file
  (`tests/file_keyring.py`, so a test run never writes to the person's keychain), and it gives
  nobody more than they have: whoever sets the broker's environment can run code in it anyway
  (`PYTHONPATH`). The separated-mode launcher passes the broker none of the caller's environment.
- **Reversible:** Yes.

### secret-broker's umask is set on every way it starts, and HTTP accepts the certificate's names
- **What:** `os.umask(0o077)` moves to the start of `main()`, so the console script and
  `python -m secret_broker` both get it (it only ran under `if __name__ == "__main__"` before). Off
  loopback with TLS, the default `--allowed-host` list is the certificate's names and addresses
  (no wildcards), plus the listen address if it is a specific one, each with the port; the broker
  refuses to start if there are none.
- **Why:** Files the broker made were 0644 under the usual umask. The old default,
  `0.0.0.0:8765`, matched no real `Host` header, so every client got 421.
- **Reversible:** Yes.

### Harness deny rules and a sandbox are documented as defence in depth, not a boundary
- **What:** The README gives Claude Code deny rules (reading or editing the broker's files and
  install, and editing Claude Code's settings and MCP files, where an `Elicitation` hook could
  answer a confirmation; `secret-broker set|delete|policy|token`; `security
  find-generic-password` and `dump-keychain`) and sandbox settings (no reading the broker's
  directory or the keychains), checked with `claude doctor` of 2.1.339, and says plainly what
  they do not stop.
- **Why:** They cut off the easy and accidental ways in, which is most of what happens. But a
  rule matches what is typed, not what runs, so calling them a boundary would mislead.
- **Reversible:** Yes.

### secret-broker: calls that send no secret have a rate limit, `no_secret_rate_limit`
- **What:** The review's R5, what was left. A new global key, `no_secret_rate_limit` (default
  `60/minute` when absent, any rate the per-secret `rate_limit` takes, `0/minute` included). Each
  `http_request` without a placeholder and each `tls_info` takes one call from it before anything
  is resolved, read or sent; past it the call is refused with the existing reason `rate-limit`.
  It is counted per broker process and, within one, per caller: each HTTP caller and the stdio
  session have their own count. Redirect hops do not count: only the last answer comes back.
  `list_secrets` says the limit. `policy approve` lists a change of it.
- **Why:** An answer that held an unsent value was withheld and charged to that secret, but a
  "no" cost nothing, so an agent could test one list of guesses per call for as long as it liked.
  Per caller, so one caller cannot use up another's calls, and the count goes with the token that
  made the call. The default leaves room for a status check or a scan of the policy's hosts with
  `tls_info`. An absent key reads as the default and is not written by `policy init` or `add`, so
  a policy approved before it existed reads as the same data and stays approved (approval hashes
  the file's data, not the parsed policy). Limit 7 says what is left: one call still carries many
  guesses.
- **Reversible:** Yes.

### secret-broker: a secret the caller may not use is redacted as `[REDACTED]`, without its name
- **What:** The redactor takes a set of names to mark without a name, in every form it finds. The
  broker builds each call's redactor with the secrets the caller may not use in that set. A
  stored value of such a secret that cannot be read, or is too short, is refused as "another
  stored value", not by name. The audit line, which goes through the same redactor, marks it the
  same way; its `secrets` field still names it.
- **Why:** List and refusals already hide another caller's secrets, and withheld answers say
  "another stored value"; a marker or a refusal naming one told the caller it exists. An answer
  that holds an unsent value is withheld before any marker shows, so the marker is defence in
  depth; the two refusals were a real way to learn a name, and a test over HTTP shows both.
- **Reversible:** Yes.

### secret-broker: every question put to the person is in the audit log, answered or not
- **What:** Just before a question goes to the client, in both ways of asking, the broker writes
  a line with outcome `asked` (a new outcome, also for `audit show --outcome`) and reason
  `confirm-asked` (a new code), naming the caller, tool, secrets, host and method. The call's own
  line follows its answer, as before. If the line cannot be written, the question is not asked,
  nothing is sent, and the broker stops sending until the log can be written. A call cancelled,
  or whose client goes away, while its question is open is refused and logged as
  `confirm-cancelled`, the same code as a person closing the question.
- **Why:** With the 2026-07-28 protocol the question goes back with the call's result, and a
  client that never calls again left no line; the broker has no later moment to write one, so it
  writes when it asks. Writing the same line before a question asked during the call keeps one
  rule ("every question asked is on record") and covers a broker killed while it waits. A
  cancellation ended the call before its refusal was written: the refusal is now written in a
  shielded step, and a call whose client went away while it was asked is refused rather than
  made. Reusing `confirm-cancelled` keeps the codes few: in both cases no one allowed the call.
- **Reversible:** Yes.

### secret-broker's suite runs on Windows in CI; its files are written byte for byte
- **What:** A CI job, `secret-broker (Python 3.14, Windows)` (`windows-latest`, not a required
  check), runs the suite there, so the audit log's `msvcrt` locking is tested, including several
  processes writing one chain. The broker opens its files with `O_BINARY`: on Windows a descriptor
  from `os.open` is in text mode and wrote `a\n` as `a\r\n` (checked in that job), which put a
  `\r` in every audit line's hash and broke the chain against its anchor. A rotation whose rename
  fails with `PermissionError` (on Windows, while another program holds the log open, as
  `audit show --follow` does) no longer fails the line: the line goes on the end, the broker says
  so once on stderr, and the next line tries again. Tests that need POSIX modes, a
  pseudo-terminal, or Linux or macOS process controls are skipped there with their reasons; one
  of the doctor's tests called `os.geteuid` while being collected and is guarded.
- **Why:** The `msvcrt` path had never run. Rotation was the one Windows difference large enough
  to stop the broker (a log it cannot write stops all sending); waiting to rotate costs only a
  larger file. The README's "On Windows" lists what differs.
- **Reversible:** Yes.

### secret-broker's hosting design approves the policy in the encrypted file, without a keychain
- **What:** `docs/hosting.md` says that a container broker runs with `--audit-anchor none`, and
  what that gives up (lines cut off the end, or a rewritten end, no longer show; the shipped copy
  takes the anchor's place). It also says to make the policy's default store `file` with a
  passphrase file there, each secret `store = "aws"`, so the approval is sealed in the encrypted
  file: with the `aws` store as the default and no keychain, `serve` stops (checked: "the keychain
  could not be read").
- **Why:** The design as written could not start. The encrypted file holds no value then, only
  the approval, and the review of the policy is the check that holds against whoever builds the
  image.
- **Reversible:** Yes.

### secret-broker is a repository of its own
- **What:** The broker moved from the folder `secret-broker/` of
  `family-digital/launchpad-tracker` to this repository, with its history: `git subtree split`
  made 7 commits with the folder's files at the root, the last one's tree the same as the
  folder's at 21b4c25. Brought along and adapted to the root: `LICENSE`, word for word, so both
  repositories have one licence (its `Software:` line still named the tracker's project, until
  "The licence names secret-broker", below); the broker's part of `SECURITY.md`, with `main` as the
  supported version and the licensor's security mailbox as the way to report, and GitHub's private
  reporting, named first since the repository went public ("SECURITY.md names GitHub's private
  reporting first", below); `CONTRIBUTING.md` and `AGENTS.md` without the Tracker's and the
  templates' parts; the leak check, its tests and its pre-commit hook; the broker's CI jobs, under
  the names they had there; Dependabot for `uv` and GitHub Actions; `.gitignore`; and this log's
  entries. The tracker repository's copy stayed frozen at 21b4c25 until this one was public; the
  tracker now points here and has dropped its copy (`family-digital/launchpad-tracker#29`). The
  version stays 0.1.0: nothing has been released.
- **Why:** As planned in "secret-broker moves to a repository of its own once this hardening
  lands" (above): one copy to change, its own reports, checks and releases, and nobody lost
  access while this repository was private. It is public since 2026-12-08.
- **Reversible:** Yes, though the tracker repository has dropped its copy: moving back means
  bringing the files back into it.

### The leak check allows this repository's address on GitHub, and the tracker's
- **What:** `tools/leak_check.py` allows `family-digital/secret-broker` and
  `family-digital/launchpad-tracker` the way it allows the licensor's name, even where a word of
  them is on a private list, but only as the whole name: not with a `-` or `_` and more right
  before or after, so the organization's other repositories stay forbidden. A test checks every
  file of the repository against a list that holds the licensor's short name.
- **Why:** `pyproject.toml`'s addresses, the README's `git clone`, its status line and this log
  name this repository and the tracker's pull requests. The tracker's own test assumes a
  maintainer's list may hold the licensor's short name, which would otherwise fail on them.
- **Reversible:** Yes.

### The wheel and the source archive carry LICENSE, and the source archive only what is listed
- **What:** `pyproject.toml` names `LICENSE` in `license-files`, so the wheel carries it in
  `.dist-info/licenses/` and its METADATA says `License-File: LICENSE`. Its
  `[tool.hatch.build.targets.sdist]` `include` lists what the source archive holds: `src`,
  `tests`, `docs`, `examples`, `install.sh`, `uv.lock`, `README.md`, `SECURITY.md` and `LICENSE`
  (hatchling adds `pyproject.toml` and `.gitignore`). CI builds both by hash and checks them with
  `tools/check_dist.py`: the licence byte for byte, nothing off the list, and no key, environment
  file or encrypted store whatever the list says.
- **Why:** In the tracker the source archive was whatever hatchling found in the folder, less what
  `.gitignore` names. At this repository's root that would add CI files and repository tools, and
  any key `.gitignore` missed.
- **Reversible:** Yes.

### `main` changes only by pull request, and the separated-mode job is required too
- **What:** A ruleset on `main`, mirroring the tracker's: no deletion or force-push, a pull request
  with every conversation resolved, squash merges only, and the checks `leak check`,
  `secret-broker (Python 3.12)`, `secret-broker (Python 3.14)` and `secret-broker separated mode`.
  The macOS and Windows runs are not required, as in the tracker. Branches are deleted on merge;
  Dependabot alerts and security updates are on.
- **Why:** The tracker's ruleset was set before its separated-mode job existed (2026-12-04 against
  2026-12-08). That job is the one check of the broker's strongest setup, on the same runner image
  as the required Linux runs.
- **Reversible:** Yes.

### The licence names secret-broker
- **What:** `LICENSE`'s Commons Clause line `Software:`, which named the tracker's project, becomes
  `Software: secret-broker`. Nothing else in it changes: it is still
  `family-digital/launchpad-tracker`'s licence word for word, MIT with the Commons Clause, the
  same Licensor and copyright. `pyproject.toml` already agreed (`license =
  "LicenseRef-MIT-Commons-Clause"`, `license-files = ["LICENSE"]`, no licence classifiers, the
  Licensor as author), and so does the README's "Licence". A test checks the `Software:`,
  `License:` and `Licensor:` lines against the package's name and author, and the package's
  licence fields; it failed on the old line.
- **Why:** One licence for both repositories, and the `Software:` line must name the software it
  covers: copied verbatim, it named the tracker's project ("secret-broker is a repository of its
  own", above).
- **Reversible:** For later versions, yes; copies already taken keep the terms they were taken
  under.

### Public on 2026-12-08, with the tracker's repository settings
- **What:** The repository is made public once `family-digital/launchpad-tracker` stops carrying
  its copy (`family-digital/launchpad-tracker#29`). Its settings match the tracker's:
  - private vulnerability reporting (SECURITY.md's first route), secret scanning and push
    protection;
  - Dependabot alerts and security updates;
  - Actions limited to GitHub's own and `astral-sh/setup-uv`, each pinned to a full commit SHA;
  - the workflow token read-only, and unable to approve pull requests;
  - no wiki and no projects, and squash merges only.

  The history is published as it is: the authors of its first commits are already public in
  `family-digital/launchpad-tracker`.
- **Why:** The broker is a product of its own, with its own users and security reports; matching
  the tracker's settings keeps one policy for both public repositories. Under its licence it is
  source-available, not open source, as the README says.
- **Reversible:** The visibility can be set back to private, but what was published meanwhile
  (clones, forks, caches) cannot be recalled.

### SECURITY.md names GitHub's private reporting first
- **What:** `SECURITY.md` and the threat model's "Reporting" name GitHub's private vulnerability
  reporting first and the licensor's security mailbox second, as the tracker's `SECURITY.md`
  does, and no longer say "once this repository is public".
- **Why:** The repository is made public with private reporting turned on ("Public on
  2026-12-08", above), so the wording written for a private repository would be stale on the day
  it is read.
- **Reversible:** Yes.

### secret-broker: a request body reaches the backend as the agent wrote it
- **What:** `http_request`'s `body` is annotated, for the MCP SDK, as `str` with a validator that
  takes null (or no body given) as no body, and an input schema that still says a string or null.
  Before, under `str | None`, the SDK (mcp 2.3.0) ran `json.loads` on the string first, as it does
  for any parameter not annotated `str` alone: a JSON object or array body became an object and
  failed validation ("Input should be a valid string"), and the body `null` was sent as no body.
  Every JSON `POST`, `PUT` or `PATCH` through MCP failed. Tests send object, array, string,
  `null`, empty and absent bodies through the SDK's client and check the bytes the backend
  received, and that the advertised schema did not change. Found in an end-to-end run of the
  installed broker before going public.
- **Why:** The bytes matter: a body signed with `sign` must be sent as signed, so turning the
  object back into JSON (other spacing, other number forms) was no fix. An empty body and no body
  differ on the wire (`Content-Length: 0` or none), so null keeps meaning no body.
- **Reversible:** Yes.

### The headline promises what holds, and points to the limits
- **What:** The README's first lines, the package description, the module docstring,
  `CONTRIBUTING.md` and the instructions the server gives the agent no longer say the model "never
  sees" a value or that it never reaches the harness or its logs. They say the secret does not
  pass through the conversation (the agent writes a placeholder; the broker fills it in, sends the
  request and redacts the answer), and the README says at once that on the agent's own OS account
  this stops accidental disclosure, not an agent that sets out to take a value, linking to "An
  agent with a shell". The README's "The tests prove" became "The tests check".
- **Why:** The threat model (limit 12, and "First: an agent on the broker's own account") says an
  agent with a shell on the broker's account can take every value, and limits 2 and 7 allow
  transformed echoes and a yes or no to a guess per call. A first line stronger than the threat
  model is a promise the project does not keep.
- **Reversible:** Yes, as wording.

### The status names every pull request that fixed a review finding
- **What:** The README's status says the broker was reviewed by its maintainers on 2026-12-03 and
  2026-12-08 and not independently audited, that each finding is fixed or what is left of it is a
  stated limit (limit 7), and links the four pull requests of `family-digital/launchpad-tracker`
  that fixed the second review's findings: #20, #22, #24 and #26. This log's introduction, the
  threat model and `tests/test_review_findings.py` say once what R1 to R15 are.
- **Why:** "That review's findings are fixed" was not true of R5, which limit 7 describes, and
  #24 and #26 alone do not cover R1, R2, R9, R10 and R15, fixed in #20 and #22. The finding
  numbers were used without saying whose they were.
- **Reversible:** Yes.

### Public text gives reasons, not who asked or how the work was split
- **What:** Entries in this log say why, not who asked for a change, and no longer name working
  branches or pull requests by nickname. Entries written before the repository was public now say
  that it is ("secret-broker is a repository of its own"), and the introduction says that "this
  repository", in the entries copied from the tracker, means the tracker's.
- **Why:** The repository is public. A reason lets a reader judge whether a decision still holds;
  who asked for it does not, and the repository's rules keep people out of its text.
- **Reversible:** Yes, as wording.

### CI's leak check reads the maintainers' private terms from an Actions secret
- **What:** The `leak check` job reads the Actions secret `LEAK_TERMS_HASHES`, a hash file as
  `python3 tools/leak_check.py hash TERMS_FILE` prints it (a `salt <hex>` line, then one SHA-256
  hex digest per line). When it is set, the job writes it to a file in the runner's temporary
  folder (mode 0600, removed when the step ends), outside the checkout, and runs the check with
  `--terms` on that file; the value is never printed. When it is empty, as on a pull request from
  a fork or from Dependabot, which get no Actions secrets, the job says so and runs the pattern
  rules alone, as before. Permissions stay read-only and the checkout keeps no credentials.
- **Why:** "The leak check comes with no term list" (2026-12-04) kept the private terms on
  maintainers' own machines and named an Actions secret as the way to use them in CI without
  publishing them. A name that slips into a pull request is then caught before it merges.
- **Limits:** A finding prints the matched text, which is already in the pull request, so the log
  tells a reader that this word is on the list. Pull requests from forks and Dependabot's are
  checked without the list; `main` is checked with it after they merge.
- **Reversible:** Yes: delete the secret and the job runs the pattern rules alone.

### The name `secret-broker` is taken on PyPI: a release needs a name of its own first
- **What:** The distribution name in `pyproject.toml`, `secret-broker`, belongs on PyPI to an
  unrelated project (one release, 0.1.0; checked 2026-12-08 against PyPI's JSON API for that
  name). The README's install section says that the broker is not on PyPI, that the package of
  that name there is another project, and to install with `install.sh`. Before any release to a
  package index, the broker needs a distribution name of its own there. `pyproject.toml`'s name
  stays as it is for now: nothing is published, and `install.sh` builds from the clone.
- **Why:** `pip install secret-broker` installs the other project, not this one. A reader who
  guesses the usual install command should learn that from the README first, and a tool meant to
  hold credentials should not share its install name with another.
- **Reversible:** Yes.

### The test servers state their TLS floor
- **What:** The two local HTTPS servers the tests run, the backend in `tests/conftest.py` and the
  separated-mode job's `tests/separated/backend.py`, set `minimum_version = TLSv1_2`, the floor
  that `net.tls_context` sets for the broker's own connections. Code scanning had flagged both
  (`py/insecure-protocol`, alerts 7 and 8) as allowing TLS 1.0 and 1.1.
- **Why:** Python has made TLS 1.2 the default minimum of every `SSLContext` since 3.10 (verified
  2026-12-08, https://docs.python.org/3/whatsnew/3.10.html, bpo-43998), and the broker needs
  3.12, so neither server ever accepted TLS 1.0 or 1.1 and no test could fail before the change.
  Stating the floor makes each server say what it does whatever the Python or OpenSSL defaults
  are, as the broker's own client does. Every test that calls the backend, and `tls_info`'s TLS
  1.3 handshake, still runs against the first server; the separated-mode job runs the second.
- **Reversible:** Yes.

### Code scanning: six alerts dismissed, each with its reason
- **What:** CodeQL code scanning, turned on 2026-12-08, opened eight alerts on `main`. Alerts 7
  and 8 are fixed (above). The other six are dismissed, with the reason in each alert:
  - **1 and 2**, `py/clear-text-logging-sensitive-data`, `src/secret_broker/cli.py`
    (`token list`, and `token new`'s note): false positive. They print secret names: the secrets
    a token may use, and names given to `--secrets` that the policy does not have yet. The rule
    takes the word "secrets" for values. No value or token reaches either line; `token new`
    prints its new token once, on purpose, to standard output, as the README says.
  - **6**, `py/weak-sensitive-data-hashing`, `src/secret_broker/audit.py` (`digest`): false
    positive. This SHA-256 links the audit log's hash chain over audit lines, which never hold a
    value, and names the anchor's keychain entry from the log's path. The rule traced the anchor
    read back from the keychain (a seq and a line hash) as a password. A chain needs a fast,
    deterministic hash; a salted, slow password hash would protect nothing here and would make
    `audit verify` slow.
  - **5**, `py/weak-sensitive-data-hashing`, `tests/separated/backend.py`: used in tests. The
    separated-mode job's backend writes the SHA-256 of the key it receives, so the job can check
    the key arrived without writing it to disk. The key is 24 random bytes made for each run, not
    a password a person chose, so it cannot be guessed back from its hash.
  - **3**, `py/http-response-splitting`, `tests/conftest.py`: used in tests. The local test
    backend copies the secret, the request body or a redirect target into response headers on
    purpose, so the tests can check that the broker redacts response headers and checks every
    redirect. It answers only the test suite, on 127.0.0.1.
  - **4**, `py/incomplete-url-substring-sanitization`, `tests/test_policy_cli.py`: false
    positive. It is a test's check that the approval screen names a host just added to the
    policy; no URL is checked or allowed there.
- **Why:** Each alert was followed along its data flow. None of the six lets a value leak or a
  check be bypassed. Changing code only to quiet a rule would hide the reasoning that this entry
  and the alerts keep.
- **Reversible:** Yes: a dismissed alert can be reopened.

### A demo that runs the real broker, and is a test
- **What:** `demo/demo.py`, run from a clone with `uv run python demo/demo.py` after
  `uv sync --locked`, shows what the broker does in six steps: the policy as a person wrote and
  approved it, `list_secrets`, an allowed `http_request` (what the agent sent, what the backend
  received, what the agent got back), two calls the policy refuses, `audit show` and
  `audit verify`, and a final search for the token. It starts the real broker
  (`secret-broker serve` over stdio, from the clone's environment) and drives it with the MCP
  SDK's client in the agent's place, against an HTTPS echo backend on 127.0.0.1 (port 0, a
  certificate authority made for the run) that echoes the token as it came and base64-encoded.
  Every step is checked; the demo exits 1 when one does not behave as shown, and
  `tests/test_demo.py` runs it in CI (skipped on Windows, which has no pseudo-terminal for the
  approval). It closes by saying what it does not show: a boundary against an agent that can run
  code as the broker's OS account (README, "An agent with a shell"; threat model, limit 12).
- **Why:** A visitor should see what the broker does in a minute without reading the whole
  README, and be able to run it with one command. A demo that drives the real broker and checks
  itself cannot drift from what the broker does.
- **Reversible:** Yes.

### The demo touches nothing outside its temporary folder
- **What:** Everything is in a folder from Python's `tempfile`, removed at the end (also after a
  failed step or Ctrl-C) unless `--keep` is given. The broker's folder is in it; the store is the
  encrypted file with a passphrase file generated for the run, which also holds the policy's
  approval; the audit log runs with `--audit-anchor none`; and every broker process gets
  `PYTHON_KEYRING_BACKEND=keyring.backends.fail.Keyring` (keyring's backend that refuses every
  call) and `HOME` and the `XDG_` folders inside the temporary folder. The token is generated for
  the run and piped to `secret-broker set`. The refused call to another host is refused before
  its name is resolved, so nothing leaves loopback.
- **Why:** Anyone can run it without a keychain prompt, without touching their own broker, and
  without leaving anything behind. With the fail backend, a code path that reached for a keychain
  would make the demo fail rather than write to one. Checked on macOS: no keychain item under the
  services the broker uses before or after a run; nothing written under a `HOME` pointed at an
  empty folder; the temporary folder gone.
- **Reversible:** Yes.

### What the demo shows of the token, and its transcript
- **What:** The narration shows what the backend received as the token's first 4 characters, then
  `…`, and its length; never more. It withholds any line that holds the token in a form the
  redactor knows. `--transcript FILE` writes a JSON record of each step (format
  `secret-broker-demo-transcript`, version 1, described in `demo/README.md`): the real outputs
  and tool results, with the temporary folder written `$DEMO` and the token masked as on screen;
  the demo searches it for the token before writing and writes nothing if it finds one.
  `--pause SECONDS` waits before each step, so the demo can be filmed live. There is no recording
  in the repository: a narrated video is made from the transcript elsewhere.
- **Why:** Four characters of a 40-character random token made for one run show that a real,
  run-specific value arrived, and say nothing usable. A transcript lets a video show exactly what
  happened without retyping it, and without the token. An image of the output in the repository
  would go stale with every change to the output.
- **Reversible:** Yes.

### `--keep` points Claude Code at the demo's broker
- **What:** With `--keep`, the demo keeps its folder and its backend running until Ctrl-C, writes
  `$DEMO/mcp.json`, an MCP configuration that starts the demo's broker with the environment
  above, prints it, and prints `claude --strict-mcp-config --mcp-config $DEMO/mcp.json`. It says
  that the session's agent, with a shell on the same account, could read the passphrase file and
  decrypt the store. Flags checked against `claude --help` of Claude Code 2.1.339, and the file's
  shape against https://code.claude.com/docs/en/mcp, on 2026-12-08; the configuration was started
  with the MCP SDK's client and both tools called, not run in a Claude Code session.
- **Why:** A person can watch a real agent use a placeholder against a broker that holds nothing
  of theirs, without changing their own Claude Code configuration.
- **Reversible:** Yes.

### The source archive carries the demo
- **What:** `/demo` is on `pyproject.toml`'s sdist include list. The wheel is unchanged: it holds
  the package and its `.dist-info` only, as `tools/check_dist.py` checks.
- **Why:** The source archive carries `tests/`, and `tests/test_demo.py` runs `demo/demo.py`;
  without it, the suite would fail from the archive.
- **Reversible:** Yes.

### A narrated video of the demo at the top of the README
- **What:** The README shows an 86-second narrated video above "See it", stored as a GitHub
  attachment rather than in the repository. It shows a real run of Claude Code (headless, with
  only the demo's broker and no other tools) writing `{{secret:DEMO_TOKEN}}`, the backend
  receiving the token (masked on screen), Claude seeing `[REDACTED:DEMO_TOKEN]`, a call the policy
  does not allow refused, the audit log verified, and the limit on the broker's own account. It
  says "source-available", never "open source".
- **Why:** A visitor sees what the broker does in a minute and a half without reading the whole
  README or cloning it; the demo it films is the one in `demo/`, so the two say the same thing.
  An attachment keeps a 4.6 MB binary out of the history.
- **Reversible:** Yes: remove the line from the README.
