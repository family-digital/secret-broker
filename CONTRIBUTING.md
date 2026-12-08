# Contributing

Thank you for helping. This repository holds `secret-broker`, an MCP server that lets an AI agent
call a backend that needs a secret without the secret passing through the conversation.
Contributions of every size are welcome: a corrected fact, a test, a fix. A security problem goes
to [SECURITY.md](SECURITY.md)'s private route, never to a public issue.

## Ground rules

1. **Verify facts against a primary source, and date them.** A claim that a version, a client or
   a service does something (an MCP client's elicitation, a keychain's behaviour, a cloud's
   metadata address) cites release notes, documentation, the standard or a test you ran, and says
   `verified YYYY-MM-DD, <source>`. If you could not check it, write `unverified`. Do not write
   version facts from memory.
2. **Nothing private.** No real hostnames, account ids, people's names or emails, internal
   repository names or findings from a real system. Examples use `example.com`, `acme`, and the
   documentation address ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`. The leak
   check enforces part of this; run it before you commit:

   ```sh
   git config core.hooksPath .githooks   # once: runs tools/leak_check.py before each commit
   python3 tools/leak_check.py
   ```

   It comes with no list of names. If you keep one (names that must never appear in your copy),
   give it as a hash file kept outside the repository: `--terms HASHES` or `LEAK_TERMS`. CI runs
   it with the maintainers' hash file from the Actions secret `LEAK_TERMS_HASHES`, and with the
   pattern rules alone where no secret is passed, as on a pull request from a fork.

3. **No real secrets anywhere, including tests.** Tests generate the values, keys and certificates
   they need, and never touch the real keychain.
4. **Tests do not use the network.** They run against a local HTTPS server with a CA made for the
   run.

## How to make a change

1. Open an issue first for anything larger than a fix, so we can agree on the shape.
2. Work on a branch. Keep one change per pull request.
3. Run the checks:

   ```sh
   uv sync --locked && uv run pytest && uv run ruff check . && uv run ruff format --check .
   python3 tools/leak_check.py
   ```

   CI runs these on Linux (Python 3.12 and 3.14) and macOS, the suite on Windows, the install as
   the README writes it, the install from a `uv.lock` with a changed hash (which must stop), the
   wheel and source archive built by hash and checked with `tools/check_dist.py`, and
   [separated mode](docs/separated-mode.md) end to end.

4. Describe in the pull request what changed and how you checked it. CI runs the same checks;
   a pull request merges when they pass and a maintainer approves it.
5. Record a decision that others will need to know about in [DECISIONS.md](DECISIONS.md): what,
   why, and whether it can be reversed.

## Licence of contributions

This repository is source-available under the MIT License with the Commons Clause
([LICENSE](LICENSE)), not open source. A contribution is accepted under that same licence, the
terms everyone receives the repository under. GitHub's Terms of Service say the same for any
repository with a licence notice: you license what you add "under the same terms" and agree that
you have the right to (section D.6, "Contributions Under Repository License"). Submit only what you
have the right to license that way, and do not copy in code under a licence that conflicts with
it.

## Dependencies

The broker uses [uv](https://docs.astral.sh/uv/) with a lock file, `uv.lock`, that pins every
package by hash, the build backend included (the `build` group); CI installs with `--locked`, and
`install.sh` installs exactly the lock's set. After a change to `pyproject.toml`, run `uv lock`.
GitHub Actions are pinned by commit SHA, and CI fails on one that is not. Dependabot proposes
updates for both, no sooner than 7 days after a release. Keep them that way: update a pin by
changing the SHA and the version comment beside it.
