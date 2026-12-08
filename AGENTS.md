# Instructions for AI agents

This file tells any AI coding agent how to change this repository. To use the broker from an
agent, see the [README](README.md): call `list_secrets` and write `{{secret:NAME}}` where a value
belongs. Never ask a person to paste a value into the conversation.

## Changing this repository

- Read [CONTRIBUTING.md](CONTRIBUTING.md). Work on a branch; one change per pull request.
- **Nothing private.** No real hostnames, account ids, people's or companies' names, internal
  repository names or findings from a real system. Examples use `example.com`, `acme`, and the
  documentation address ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`. Run the leak
  check before every commit: `python3 tools/leak_check.py`.
- **No real secrets**, including in tests: tests generate what they need, in their own folders and
  a keyring of their own, never the person's keychain.
- **Never touch a real broker.** Do not read or change the person's broker directory, its
  keychain entries, its policy or its tokens, and do not run `secret-broker set`, `delete`,
  `policy` or `token` against them.
- **Tests do not use the network.**
- **Facts:** every version, client or service fact says `verified YYYY-MM-DD, <source>` (or how and
  when it was checked) or `unverified`. Never write one from memory.
- **Checks:** `uv sync --locked`, `uv run pytest`, `uv run ruff check .`,
  `uv run ruff format --check .` and `python3 tools/leak_check.py`.
- Record decisions others need in [DECISIONS.md](DECISIONS.md).
- If a permission check or a person refuses a step, do not look for another way to do the same
  thing: finish the rest and report what was refused.
- Never change the licence (`LICENSE`), change the repository's visibility, publish a package or
  deploy anything from here.
