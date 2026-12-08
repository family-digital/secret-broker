# Security policy

## Reporting a problem

Please report security problems privately. Write to security@familydigital.org, the security
contact of Family Digital Foundation, which publishes this project. Once this repository is
public, you can also use GitHub's private vulnerability reporting: open its **Security** tab and
choose **Report a vulnerability**. Do not open a public issue, pull request or discussion for a
security problem.

Useful things to include: what is affected (a tool, a command, the policy, a store, the audit log,
the install), how to reproduce it, what an attacker gains, and any fix you have in mind. If the
problem involves a secret, describe it; never send the secret itself.

We will acknowledge the report, keep you informed while we work on it, and credit you in the fix
unless you ask us not to.

## Supported versions

The `main` branch. There are no releases yet; a fix lands on `main`.

## What is in scope

- Any way for a stored value to reach a tool result, a log line, an error message or the model.
- Any way past the broker's host allow-list, its path allow-lists, its request-header allow-list,
  its placement rules, its private-network refusal or its caller authentication; any way for a
  caller to use a secret its token does not list.
- Any way to make the broker serve a policy no person approved, or make a call a secret's
  `confirm` says a person must allow, without that person allowing it.
- `install.sh` installing a package, or building with a backend, other than the ones `uv.lock`
  pins by hash.
- The [threat model](docs/threat-model.md) lists the limits we already know of; a report that one
  of them is worse than described is in scope too.

## What is not in scope

- Findings that require an attacker who already controls the machine running `secret-broker` or
  its store: the threat model says why that is outside what the broker can defend.
- What an agent can do once it runs code as the broker's own OS account: the threat model says
  first that the broker then stops accidental disclosure only, and how separated mode avoids it.
  A way from the agent's account into the broker's, in [separated mode](docs/separated-mode.md),
  is in scope.
- The security of the backends you call through the broker, and of the products it relies on (an
  MCP client, the OS keychain, AWS Secrets Manager): report those to their owners.
