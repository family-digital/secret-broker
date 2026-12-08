# Running one broker for a team (design)

This is a design. Nothing in this repository deploys a broker.

By default each person runs their own broker over stdio, next to their agent, with values in
their own keychain. That costs nothing and keeps each person's values on their own machine. A
shared broker is worth it when several agents (people's agents, CI jobs, scheduled agents) need the
same service credentials and nobody should hold those credentials on a laptop.

## Shape

```text
 people's agents ─┐                       ┌──────────── team network only ─────────────┐
 CI agents ───────┼── VPN / private net ─▶│ TLS listener ─▶ secret-broker (HTTP mode) │──▶ backends
 scheduled agents ┘   a token per caller  │                 policy (read-only file)    │    (https,
                                          │                 audit log ─▶ log service   │     allow-listed)
                                          │                 store: cloud secret store  │
                                          └────────────────────────────────────────────┘
```

- **One small container**, `secret-broker serve --http` listening on its private address with
  `--tls-cert/--tls-key` (or plain HTTP on loopback behind a TLS-terminating proxy in the same
  task). Not reachable from the internet. 0.25 vCPU and 0.5 GB of memory is plenty: the broker
  does one HTTPS request per call.
- **The policy** is a file baked into the image or mounted read-only from configuration, changed
  by pull request and review like code. The broker reads it at start, so a change is a restart.
  It serves only a policy a person approved, and the approval is kept in the keychain unless the
  policy's default store is `file`. A container has no keychain, so set `[store] default =
  "file"` with `file_key = "passphrase-file"` there, and `store = "aws"` on each secret: the
  encrypted file then holds the approval and no value. A person approves the reviewed policy at a
  terminal (`secret-broker policy approve`) before the image is built, and the image carries
  `policy.toml`, `secrets.enc.json`, its passphrase file and `policy.approved.json` together.
  With the `aws` store as the default and no keychain, `serve` stops: the keychain cannot be
  read. Whoever builds the image can approve what they like; the review is the check that holds.
- **The store** is the cloud's secret store (the `aws` store with AWS Secrets Manager), read at
  use time with the task's own role. Grant that role read access to exactly the secrets the policy
  names (for example everything under one prefix), and nothing else; nobody's laptop needs them.
- **The audit log** goes to the log service, line by line as it is written (for example a
  sidecar that follows `audit.log` and its rotated files). It holds callers, secret names, hosts,
  methods and statuses, never values, bodies or tokens (every field goes through the redactor),
  so it can be kept and searched like any service log. Alert on bursts of refusals, and on
  `caller-not-allowed` and `audit-unavailable` reasons. The copy in the log service is the record
  that holds: whoever controls the task can rewrite the file in it. Each line keeps its `seq` and
  `prev`, so a gap or an edit shows in the shipped copy too. If the log cannot be written, the
  broker stops sending until it can.
- **No keychain, no anchor.** A broker on a host with no keychain, such as a container using the
  `aws` store, runs with `serve --audit-anchor none` (and `audit verify --anchor none`). What that
  gives up: the anchor is the second place that records where the chain ends, so without it lines
  cut off the end of `audit.log`, or an end rewritten with a fresh chain, no longer show in
  `audit verify`; a change, insertion or removal in the middle still does. The shipped copy takes
  the anchor's place: it holds each line as it was written, so compare its last `seq` with the
  file's when you check. Lines written after the last one shipped (the sidecar's lag) have no
  such check. Without `--audit-anchor none`, every call still goes through, but the broker warns
  once on stderr and `audit verify` fails, saying it could not check the end.
- **Egress** only to the hosts in the policy where the network can enforce it (an egress proxy or
  DNS firewall); the broker enforces it anyway.

## Who may call it

Each caller gets **its own token, limited to the secrets it needs**, and every audit line names
it:

```sh
secret-broker token new --name ci-release --secrets RELEASE_TOKEN
secret-broker token new --name agents --secrets STATUS_READ_KEY,DOCS_READ_KEY
secret-broker token list
secret-broker token revoke ci-release          # its next request gets 401; no restart
```

A caller is refused every other secret before anything is read or sent, and does not see the
others in `list_secrets`. Avoid `--all-secrets` on a shared broker. Hand each token to its caller
the way you hand out other service credentials; to rotate one, make a new token under a new name,
move the caller to it, then revoke the old. The token file, `http-tokens.json`, holds hashes only;
in a container keep it on a volume (or bake it in and redeploy to change it), since the broker
reads it again whenever it changes.

What the policy allows a secret is still the same for every caller who may use it. When two
groups need the same credential with different limits (hosts, methods, rate), store it twice
under two names, or run one broker per group.

## What changes in the threat model

- The values are on the hosting account, not on laptops: whoever administers that account, the
  container platform or the secret store can read them. Choose the account accordingly.
- "The caller's own credentials" for the `aws` store become the broker's task role.
- Each caller's token is a credential with the reach of its secrets. It lives in that client's
  MCP configuration, which the client's harness can read; treat it like a service password, and
  revoke it when the caller goes away.
- Everything in [threat-model.md](threat-model.md) still holds: an allowed call is still allowed,
  whoever's agent makes it.

## What it costs (AWS, us-east-1, list prices)

Prices from the AWS Price List API (`pricing.us-east-1.amazonaws.com/offers/v1.0/aws/<service>/current/us-east-1/index.json`),
publication dates 2026-11-25 (Fargate, Elastic Load Balancing, Secrets Manager) and 2026-11-30
(VPC), verified 2026-12-03. A month is 730 hours.

| Part | Unit price | Per month |
|---|---|---|
| Fargate task, 0.25 vCPU, 0.5 GB (Linux, x86) | $0.04048 per vCPU-hour, $0.004445 per GB-hour | $9.01 |
| Internal Application Load Balancer (TLS in front of the task) | $0.0225 per hour, plus $0.008 per LCU-hour | $16.43, plus about $1–2 at this traffic |
| Public IPv4 address for egress (instead of a NAT gateway) | $0.005 per hour | $3.65 |
| Secrets Manager, 20 secrets | $0.40 per secret per month | $8.00 |
| Secrets Manager reads, 100,000 calls (each request reads every secret the policy names: 5,000 requests with 20 secrets) | $0.05 per 10,000 calls | $0.50 |
| **Total, one task** | | **about $39** |
| A second task for availability | | +$9.01 |

Not included: log storage, data transfer, and a NAT gateway if the network design needs one
instead of a public address (not priced here). The cheapest shared form, one task that terminates
TLS itself on a network the team already reaches over a VPN, with no load balancer, is about
$21 a month for 20 secrets. A broker per person over stdio costs nothing beyond any secret-store
reads.
