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
 scheduled agents ┘   bearer token        │                 policy (read-only file)    │    (https,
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
- **The store** is the cloud's secret store (the `aws` store with AWS Secrets Manager), read at
  use time with the task's own role. Grant that role read access to exactly the secrets the policy
  names (for example everything under one prefix), and nothing else; nobody's laptop needs them.
- **The audit log** goes to the log service. It holds secret names, hosts, methods and statuses,
  never values or bodies, so it can be kept and searched like any service log. Alert on bursts of
  refusals.
- **Egress** only to the hosts in the policy where the network can enforce it (an egress proxy or
  DNS firewall); the broker enforces it anyway.

## Who may call it

Today the HTTP transport has **one bearer token**, and every caller with it has the policy's full
authority. So run **one broker per group of callers that should have the same authority**, each
with its own policy and token: for example one for CI agents (write tokens for the release
service) and one for people's agents (read-only tokens). Hand the token to callers the way you
hand out other service credentials, and rotate it with `secret-broker token new`.

A natural next step, not built yet: one token per caller, each mapped to the secrets that caller
may use, with the caller's name in every audit line.

## What changes in the threat model

- The values are on the hosting account, not on laptops: whoever administers that account, the
  container platform or the secret store can read them. Choose the account accordingly.
- "The caller's own credentials" for the `aws` store become the broker's task role.
- The bearer token is now a credential with real reach. It lives in each client's MCP
  configuration, which the client's harness can read; treat it like a service password.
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
