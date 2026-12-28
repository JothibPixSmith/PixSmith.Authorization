# Security Policy

PixSmith Authorization is an OAuth 2.0 / OpenID Connect server: a flaw in it can hand an
attacker tokens for any user of every application that trusts it. Reports are taken seriously
and are welcome.

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a security problem.**

Report it privately through GitHub:
**Security → Advisories → [Report a vulnerability](../../security/advisories/new)** on this
repository. Only the maintainers can see the report.

Useful things to include:

- what an attacker can do, and what they need first (an account? a registered client? network position?)
- the affected endpoint, flow or configuration
- steps or a request sequence that reproduces it, ideally against the debug or staging stack
  (`./debug/start.sh`, `./staging/start.sh`)
- the commit or release you tested

## What to expect

- An acknowledgement within **5 working days**.
- An initial assessment — whether it is accepted, and how severe — within **14 days**.
- A fix developed privately in a GitHub security advisory, then released with the advisory
  published. You will be credited unless you ask not to be.

This is a small project maintained in spare time; those are targets, not contractual terms.

## Supported versions

Only the latest commit on `main` and the most recent release receive security fixes.

## Scope

In scope: the server itself (`src/`), its default configuration, and the container images and
scripts in this repository insofar as they ship insecure defaults.

Out of scope:

- deployments that ignore the [Production Checklist](README.md#production-checklist)
- the debug and staging stacks' deliberately local-only conveniences (Mailpit, self-signed
  certificates, published development ports)
- vulnerabilities in upstream dependencies with no PixSmith-specific impact — report those
  upstream, though a note here that we are affected is appreciated
- volumetric denial of service

## Known public values

`m2m-super-secret-change-in-production` was the committed default M2M client secret in early
versions and remains in the git history. It is public. Current versions refuse to start
without a secret supplied per environment; any deployment that ever used that value must
rotate it.
