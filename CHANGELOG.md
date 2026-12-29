# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may contain breaking
changes; they are called out under **Breaking**.

## [Unreleased]

### Breaking

- **PostgreSQL 17 → 19, and the data volume moves.** From PostgreSQL 18 the official image keeps
  its data in `/var/lib/postgresql/<major>/docker` and the volume is mounted at
  `/var/lib/postgresql`, not `/var/lib/postgresql/data`. Both are changed in
  `docker-compose.yml`, `debug/start.sh` and `staging/start.sh`. A volume holding 17 data is
  **refused at startup** with the image's own explanation, whichever path it is mounted at, so
  nothing starts silently empty.
  - Debug and staging: the data is disposable. `./debug/stop.sh --purge` or
    `./staging/stop.sh --purge`, then start again.
  - Anything you want to keep: dump with the 17 image (`pg_dumpall`) and restore into 19, or
    run `pg_upgrade`. Do it before pulling this change onto that host.
- **.NET 10 → 11.** Every project targets `net11.0` and the images are `dotnet/*:11.0`; building
  needs the .NET 11 SDK. .NET 11 is STS, supported to November 2028 — the same end date as
  .NET 10 LTS.

### Added

- **The image is published to Docker Hub.** Pushes to `main` publish `main` and `sha-<short>`;
  a `v*` tag publishes the version, `major.minor` and `latest`. The pushed image is the one that
  passed the smoke test, not a rebuild. Set-up is in the README under "Publishing the image".

### Changed

- OpenIddict 7.5.0 → 7.10.1; ASP.NET Core, EF Core, Npgsql and Microsoft.Extensions 11.x;
  Serilog.AspNetCore 11; MailKit 4.17 → 5.2 (no behaviour change for this server's use);
  SQLitePCLRaw 3.0 (required by EF Core 11).
- Tests use **AwesomeAssertions** in place of FluentAssertions, which moved to a commercial
  licence at version 8. AwesomeAssertions is the Apache-2.0 fork with the same API.
- coverlet 10. GitHub Actions moved to current majors (checkout 7, setup-dotnet 6,
  upload-artifact 7, download-artifact 8, and the Docker actions).

### Security

- `Microsoft.Bcl.Cryptography` pinned to 11.x where OpenIddict brings in 10.0.2
  (GHSA-jhxf-6qff-p2jg, high). The pin previously sat only in the API project, so the
  libraries below it still resolved the affected version.
- The `System.Security.Cryptography.Pkcs` pin is gone: on .NET 11 that assembly is part of the
  shared framework and is patched with the runtime.

## [0.1.0] — 2026-12-28

First tagged release. Everything below is new relative to "no release".

### Protocol

- OAuth 2.0 / OpenID Connect server on OpenIddict 7.5 and ASP.NET Core Identity (.NET 10).
- Authorization code with PKCE (S256 only, required per client), client credentials, refresh
  tokens and the device authorization grant (RFC 8628) with per-code `slow_down` pacing.
- Token revocation for every client; introspection opt-in per confidential client.
- Consent per client (`implicit`, `explicit`, `systematic`, `external`) with a sealed consent
  ticket binding the page to the grant, and per-client response-mode allowlists.
- `/Account/Apps`: users can see, narrow and revoke what they have consented to.
- Logout without a valid `id_token_hint` is confirmed rather than silent.

### Multi-tenancy

- Companies, memberships and per-client subscriptions, enforced at authorization, device
  approval and every refresh. Tokens carry `org_id`, `org_slug` and company `roles`.
- Tenant creation requires an interactive administrator plus a quorum of offline ECDSA
  signatures (P-256 or P-384). See `docs/TENANT-PROVISIONING.md`.

### Security

- Account enumeration closed on registration, password reset and login — by message and by
  timing.
- Password policy: 12+ characters and a 19,179-entry breached-password list, in place of
  composition rules.
- Server-side sessions (logout revokes), "sign out everywhere" revokes tokens as well, and
  refresh-token chains carry an absolute deadline.
- Per-endpoint rate limiting on credential endpoints; NUL bytes refused at the edge.
- RSA 3072 signing keys with a supported rollover (`SigningRetiring`); startup logs which key
  signs.
- No-JavaScript CSP on the login, consent and logout pages; no server version banners.
- 30-minute password-reset links on their own token provider.

### Removed

- The resource-owner password grant. It cannot be re-enabled or configured on a client.

### Operations

- SQLite (default) and PostgreSQL, migrated on startup.
- Blazor WASM admin UI served by the same process.
- Email via a database outbox and SMTP (MailKit).
- `debug/` and `staging/` container stacks (podman or docker) with Mailpit and a hardened nginx
  TLS proxy.
- CI on GitHub Actions; Dependabot for NuGet, base images and actions.

### Known issues

- `m2m-super-secret-change-in-production`, the early committed default M2M secret, is in the
  git history and must be treated as public. See `SECURITY.md`.
- Access tokens already issued stay valid until they expire (one hour by default) after a
  revocation; see `CLAUDE.md` on `EnableTokenEntryValidation`.
- An account that was never confirmed is not subject to lockout.

[Unreleased]: https://github.com/JothibPixSmith/PixSmith.Authorization/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/JothibPixSmith/PixSmith.Authorization/releases/tag/v0.1.0
