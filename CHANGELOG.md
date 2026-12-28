# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may contain breaking
changes; they are called out under **Breaking**.

## [Unreleased]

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
