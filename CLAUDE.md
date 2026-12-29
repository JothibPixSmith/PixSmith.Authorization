# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
# Build & restore
dotnet restore
dotnet build OAuthSolution.sln

# Run the auth server (https://localhost:7100)
# This also serves the Blazor WASM admin UI — one process, one port.
# The Blazor project is never launched on its own; it has no API to talk to.
cd src/AuthServer/AuthServer.API && dotnet run

# Tests
dotnet test tests/PixSmith.Authorization.UnitTests
dotnet test tests/PixSmith.Authorization.IntegrationTests

# Debug against Postgres in containers, under podman (VS Code: F5 -> "Attach to Auth
# Server (container)"). CONTAINER_ENGINE=docker switches engine, but .vscode/launch.json
# names podman for the debugger pipe and has to be changed with it.
./debug/start.sh

# Production-shaped staging stack: Release image, Staging environment, TLS proxy at
# https://localhost:8443. No debugger. Both stacks use podman (CONTAINER_ENGINE=docker to
# switch). See staging/README.md.
./staging/start.sh

# Mail either stack sends (Mailpit, a sink — nothing is delivered): the debug stack's is at
# http://127.0.0.1:8026, staging's at http://127.0.0.1:8025. Different ports so both stacks
# can run at once. Several flows deliberately say nothing on screen and only tell the user by
# email, so this is where confirmation links, reset links and lockout notices are read. Both
# are configured by the start scripts, never appsettings.json. The debug one also publishes
# SMTP on 127.0.0.1:1025, so a host-run `dotnet run` sends there too; staging publishes none.
curl -s http://127.0.0.1:8026/api/v1/message/latest | jq -r '.HTML'
```

**CI/CD** is `.github/workflows/ci.yml`: `build-and-test` → `docker-image` (builds the `runtime`
target and boots it with `.github/scripts/smoke-test-image.sh`) → `publish-image` (main and
`v*` tags only; pushes the smoke-tested image itself to Docker Hub, never a rebuild — setup in
README "Publishing the image"; unconfigured, main warns and a `v*` tag fails). Two traps:
`build-and-test` is a required check in the `main` ruleset by name, so renaming the job blocks
every merge; and the Dockerfile's **last** stage is `debug`, so any `docker build` without
`--target runtime` produces the debugger image. A `v*` tag must equal `<Version>` in
`src/Directory.Build.props` or the image job fails. The smoke script runs locally too:
`docker build --target runtime -t pixsmith-auth:smoke . && .github/scripts/smoke-test-image.sh pixsmith-auth:smoke`.

No lint tooling is configured beyond `<Nullable>enable</Nullable>` and `<ImplicitUsings>enable</ImplicitUsings>` in all projects.

## Architecture

This is an OAuth 2.0 / OIDC authorization server built with **OpenIddict** on **ASP.NET Core + Identity**. It follows Onion Architecture; dependency flow is strictly inward:

```
Domain ← Application ← Infrastructure ← API
                                      ← DataContext ← Repositories ← Services
```

Every project lives under `src/`; tests live under `tests/`. Nothing sits at the repository root.

```
src/
├── AuthServer/                                     API, Domain, Infrastructure
├── BlazorClient/                                   Blazor WASM admin UI, served by the API
├── PixSmith.Authorization.DataContext/
├── PixSmith.Authorization.DataContext.Migrations.Sqlite/
├── PixSmith.Authorization.DataContext.Migrations.Postgres/
├── PixSmith.Authorization.Repositories/
└── PixSmith.Authorization.Services/
```

Note that folder names under `src/AuthServer/` use an `AuthServer.*` prefix while the
projects inside them are named `PixSmith.Authorization.*` — e.g. `AuthServer.API/`
contains `PixSmith.Authorization.API.csproj`.

### Project roles

| Project | Role |
|---|---|
| `PixSmith.Authorization.Domain` | Pure aggregates (`ApplicationUser`, `OAuthClient`), domain events, and `Result<T>` monad — zero external dependencies |
| `AuthServer.Infrastructure` | EF Core + OpenIddict + ASP.NET Identity wiring; `OpenIddictSeeder` hosted service seeds default clients, scopes and roles on startup |
| `PixSmith.Authorization.API` | HTTP entry point — `ConnectController` (OIDC protocol), `AccountController` (login/SSO), `AdminController` (user & client management) |
| `PixSmith.Authorization.DataContext` | `ApplicationDbContext` combining Identity + OpenIddict + custom tables (`UserProfile`, `OAuthClientRegistration`, `AuditLog`) |
| `PixSmith.Authorization.Repositories` | EF Core implementations of `IUserRepository` / `IOAuthClientRepository` |
| `PixSmith.Authorization.Services` | `UserService`, `OAuthClientService`, `PasswordHashingService`, `EmailService` (writes to a database outbox, delivered over SMTP by MailKit) |
| `BlazorClient` | Blazor WASM admin UI, served by the API at the same origin. Signs in with **authorization code + PKCE** via `AddOidcAuthentication`, redirecting to the server's own login page; `ApiAuthorizationMessageHandler` attaches the token. It never handles a password |

### Key design points

**Two parallel user models.** `ApplicationUser` (Domain) is a framework-free aggregate that tracks login attempts, lockout, roles, external logins, and 2FA state entirely in domain logic. `IdentityUser<Guid>` (ASP.NET Identity) handles the actual persistence and password hashing. They are kept in sync by `UserService`.

**OpenIddict over IdentityServer.** OpenIddict runs in-process, shares the EF Core `DbContext`, and integrates directly with ASP.NET Identity — no separate server process needed.

**PKCE (S256 only) required per client, for every authorization-code client.** There's no server-wide switch. Each such client carries the OpenIddict PKCE requirement, set by `OidcAppService` and backfilled at startup by `PkcePolicy.EnforceAsync`. `plain` is disabled server-wide. The one exception is a client flagged PKCE-exempt for conformance-suite runs. It's honoured only while `Security:AllowPkceExemptClients` is true, and the server refuses to start with that on in Production. The Blazor client (`blazor-client`) is a pre-seeded public client. The M2M client (`m2m-client`) is confidential and uses Client Credentials.

**Error handling via Result<T>.** Domain methods return `Result<T>` instead of throwing exceptions. Infrastructure and service layers map these to HTTP responses in controllers.

**Database migrates on startup.** `Program.cs` calls `db.Database.MigrateAsync()` before the host starts. `Database:Provider` selects SQLite (default, `auth.db`) or Postgres; migrations live in two provider-specific projects and **both must be generated** for any model change, or the other provider fails at runtime.

**Tenancy is enforced.** A user reaches an application when they are an active member of an active company that subscribes to that client — checked at `/connect/authorize`, at device-flow approval, and on every refresh. Tokens carry `org_id`, `org_slug` and a plural `roles` claim (company roles); the singular `role` claim carries platform Identity roles and is separate. `TenantEnforcement:PlatformClients` exempts clients that administer the server itself. See `docs/MULTI-TENANCY.md`.

**Credential endpoints are rate limited.** `/connect/token`, the login form, registration and
password reset are capped per client IP **per endpoint** (default 20/60s, `RateLimiting:*`).
Identity's lockout caps failures against one account; this is what bounds credential stuffing
across many accounts and CPU exhaustion through the password hasher. Buckets are per endpoint so
a flood against one cannot deny the others to the same address.

**Registration cannot be used to enumerate accounts.** `POST /api/account/register` returns a
byte-identical 200 whether or not the address was taken; the real owner is told by email instead.
Password-policy failures are still reported, since they disclose nothing about other accounts.

**Nor can password reset.** `ResetPasswordAsync` answers `Invalid or expired reset request.` for
an unknown address, a token that was never valid and an expired one alike — it used to pass
Identity's own `Invalid token.` through for accounts that existed. The second, subtler oracle is
the order of the checks: validating the new password *after* the lookup means only real accounts
are ever told their password is too short, so the policy is checked **first**, against a
placeholder user carrying the submitted address. Policy failures are still reported in full, for
the same reason registration reports them.

**Nor can the login page, by message or by clock.** One wording — `Invalid email or password.` —
covers no such account, a wrong password *and* a locked-out account; the owner of a locked
account is told by email (`SendAccountLockedAsync`, sent once, on the attempt that trips the
lock, which is why `LoginController` reads the lockout end *before* the sign-in attempt). The
wording alone is not enough: Identity verifies no password for an address it cannot find, nor
for an account already locked, which measured 4 ms against a real account's 72 ms — as good an
oracle as any message. Both paths call `DummyPasswordVerifier.Verify`, which performs a real
PBKDF2 verification against a hash of a random password, built once from the same
`PasswordHasherOptions` Identity uses. Measured after the change: 56.9 ms against 53.5 ms, with
the samples overlapping. Any new early return from the login form owes that call.

**An unconfirmed address is refused in those same words too.** Saying "please confirm your email
address" named the one thing every account has in common when it is created, so a single wrong
password against any address revealed whether it was registered. The real user still has to
learn why they cannot get in, so `ReconfirmEmailAsync` emails them a fresh confirmation link —
but only when the password they submitted was *correct*. That gate does three jobs: it is the
evidence that this is the owner and not somebody working a list, it stops a run of guesses
becoming a flood of mail to that owner, and verifying the password is what keeps this path's
timing level, since Identity refuses an unconfirmed account before it hashes anything. Note that
Identity records no failed-access attempt for such an account, so lockout does not apply to one
that was never confirmed — pre-existing, and not addressed here.

**The password policy is a length and a breach check, not a composition puzzle.** `RequireDigit`,
`RequireUppercase`, `RequireLowercase` and `RequireNonAlphanumeric` are all off and
`RequiredLength` is 12 (ASVS 6.2.5): those rules refused long passphrases while accepting
`Password1!`, so what they selected for was the weakest password that satisfied them. In their
place `CommonPasswordValidator` refuses anything on a list of 19,179 breached passwords
(ASVS 6.2.4), embedded in `PixSmith.Authorization.Services` and built from four MIT-licensed
SecLists files. It compares the password as written *and* with its outer punctuation stripped —
that second comparison is what catches `Password1!`, which is `password1` in the costume the old
rules demanded. The list is read at startup, not on first use, and an empty or missing one
throws rather than quietly accepting everything; `Identity:Password:CommonPasswords:ListPath`
swaps in a larger list without a rebuild. Because it is registered as an `IPasswordValidator`,
it applies to registration, change, reset and the admin seeder alike. Note that test fixtures
and seeded passwords must clear both bars: `admin1234` is on the list, which is why the
integration suite's admin password is `AdminTest1234!`.

**A password the policy refuses must fail without leaving debris.** `AccountService.RegisterAsync`
writes the `UserProfile` before the `IdentityUser`, so a refusal in between left a profile row
attached to no account — invisible, because `ExistsAsync`, `CountAsync` and `GetAllAsync` all
start from Identity, and never cleaned up. It now deletes the domain half when
`userManager.CreateAsync` fails. `AdminUserSeeder` runs the password validators itself *before*
registering, so a bad `AdminSeed:Password` fails startup having written nothing (the message
says so, and a test asserts that phrase). `debug/start.sh` checks the same two rules against
`.env` before it starts a container, using the same list file, so the answer comes from the
script rather than from a container that boots and dies.

**A NUL byte is refused at the edge, not in the database.** `U+0000` in a query string or a
form reached persistence, where Postgres answered `22021: invalid byte sequence for encoding
"UTF8": 0x00` and the `DbUpdateException` went unhandled — a 500 from `/connect/authorize`,
`/connect/token` and `/api/account/register` alike, with a stack trace in Development and, on
the registration endpoint, in place of the byte-identical response that stops it enumerating
accounts. Worse on the default provider: SQLite stores the embedded NUL instead of refusing it.
`NulByteGuard` (middleware, ahead of the router and the limiter — a string scan is cheaper than
the bucket that would meter it) answers 400 for the path, the query and the form, in the OAuth
`{"error":"invalid_request"}` shape under `/connect/*` and ProblemDetails elsewhere; it never
redirects to `redirect_uri`, which may itself be the tainted parameter. Two things about the
form branch: ASP.NET's own urlencoded reader already refuses a NUL, but it throws
`InvalidDataException` wherever the form is *first* read — inside OpenIddict's pipeline for
`/connect/token`, where nothing catches it — so the guard reads the form itself to put that
exception somewhere answerable, and it answers 400 for **any** body that reader rejects, not
just the NUL case. Multipart gets no such check from the framework, which is what the guard's
own field scan is for. JSON bodies go through `NulRejectingStringConverter` instead, because
model binding gets there first; it is registered on `AddJsonOptions`, so it covers every string
on every DTO including ones added later. Its `ReadAsPropertyName`/`WriteAsPropertyName`
overrides are not optional — without them every `Dictionary<string, …>` request shape throws
`NotSupportedException` the moment the converter is registered. A `%00` in the *path* never
reaches any of this: nginx and Kestrel both refuse it in the request line.

**Tokens are signed with an RSA 3072 key, and raising that number re-keys nothing by itself.**
The signing key's public half is published at `/.well-known/jwks`; forging a signature against
it mints a token for any user, with any claim, until the key is withdrawn, and the staging
certificates are `-days 825` while the production example is `-days 3650`. 2048 is the floor
recommendations have been moving off (112-bit security, dated to 2030 by NIST SP 800-57), not a
margin, so `staging/start.sh` generates 3072 for both token certificates — the encryption one
too, although nothing outside checks it, so that a later reader need not wonder whether the
difference was deliberate. The proxy's TLS certificate is untouched at 2048: it is a different
trust anchor with a different lifetime, and the browser warning makes it self-announcing.

The trap is that every generator here creates a certificate **only when the file is missing**,
so changing the key size leaves an existing stack signing with its old key, indistinguishable
from outside. That is why `Program.cs` logs `Token signing key: {Algorithm}, {KeySize} bits
(kid ...)` at startup, reading `IOptions<OpenIddictServerOptions>.SigningCredentials` after the
host is built — it is the only thing that tells a re-keyed deployment from one that silently
was not. Re-keying means `rm staging/secrets/signing.pfx encryption.pfx` first.

What staging does abruptly, production must not. Integrated applications cache JWKS and select
a key by `kid`, so replacing the certificate invalidates every token already issued and fails
validation everywhere that has not refetched. `OpenIddict:Certificates:SigningRetiring` is the
optional second signing certificate that makes the overlap possible: both keys are published in
the JWKS, tokens signed by either keep validating, and the retiring entry is withdrawn once
everything it signed has expired. Configured without `Signing` it is refused, since on its own
it would be the current key.

**Which of the two actually signs is OpenIddict's decision, and it is not the one you would
guess.** OpenIddict sorts `OpenIddictServerOptions.SigningCredentials` in its own
`PostConfigure` and signs with `SigningCredentials.First()`, so the order
`OpenIddictCertificates` registers them in is discarded before it is ever read — a control run
with the registrations swapped leaves every test passing. Among valid X.509 keys the comparer
prefers "the one with the furthest expiration date", so the key that signs is **the one that
expires last** — not the newest, not the one named `Signing`. A replacement generated with a
nearer `NotAfter` than the key it replaces never takes over, and nothing fails: measured on a
real run, a 2048-bit retiring certificate with a later expiry went on signing while the new
3072-bit one sat in the JWKS as verification-only. That is why `Program.cs` labels each key
`[signs]` or `[published for verification only]` with its expiry, and why
`OpenIddictSigningKeyOrderTests` asserts the rule against its own grain — the `Signing` slot
holds the *nearer* expiry there, so a passing test proves expiry decides rather than the slot.
An OpenIddict upgrade that changed the comparer would otherwise re-point a deployment
mid-rollover at the key it was withdrawing, silently.

**The key order is settled at startup and never revisited, which is what makes the gentle
rollover need a restart.** A certificate dated ahead with `-not_before` is published
immediately and demoted until it is valid, so clients that refresh the JWKS on a timer hold it
well before anything signs with it — the point of pre-publishing. But OpenIddict's sort runs in
a `PostConfigure` against a clock read once, and `IOptions` caches the result, so a key becoming
valid *while the process runs* changes nothing: the switch happens at the first restart after
the start date, not at the date. Both halves are asserted with an injected `TimeProvider`
(OpenIddict takes its clock from the container, `options.TimeProvider ??=
_provider.GetService<TimeProvider>()`), which is what makes the question answerable without
waiting days — advancing that clock past the start date leaves the order unchanged, while a host
started past it puts the new key first. `Program.cs` labels such a key `[published, not valid
until yyyy-MM-dd]`, which is also the only visible reminder that the restart is still owed.

`STAGING_SIGNING_ROLLOVER=1|prepublish` rehearses it on staging: `signing.pfx` moves to
`signing-previous.pfx`, a fresh 3072-bit key is generated, and the old file is mounted as the
retiring one. It rotates only once, keyed on `signing-previous.pfx` already existing — a second
run would otherwise retire the key it just promoted and discard the original. Running without
the variable is the undo: the file stays on disk and stops being mounted. Every certificate it
generates gets the same 825-day window, so the new one always outlives the old and the ordering
comes out the intended way round; a hand-rolled certificate with a nearer expiry would not.

One openssl detail that caught us, and that the pre-publish branch now avoids by passing
`-not_after` explicitly: **`-days` is not relative to `-not_before`.** It counts from the moment
the certificate is created, so `-not_before` a day ahead with `-days 825` yields a certificate
valid for 824 days *from its start date*. Measured on OpenSSL 4.0.3 — created at `T`,
`-not_before T+10d`, `-days 100` produced `notAfter T+100d`, not `T+110d`. The lost day is
harmless; that it is invisible is not, which is why both dates are stated wherever a start date
is set. Plain `-days` with no `-not_before` is unaffected and is what the ordinary certificates
use.

**A pin is not a patch level: something has to pull, and something has to recreate.** Both
start scripts refresh the base images before building (step 2/3, "Base images"), because
`build` reuses whatever base layer is already on the machine for as long as it is there — no
expiry, no notice. That mechanism, not the pin, is what let the proxy serve a 19-month-old
nginx. The image list is scraped from the `FROM` lines of `Dockerfile` and
`docker/postgres/Dockerfile` rather than repeated in the scripts, so a new base is covered
without anybody remembering the step; stage names from multi-stage builds are dropped by
requiring a registry path in the reference. A failed pull warns and continues, since being
offline is not a reason to refuse to start (`STAGING_PULL_BASE` / `PULL_BASE_IMAGES` opt out).
`pixsmith/postgres:19` is now rebuilt every run too — it is one `COPY` over the base, so it
costs nothing, and building it only when the tag was absent meant the local image outlived
every fix to its base.

The second half is recreation. Postgres and Mailpit are deliberately left alone when already
running, so a bumped pin reaches neither until the container is replaced; `image_drift` warns
instead of recreating, because the database has a volume somebody may be mid-test against and
Mailpit holds captured mail inside the container with no volume at all. It compares image
**ids**, not tags, so a floating tag rebuilt under the same name is caught — and it treats "the
pinned image is not on this machine" as drift, which is the case a freshly bumped pin lands in
first and the one an id comparison alone silently skips.

Which images float is a judgement about the branch, not a style: `postgres:19-alpine` and
`dotnet/*:11.0` float because those branches are maintained and the patch stream is the point
(.NET 11 is STS, which since .NET 9 means 24 months, to November 2028 — the same end date as
.NET 10 LTS, which is why moving off LTS cost nothing; note .NET 9 went end-of-life 2026-11-10).
A major Postgres move is not a tag bump: from 18 the official image keeps its data in
`/var/lib/postgresql/<major>/docker` and the volume mounts at `/var/lib/postgresql`, and its
entrypoint refuses to start over an older major's data. nginx and Mailpit are
pinned exactly — nginx for the reason below, Mailpit because upstream publishes no floating
minor tag.

**The proxy image is pinned to an exact patch release, and a floating minor tag is why.**
`PROXY_IMAGE` in `staging/start.sh` was `nginx:1.27-alpine`. That tag kept resolving and kept
looking current long after the 1.27 branch was abandoned: nginx issued no fixed 1.27.x for any
2026 advisory, so it served 1.27.5 while the affected ranges of 32 of that year's 37 CVEs closed
over it — among them `CVE-2026-123007` and `CVE-2026-123633`, HTTP/2 memory-corruption and
use-after-free bugs giving remote code execution as the worker, against a listener this config
has `http2 on`. A floating minor tag tracks fixes only while its branch is maintained, and
nothing about the tag changes when that ends, which is the failure this pin now avoids.
`PROXY_MIN_VERSION` is the floor `start.sh` checks against the running binary — a floor, not an
equality, so a newer image passes — and it asks `nginx -v` rather than reading the `Server`
header, which by design carries no version. Both constants move together when an advisory lands;
the fix for an nginx CVE here is the bump and nothing else. The upgrade to 1.30.8 also carried
OpenSSL from 3.3.3 to 3.5.9.

Nothing in `nginx.conf` was changed for those CVEs, and the HTTP/2 advisories' stated workaround
— turning HTTP/2 off — was deliberately not taken: it costs every client the protocol to work
around a bug the patched build does not have. Of the 2026 advisories only a handful could touch
this configuration at all, since it configures no `resolver`, no `alias`/`try_files`, no
`rewrite`, no `charset`, and none of the mail, stream, HTTP/3, dav, mp4, ssi or slice modules.
That is a reason the exposure was narrower than 32 CVEs, not a reason the version did not
matter.

**The proxy's TLS 1.2 suites are Mozilla's intermediate list.** nginx's default is OpenSSL's,
which accepted `AES128-SHA`, `AES256-SHA` and `AES128-SHA256` — static RSA, so no forward
secrecy at all: one recovered server key decrypts every session anyone has ever captured — plus
the ECDHE CBC/SHA-1 suites. `ssl_ciphers` in `staging/nginx.conf` leaves six AEAD suites, all
forward-secret. TLS 1.3 ignores the directive and negotiates from its own already-AEAD-only set,
so this governs 1.2 alone, and `ssl_prefer_server_ciphers` stays at nginx's default (off):
with no weak suite left there is no weak choice for a client to prefer, and letting it choose
is what lets a device without AES hardware pick ChaCha20. The ECDSA halves of the list are inert
against staging's RSA certificate and are kept so a production proxy fronting an ECDSA
certificate needs no second list. `staging/start.sh` probes both directions — a strong suite
must negotiate and four weak ones must not — because a proxy that is merely unreachable refuses
the weak suites too. Two bash details in that check, each of which killed the script silently:
a refused suite prints `Cipher is (NONE)` rather than nothing, and `openssl s_client` exits
non-zero on a refused handshake, which under `set -euo pipefail` needs a `|| true`. The
production proxy owes the same line; it is on the deployment checklist in `README.md`.

Note that editing `staging/nginx.conf` with anything that replaces the file rather than
truncating it — `sed -i`, most editors' atomic save — detaches the running proxy from it, since
the config is bind-mounted as a single file and the container holds the old inode. `nginx -s
reload` then reloads the old contents and nothing appears to have changed. Re-run
`staging/start.sh`, which recreates the container.

**Neither proxy nor app announces its version.** `server_tokens off;` in `staging/nginx.conf`
turns `Server: nginx/1.27.5` into `Server: nginx`, on the proxy's own error pages as well as in
the header — that version string maps straight onto the CVE list for the exact build. Dropping
the product name too needs the third-party `headers-more` module, which the official image does
not carry. The production proxy owes the same directive; it is on the deployment checklist in
`README.md`. Kestrel's own `Server: Kestrel` is off as well (`AddServerHeader = false`): the
proxy overwrites it, so it only shows on a deployment exposing the app directly, and nothing
reads it.

**A reset link lasts 30 minutes, and has its own token provider so that it can.** Identity's
default is one day, because nothing configured otherwise — and a reset link is a bearer
credential delivered by email, so it goes on existing in mailboxes, archives, forwarded threads
and whatever browser opened it (ASVS 5.0 6.4.1). Setting
`DataProtectionTokenProviderOptions.TokenLifespan` would have been the obvious fix and the wrong
one: email confirmation shares those options, and somebody can fairly confirm an address the
next morning. So `PasswordResetTokenProviderOptions` subclasses it,
`PasswordResetTokenProvider<TUser>` subclasses `DataProtectorTokenProvider<TUser>` taking the
derived options (`IOptions<T>` is covariant, which is the whole mechanism), and
`options.Tokens.PasswordResetTokenProvider` points reset at it — that last line is the one whose
absence leaves everything registered, nothing used and every token still living a day, so there
is a test asserting it. `UserService.ForgotPasswordAsync` and `AdminService.ResetPasswordAsync`
needed no change. The provider's `Name` is its own data-protection purpose, so a confirmation or
two-factor token cannot be presented as a reset (and links issued before this existed stop
validating). `Identity:PasswordResetTokenSeconds` configures it; zero, negative, non-numeric or
over 24 hours fails startup, because both bad directions are silent — too long shows up only
when a leaked link still works next week, and too short answers `Invalid or expired reset
request.`, which is what a forged token gets, so it reads as a reset bug.

Two things about how it is wired. The lifetime is bound from `IConfiguration` rather than read
inside `AddInfrastructure`: a host may add configuration sources *after* that runs, which is
exactly what `WebApplicationFactory` does, so reading it there silently ignored the integration
suite's one-second override. Validation therefore happens when the options are first built, and
`Program.cs` builds them during startup — next to the `CommonPasswordList` resolution, for the
same reason — so a bad value still stops the server rather than surfacing on somebody's
forgotten password. And the figure is passed to `SendPasswordResetAsync` and quoted in the mail,
so the number the user is told and the number the provider enforces cannot drift apart. Expiry
is independent of invalidation: the security stamp still kills a link on any password change,
which is what makes it single-use.

**The login page executes no JavaScript, and nor does the consent page.** Both are served with
`default-src 'none'; style-src 'self'; …`. `/connect/authorize` gets its own copy of that
policy for one reason: `form-action` cannot be `'self'` there, because the same endpoint
answers a `form_post` authorization request with a self-submitting form POSTing the code to the
*client's* redirect URI, and those are per client and known only at request time. It is
`'self' https:`, which keeps both forms working and still refuses a plaintext destination.

Their styles come from `/css/auth.css` in the API's own `wwwroot`, not a CDN. If you add a
utility class to a view, add the rule to that file — there is no build step, which is why the
consent page's markup sticks to the utilities already there plus the handful CR-23 added. The
Blazor admin UI still loads Tailwind from a CDN, so its CSP is looser.

**There is no password grant.** It was removed: a pen test flagged it, and its only users were
the admin UI (now authorization code + PKCE) and the provisioning scripts. Those now use the
**device authorization grant** (RFC 8628) — `provisioning-cli` requests a code, a human approves
it at `/connect/verify`, and the script polls `/connect/token`. Nothing but the server's own login
page ever receives a password. Integration tests drive the real redirect flow through
`SecurityWebApplicationFactory.GetUserTokenAsync`.

**Device clients must be created through the admin API, which grants both permissions.**
`OidcAppService` adds the device authorization *endpoint* permission alongside the grant — a
client with only `gt:…device_code` is refused at `/connect/deviceauthorization`. It accepts the
short `device_code` alias as well as the RFC 8628 URN. `RegisterClientAsync` in the test factory
talks to the OpenIddict manager directly and deliberately bypasses this, so cover for that code
path has to go through `CreateOidcAppAsync`.

**The password grant cannot be configured, either.** `OidcAppService` refuses it with an
explanatory error rather than silently dropping the permission: a client carrying `gt:password`
would look configured, do nothing, and quietly start working if the grant were ever re-enabled.

**Device-code polling is paced per device code.** `DevicePollingThrottle` answers polls that
arrive inside the interval with `slow_down` (RFC 8628 §3.5), widening that code's required
interval by 5s each time. It is middleware, not controller code, because OpenIddict answers
`authorization_pending` from its own pipeline while a code is pending — `ConnectController` never
sees those polls. Settings live under `DevicePolling:*`.

**Sessions live on the server, not in the cookie.** `EfTicketStore` (an `ITicketStore` backed
by the `AuthenticationTickets` table) means the cookie carries only an opaque key, so logout
revokes the session rather than just deleting the browser's copy — a cookie captured beforehand
stops working immediately.

**The Identity cookie is deliberately *not* the default authenticate scheme.** `AddIdentity`
makes it so, which had `UseAuthentication` reading the cookie — and therefore querying the
session store — on every request that reached the middleware. Because the admin UI is
same-origin the browser attaches that cookie to every `/api/*` call too, none of which use it:
those endpoints authorize with the bearer scheme. The default is pointed at the token validation
scheme instead, measured as one fewer database round-trip per such request. Nothing may rely on
the default: every `[Authorize]` names its scheme (or uses a policy that does), and anything
needing the cookie calls `AuthenticateAsync(IdentityConstants.ApplicationScheme)` explicitly —
`LoginController.LogoutEverywhere` is the one that learned this the hard way, since reading
`User` there would have revoked nothing, silently. The *challenge* scheme is left alone so a
challenge still redirects to the login page.

Do not put a memory cache in front of the ticket store without thinking it through: on more than
one instance, logout on one node leaves a replayed cookie working on another until its entry
expires, which is exactly the window the server-side session exists to close. `AuthenticationTicketCleanup` sweeps expired rows, and
`POST /Account/LogoutEverywhere` deletes every session for the user *and* rotates the security
stamp. `Sessions:*` configures the sweep interval and the stamp revalidation window.

**A chain of refresh tokens has an absolute deadline.** Each refresh used to issue a token
whose lifetime started from that moment, so a client that kept refreshing never had to
authenticate again — and nor did a thief with a stolen refresh token, since the sliding window
only ever punishes going idle (ASVS 10.4.8). `RefreshTokenPolicy` carries the deadline on the
principal as the `refresh_expires_at` claim: it is written into the refresh token, read back on
the next exchange, and handed forward unchanged, so nothing has to be stored server-side to
remember when the chain began. The claim is given **no destination** in
`ConnectService.GetDestinations` — the `_ =>` default there publishes unknown claims in the
access token, which is exactly what this one must not do. Past the deadline the exchange is
refused with `invalid_grant`. `RefreshTokens:AbsoluteLifetimeSeconds` is the cap (30 days) and
`RefreshTokens:SlidingLifetimeSeconds` the idle timeout (14 days, OpenIddict's own default);
each token gets whichever is shorter. A sliding value of 0 pins every token to the absolute
deadline, which keeps `exp` identical across a refresh at the cost of the idle timeout. A cap
of 0 falls back to the default rather than switching the control off.

Note that `OAuthClient.AbsoluteRefreshTokenLifetimeSeconds` is **not** what feeds this, despite
being the obvious candidate. That whole registry (`OAuthClientRegistration`, written by
`/api/admin/clients`) never reaches OpenIddict, so clients created there cannot authenticate at
all and no real client has a row — reading the cap from it would mean no cap in practice.

**Signing out everywhere revokes tokens, not just sessions.** A signed-in user holds three
credentials and the cookie is only one. `TokenRevocation` marks every token entry and
authorization for that subject revoked, which is what stops a refresh token outliving the
logout — refresh tokens are checked against storage when redeemed, so this bites at the next
attempt and costs nothing per request. Authorizations are revoked *before* tokens on purpose: a
refresh already in flight validates both, so a request that slips past the token sweep is still
refused. An ordinary `/Account/Logout` deliberately does **not** revoke — ending one browser
session is not a statement about the applications the user authorized — and there is a test
pinning that down.

What remains open is an access token already issued: it is a signed JWT validated against the
key, with no entry consulted, so it stays good until it expires (an hour; the OpenIddict
default, which nothing configures outside staging — see below). Closing that window too means `EnableTokenEntryValidation`,
which buys immediate revocation at one database read per API request — the exact cost that
pointing the default authenticate scheme at the token validation handler removed. Shortening the
access-token lifetime is the cheaper lever, at the price of more refreshes, and refreshes are the
expensive requests.

**The access-token and authorization-code lifetimes can be shortened, and only shortened.**
`Tokens:AccessTokenSeconds` and `Tokens:AuthorizationCodeSeconds` (`TokenLifetimes`) are unset
in production, where OpenIddict's hour and five minutes apply; they exist because neither can
be waited out inside a test run. Three things are deliberate. A non-positive value fails
startup rather than meaning "unset", because OpenIddict reads a *null* lifetime as "never
expires" — the opposite of what writing 0 means. A value over the ceiling fails too (24 hours
for an access token, 10 minutes for a code per RFC 6749 §4.1.2): shortening these is a test
convenience, lengthening them is a different security posture, and an access token is a signed
JWT with no storage lookup, so its lifetime *is* the window in which a stolen one cannot be
revoked. And the lifetimes in force are logged at startup from the built
`OpenIddictServerOptions` rather than from configuration — a line printing only what was
configured says nothing on the deployment where the number matters. `staging/start.sh` exposes
them as `STAGING_ACCESS_TOKEN_SECONDS` / `STAGING_AUTH_CODE_SECONDS`, bounded to 10–150s, and
then asserts the token response's `expires_in` matches: the failure worth catching is the
variable set against a container that was never recreated, where every token still lives an
hour and nothing says so.

**Logout without a valid `id_token_hint` is confirmed, not silent.** `/connect/logout` is just a
URL: any site could navigate a signed-in user's browser to it and end their SSO session
everywhere. With a valid hint the relying party has named the session and it is honoured
immediately; without one the user gets a no-JavaScript confirmation page that POSTs back with an
antiforgery token. That form needs an explicit `@Html.AntiForgeryToken()` — the form tag helper
does not inject one when the form carries a literal `action` attribute.

**The `/api` surface requires the `api` scope, through a policy that is actually applied.**
`AccountController`'s three authenticated actions and the whole of `OrganizationController`
carry `[Authorize(Policy = "ApiAccess")]`. They previously named only the authentication
scheme, which asks whether the token is valid and nothing more, so any token from any client
reached the account API and company administration alike — the `ApiAccess` policy was defined
and never used. The policy itself also accepted `offline_access` *or* `api`, because
`RequireClaim` with several values means any of them; `offline_access` is a request for a
refresh token and confers no API authority. A new `[Authorize]` on an `/api` endpoint takes the
policy, not the scheme.

**Clients created through the admin API can revoke their own tokens.** `OidcAppService` grants
`ept:revocation` to every client, public ones included (RFC 7009 §2.1; OpenIddict validates
token presenters, so a client can only revoke what was issued to it). Without it an integrating
app could not revoke the refresh token when it logged a user out, so the token outlived the
logout. Introspection is the other direction — asking about tokens the caller never held — so
it is opt-in per client (`AllowIntrospection`) and refused for public clients, which have no
credentials for an endpoint that authenticates its caller. Note that, like `PkceExempt`, an
update that omits the flag withdraws it.

**The user is asked before a client gets a code, and an unset consent type means "ask".**
`/connect/authorize` used to check the session and the company and redirect with a code —
every client, every time, nobody asked (ASVS 5.0 10.7.1). Each OpenIddict application now
carries a `ConsentType` and `ConsentPolicy.Decide` is the whole table: `implicit` never asks,
`explicit` asks once and remembers through a permanent authorization, `systematic` asks every
time and stores nothing (storing it would turn "ask every time" into "ask once"), and
`external` may neither ask nor assume, so with nothing stored it can only be refused.
`prompt=consent` is checked **before** the stored authorization or the parameter is decoration;
`prompt=none` is answered `consent_required` and never with a page, which is what a silent
renewal in a hidden iframe needs. An unset type reads as `explicit`, so applications
registered before this start asking rather than start being trusted — every path that creates
one now sets it outright, so the fallback only covers history.

`implicit` on a *public* client is the case 10.7.1 is about: no credential, so anything that
can reach the redirect URI can claim to be that client. It is allowed rather than refused
because `blazor-client` is exactly that and prompting an administrator to consent to the site
they are signed in to teaches people to click through consent pages — so it is audited when
configured, warned about in `OidcAppService`, and named by the seeder's startup report. The
one thing it must not be is invisible.

**Two things about the consent page.** It posts back to `POST /connect/authorize`, which is
also a protocol route (form_post authorization requests carry no antiforgery token), so
`[ValidateAntiForgeryToken]` on the action would refuse those — antiforgery is validated
inside the consent branch only, and a missing token gets a 400 that is *not* redirected to the
client, since the request is not established as the user's. And the POST re-posts every
original parameter as hidden fields rather than correlating with remembered state, so it is a
complete authorization request: OpenIddict re-validates the client, redirect URI and scope
permissions, and the controller re-runs both the consent evaluation and the company check. The
denial path matters as much as the acceptance: anything other than `accept` is read as a
refusal, and a refusal stores nothing, so the next request asks again.

**What the consent page is answered with is sealed, because re-validating the POST does not
bind it.** CR-23 argued that re-validation plus the antiforgery token made a hand-edited form
uninteresting, since it "can only ask for less, or for something the client was already
permitted". The second half of that sentence *is* the vulnerability, and CR-24 is the fix.
Re-validation proves the POST is a request the client could legitimately have made; it says
nothing about whether it is the request the page was rendered for. **The antiforgery token
does not close the gap either: it is bound to the session, not to the form** — the same token
appears on every page the user is served, so it cannot tell one of their own pages from
another. A page rendered for `scope=openid` resubmitted as `scope=openid api` passed every
check and stored a permanent grant for a scope whose only line on screen was "Confirm who you
are".

So the page also carries `ConsentTicket`: the request's parameters plus the signed-in subject,
canonicalized and sealed with Data Protection under a purpose of its own, with a 15-minute
expiry. On the POST it is unsealed, the submitted parameters are canonicalized again, and any
difference is refused with a 400 that is not redirected anywhere; the granted scopes are read
back out of the ticket, so the page and the grant cannot disagree. Four details are
load-bearing:

- **The canonical form is length-prefixed, not delimited.** With `a=1&b=2` as the encoding, a
  single parameter `a` whose value is `1&b=2` canonicalizes identically — and values are
  attacker-chosen, so that is a forged field boundary. It is sorted (a browser's field order
  must not refuse a legitimate answer) and keeps duplicates (collapsing them would let a
  second `scope` be smuggled past a comparison that reads only one).
- **It covers every parameter, not just `scope`.** `redirect_uri` decides where the code is
  delivered and a client may register several, so swapping one registered URI for another
  passes OpenIddict's check; `code_challenge` decides who can redeem the code. Neither needs a
  scope change.
- **The subject is sealed in**, under a key no OAuth parameter can have (`sub:bound` — a
  parameter name cannot contain a colon), so one user's page cannot be answered in another's
  session with that session's own antiforgery token.
- **Deny is checked *before* the ticket.** Refusing is always allowed, and a page gone stale
  must not leave the client waiting on a redirect because the user said no.

Data Protection rather than a server-side table: nothing here is worth a row, a cleanup sweep
and a second place for state to go stale. The cost is that a ticket is only as good as the key
ring, which this server already persists for the Identity cookie and the reset tokens
(`DataProtection:KeyPath`) — a deployment that gets that wrong has larger problems. A ticket
sealed under a key that has gone is refused and the user starts again, the same outcome as a
stale page. The lifetime is a constant rather than configuration: there is no
deployment-shaped reason to differ, and a window that can be widened by configuration will be.

**Response modes are allowlisted per client, in `Properties`, because OpenIddict has no such
permission.** It has response-*type* permissions, a server-wide mode list and a per-client PAR
requirement, none of which answer ASVS 5.0 10.4.12. So `ResponseModePolicy` keeps the list
under `pixsmith:response_modes` and `ResponseModeEnforcement` — a `ValidateAuthorizationRequestContext`
handler ordered late, after the client is resolved — refuses anything else with
`invalid_request`. The load-bearing detail is that it compares the **effective** mode, not the
parameter: `response_mode` is optional and defaults from the response type, so comparing the
raw value would wave through every request that omits it, which is most of them including the
Blazor client and the whole integration suite. Absent allowlist means unrestricted, not
"nothing allowed" — narrowing every existing application to `query` on first deployment would
break clients with an error that explains nothing — and the seeder names what is left
unrestricted. A corrupt stored value is read the same way, since a restriction nobody can
parse must not become a denial of service against the client it protects.

Measured, with a control run: OpenIddict 7.5.0 answers a rejected authorization *request* with
a direct 400, not a redirect, so no code and no error reach the client through any mode —
stricter than the requirement, and not this code's doing. An earlier draft rewrote
`context.Request.ResponseMode` onto a permitted mode first, with a comment explaining why that
was load-bearing; the control run showed it changed nothing and it was removed. If a future
OpenIddict starts redirecting validation errors the channel would come from the attacker-chosen
value again, which is what `ResponseModeTests.The_refusal_is_not_delivered_through_the_refused_mode`
notices.

**Omitting either field on an update narrows, never widens.** `PUT /api/admin/oidc-apps/{id}`
replaces the registration, so a call without `consentType` asks for `explicit` and one without
`responseModes` asks for `["query"]` — the same way `PkceExempt` and `AllowIntrospection`
already behave. That is why the Blazor admin UI sends both on every save, populated from the
application's current values: editing a display name must not quietly make the admin UI start
prompting.

**The user can see what they consented to, narrow it, and take it back — at
`/Account/Apps`.** Consent was being *stored* and never shown: a permanent authorization per
explicit client, with no page listing it and no way to withdraw one without "sign out
everywhere", which ends every session and every application at once (ASVS 5.0 10.7.3, 10.4.9).
`ConnectedAppsController` serves a Razor page behind the Identity cookie, under `/Account` so
it inherits the no-JavaScript CSP that prefix already carries. It is deliberately **not** an
API: a `/api/account/consents` endpoint under `ApiAccess` would let any application holding an
`api` token enumerate and revoke the user's *other* applications. The consent page links to it
in its small print and the Blazor profile links to it with `target="_top"` — Blazor intercepts
same-origin anchors and this route has no entry in its router, so without that attribute the
link lands on "nothing at this address".

The listing is permanent authorizations **plus ad-hoc ones that still hold a valid refresh
token**, and the second half is the point of 10.4.9. A `systematic` or first-party client
stores no permanent authorization — it asks every time by design — so a page built from
permanent grants alone shows nothing while that client sits on a 30-day refresh token. Two
things were measured here. A stored token entry's `Type` is the full token-type URN, so the
check is `TokenTypeIdentifiers.RefreshToken`; `TokenTypeHints.RefreshToken` is the wire value
`refresh_token`, it is the constant that comes to hand first, and comparing against it matched
nothing — every row silently reported no offline access, which is to say the page omitted the
one fact it exists to show. And expiry is checked here rather than left to redemption, because
the page is read long after the fact and a row offering to revoke access that lapsed last week
is a row that teaches the user the page is wrong.

Note which row `blazor-client` gets, because it is not the one its consent type suggests:
`ConsentService.GrantAsync` stores a permanent authorization for `explicit` **and** `implicit`
clients, but `ConnectController` only calls it on the prompt path — an `implicit` client is
never prompted, so nothing of ours is stored and OpenIddict's own ad-hoc authorization is what
the row is built from. Measured on staging: the admin UI's row carries no per-scope form and
says so. That is correct rather than a gap (there is no stored grant to rewrite), but it means
the page's permanent and ad-hoc halves are not the same thing as `explicit` and `systematic`.

**The client id in the form is a filter over the signed-in user's own grants, never a key.**
`POST /Account/Apps/Revoke` carries nothing but `client_id` and the antiforgery token. An
authorization id or a subject from the form would be a direct object reference — the user
would be naming a row rather than naming their own application — so neither is accepted, and
an unknown client or one this user never authorized is answered **identically** to a
successful revoke and changes nothing, since any other answer makes the page a probe for which
client identifiers are registered. A control run with the sweep re-pointed at
`FindByApplicationIdAsync` fails exactly one test, which is the one that says so. One audit
line per attempt, with counts and identifiers and no token values.

Revocation reuses `TokenRevocation`'s order — authorizations first, then tokens — as a second
copy rather than a call, because that class lives in the API project and the dependency only
runs the other way; the ordering is the part that must not drift. Measured with a control run:
short-circuiting the token sweep leaves every test passing, because OpenIddict validates the
authorization a refresh token hangs off when the token is redeemed, so withdrawing the
authorization has already refused it. The sweep stays because the authorization-first ordering
is only a guarantee if the thing it guards is actually done.

**"Modify" is implemented, not deferred to revoke-and-consent-again.** Unticking an optional
scope stores a *new* permanent authorization with the remaining scopes and then revokes the old
ones and their tokens. Revoking the tokens is what makes it a narrowing rather than a label
change: a refresh token minted under the wider grant would otherwise go on being exchanged for
access tokens carrying the scope the user just removed. The submitted list is intersected with
what was actually granted, so a hand-edited form naming a scope the user never consented to
adds nothing — another control run, another single failing test. `openid` is kept whatever the
form says, since dropping it alone is "revoke" spelled confusingly, and a narrowing that leaves
nothing is performed as a revocation rather than stored as an authorization granting nothing.
An ad-hoc grant has nothing stored to rewrite, so its row offers no per-scope form and says why
instead of showing a control that would do nothing.

The page says what revocation does *not* do: an access token already issued is a signed JWT
validated against the key with no storage lookup, so it keeps working until it expires. The
figure quoted is read from the built `OpenIddictServerOptions`, not from configuration — same
reason `Program.cs` logs the lifetimes in force rather than the ones that were set.

`ScopeDescriptions` is reached through `IScopeNarrator` now, shared by the consent page and
this one. Two copies of that lookup would be two wordings, and a user comparing "Stay signed in
when you are not here" against `offline_access` has no way to tell whether they are the same
thing.

**`OAuthClient.RequireConsent` is gone rather than mapped onto any of this.** It looked like
the obvious single source of truth and was never read by anything: the whole
`OAuthClientRegistration` registry is written by `/api/admin/clients` and never reaches
OpenIddict, so a consent flag there could not have made the authorization endpoint ask anybody
anything. Mapping it would have implied a control that cannot work. Removed end to end, with a
`DropColumn` migration in both provider projects — the scaffolded "may result in the loss of
data" warning is true of the column and false of anything that depended on it.

**Administering the server needs both the `Admin` role and the `admin` scope.** Neither alone: the role without the scope lets any token an administrator holds administer, the scope without the role lets a machine client administer with no human involved.

**Creating a tenancy requires offline signatures.** Mutating tenant endpoints demand an interactive human administrator plus a quorum of detached ECDSA signatures from keys held off the server. It fails closed when no keys are configured. See `docs/TENANT-PROVISIONING.md`.

**Those signatures are on a curve allowlist, not a key size, and the digest follows the curve.**
`ProvisioningSignature.Verify` accepted any 256-bit key (`KeySize != 256`) and therefore
refused P-384 while admitting `secp256k1` and the 256-bit Brainpool curves — a size check
standing in for a curve check, which stops working the moment a second curve is allowed and
"256 bits" becomes the suspect property rather than the required one. It now matches curve
**OIDs** (`Oid.Value`, because the friendly name is not stable across runtimes: .NET 10 here
reports `ECDSA_P256` where others report `nistP256`), and pairs P-256 with SHA-256 and P-384
with SHA-384. That pairing is load-bearing: a P-384 key signing SHA-256 is a 192-bit key doing
128-bit work, which is a migration that reports success without delivering anything.

Both curves are accepted at once because the keys are held offline by separate humans, so the
rollover is key-by-key and the mixed state is the normal one — `tools/provision-keygen.sh`
generates P-384, `provision-sign.sh` reads the curve out of the key file and picks the digest
so a holder never chooses, and there are tests for a mixed quorum at both the authorizer and
the HTTP layer. The **body** digest inside the canonical payload stays SHA-256 regardless,
and has to: every signer on one request signs a byte-identical string, so it cannot depend on
whose key is signing. Moving it means bumping `PIXSMITH-TENANT-PROVISION-v1`.

`Program.cs` logs each enrolled key's curve at startup and warns about any that is unusable.
That line exists because every failure mode of this control is silent: a key that is
unparseable or on a refused curve never counts toward the quorum, and since provisioning fails
closed the symptom is a refusal worded identically to a forged signature — which sends the
reader to the signing script instead of to the enrolled key.

**The staging proxy's hybrid key exchange is asserted, not assumed.** `PROXY_PQ_GROUP` in
`staging/start.sh` requires the proxy to negotiate `X25519MLKEM768` over TLS 1.3. nothing in
`nginx.conf` configures it — OpenSSL 3.5.9 puts that group first in its default list, so the
nginx 1.30.8 upgrade brought post-quantum key agreement along for free, and a property
acquired by accident of a default is one that disappears without a word. It is worth holding
because the threat is retrospective: a classical-only handshake cannot be repaired later the
way a weak cipher can, since the traffic is already captured. The check reads
`openssl list -tls-groups` first (an older local client fails inside `SSL_CONF_cmd` without
sending a byte, which would otherwise look like a server refusal) and asserts the *negotiated*
group rather than a successful connection, since offering one group and falling back to a
classical one still connects. Setting `PROXY_PQ_GROUP=` empty skips it, which is what an
advisory forcing the proxy onto a pre-3.5 OpenSSL would need.

Note what this does **not** cover: TLS 1.2 has no hybrid option at all, so the `ssl_ciphers`
suites there are classical ECDHE whatever this check says. That is an argument for TLS 1.3
only, at the cost of old clients — not yet taken.

### OIDC endpoints

All protocol endpoints live under `ConnectController`:

| Endpoint | Purpose |
|---|---|
| `GET /connect/authorize` | Authorization request; redirects to login if unauthenticated |
| `POST /connect/token` | Token exchange (code → access/ID/refresh tokens) |
| `GET /connect/userinfo` | User info (requires valid token) |
| `GET /connect/logout` | Logout |
| `POST /connect/introspect` | Token introspection |
| `POST /connect/revoke` | Token revocation |
| `GET /.well-known/openid-configuration` | Discovery document |
| `GET /.well-known/jwks` | Public key set |

### Secrets

Google and Microsoft OAuth credentials are kept in `dotnet user-secrets` (UserSecretsId: `authserver-api-secrets`), not in `appsettings.json`.

The M2M client secret is **not** in `appsettings.json` either — a secret committed to the repository is a known secret. Supply it per environment and startup fails without it: `dotnet user-secrets set "OpenIddict:M2MClient:ClientSecret" "$(openssl rand -base64 32)"` locally, `M2M_CLIENT_SECRET` in `.env` for the debug stack, generated into `staging/secrets/` by `staging/start.sh`.
