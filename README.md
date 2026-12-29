# PixSmith Authorization Server

An OAuth 2.0 / OIDC authorization server built with **.NET 11**, **OpenIddict**, **ASP.NET Identity**, and a **Blazor WASM** admin UI. The Blazor client is hosted by the API — a single process, single port.

[![CI](https://github.com/JothibPixSmith/PixSmith.Authorization/actions/workflows/ci.yml/badge.svg)](https://github.com/JothibPixSmith/PixSmith.Authorization/actions/workflows/ci.yml)
· [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) — please report vulnerabilities privately, not as issues · [MIT licence](LICENSE)

---

## Prerequisites

- [.NET 11 SDK](https://dotnet.microsoft.com/download)
- Docker, if you want the containerised setup (Option A below)

---

## First-Time Setup

Two paths. Pick the one matching how you intend to run it.

### Option A — Containers (recommended)

Postgres and the auth server both in Docker. Everything is configured from a single `.env`.

```bash
cp docker/.env.example .env     # then edit the passwords
./debug/start.sh                # or: podman compose up --build
```

`.env` is gitignored. See [docker/README.md](docker/README.md) for the details and
[debug/README.md](debug/README.md) for attaching a debugger.

### Option B — Local, no containers

Non-sensitive settings go in `appsettings.Development.json`; secrets go in `dotnet user-secrets`,
which stores them outside the repository so they cannot be committed by accident.

```bash
cd src/AuthServer/AuthServer.API

# Generated once — this is the client secret machine-to-machine callers present.
dotnet user-secrets set "OpenIddict:M2MClient:ClientSecret" "$(openssl rand -base64 32)"

# The initial admin account, created on first startup (see below).
dotnet user-secrets set "AdminSeed:Email"    "admin@yourcompany.com"
dotnet user-secrets set "AdminSeed:Username" "admin"
dotnet user-secrets set "AdminSeed:Password" "Replace@Me1!"

# Optional — external identity providers.
dotnet user-secrets set "Authentication:Google:ClientId"        "..."
dotnet user-secrets set "Authentication:Google:ClientSecret"    "..."
dotnet user-secrets set "Authentication:Microsoft:ClientId"     "..."
dotnet user-secrets set "Authentication:Microsoft:ClientSecret" "..."

dotnet user-secrets list        # confirm what is set
```

The admin password must satisfy the Identity policy — 12+ characters, and not one of the 19,179
passwords known from credential breaches. There is no requirement for a digit, an uppercase
letter or a symbol: those rules refused long passphrases while accepting `Password1!`, so the
breached-password list does that job instead (`Identity:Password:*`). A password that does not
satisfy the policy is not a silent failure: startup throws with an explicit message naming it,
because an instance seeded with an unusable admin would otherwise have no way to log in.

Defaults for everything else live in `appsettings.json` and work as-is for local development
(SQLite at `auth.db`). To point at Postgres instead, override two settings in
`appsettings.Development.json`:

```json
{
  "Database": { "Provider": "Postgres" },
  "ConnectionStrings": {
    "DefaultConnection": "Host=localhost;Port=5432;Database=pixsmith_auth;Username=pixsmith_app;Password=..."
  }
}
```

### Start it

```bash
dotnet run --project src/AuthServer/AuthServer.API
```

On first startup the application:

1. Applies EF Core migrations (creates the database if it does not exist)
2. Seeds the "Admin" and "User" Identity roles
3. Seeds the two default OpenIddict clients (`blazor-client`, `m2m-client`)
4. Creates the initial admin user from the `AdminSeed:*` values — **only when no users exist at
   all**, so these settings can never be used to mint extra accounts on a live system
5. Serves the Blazor WASM admin UI at the same origin

Open the URL printed in the terminal (default `https://localhost:7100`) and sign in.

> Change the admin password after the first login. Once the user exists the seeder is a no-op, so
> the `AdminSeed:*` values are safe to remove.

### Provisioning keys

Creating a tenancy additionally requires a quorum of offline operator signatures, and the server
**refuses to provision until they are configured** — this is deliberate, not a misconfiguration.
Generate the keypairs with `tools/provision-keygen.sh` and enrol the public halves; the full
procedure is in [docs/TENANT-PROVISIONING.md](docs/TENANT-PROVISIONING.md).

### Catching outgoing email in development

Registration confirmation and password-reset emails are sent via SMTP, queued through an outbox and dispatched by a background service (`EmailOutboxDispatcher`) so a slow/unreachable mail server never blocks a request. `appsettings.json` defaults `Email:Smtp` to [Mailpit](https://mailpit.axllent.org/) (`localhost:1025`, no auth) so this works out of the box in dev:

```powershell
podman run -d --name mailpit -p 1025:1025 -p 8025:8025 axllent/mailpit
```

View sent mail at `http://localhost:8025`. For production, override `Email:Smtp:Host/Port/Username/Password` via environment variables or `dotnet user-secrets` — same pattern as the Google/Microsoft OAuth credentials, not `appsettings.json`.

Both stacks run Mailpit for you and point the server's SMTP settings at it, so the `podman run`
above is only needed for a bare `dotnet run` with no stack at all:

| Stack | Web view | SMTP from the host |
|---|---|---|
| `./debug/start.sh` | <http://127.0.0.1:8026> | `127.0.0.1:1025` — so a host-run server works too |
| `./staging/start.sh` | <http://127.0.0.1:8025> | not published; mail stays inside the network |

Several flows now tell the user nothing on screen and only send an email, so that is where to
read them — see [debug/README.md](debug/README.md#reading-the-mail) and
[staging/README.md](staging/README.md#reading-the-mail).

---

## Running in containers

The project includes a `Dockerfile` (multi-stage, Linux) and a `docker-compose.yml`. The
commands below use podman, as both stacks do; `docker` works the same way. Note that
`podman compose` needs a compose provider installed — `podman-compose`, or Docker's own
`docker-compose` binary, which podman will drive.

```powershell
# Build and start
podman compose up --build

# Or pull and start a pre-built image
podman compose up
```

The container listens on port **8080** (HTTP). For HTTPS in development, Visual Studio's Docker profile mounts the dev certificate automatically.

### Configuration for containers

Compose reads `.env` from the repository root. Start from the template:

```bash
cp docker/.env.example .env
```

| Variable | Purpose |
|---|---|
| `POSTGRES_USER` / `POSTGRES_PASSWORD` | Postgres superuser — administration only |
| `POSTGRES_DB` | Database name |
| `APP_DB_USER` / `APP_DB_PASSWORD` | Least-privilege role the auth server connects as |
| `AUTH_BASE_URI` | Public URL the OIDC client redirects to |
| `M2M_CLIENT_SECRET` | M2M client secret (rotate before production) |
| `ADMIN_SEED_EMAIL` / `_USERNAME` / `_PASSWORD` | Initial admin, seeded only on an empty database |
| `DOCKER_NETWORK_NAME` / `_EXTERNAL` | Shared network for Postgres and the auth server |
| `POSTGRES_HOST_PORT` | Host port for Postgres (bound to loopback) |

Settings not in that list are overridden with the standard ASP.NET Core double-underscore form,
e.g. `ConnectionStrings__DefaultConnection` or `Authentication__Google__ClientId`.

For a real deployment, inject secrets from your secret store rather than a file on disk.
[docker/README.md](docker/README.md) has the full details.

### Publishing the image

CI publishes the `runtime` image to Docker Hub as `docker.io/<namespace>/pixsmith-authorization`.
It pushes the exact image that passed the smoke test; it does not rebuild it.

| Trigger | Tags pushed |
|---|---|
| Push to `main` | `main`, `sha-<short>` |
| Tag `v1.2.3` | `1.2.3`, `1.2`, `latest`, `sha-<short>` |

Pull requests build and smoke-test the image but never push it. To set publishing up, once:

1. On Docker Hub, create the repository `pixsmith-authorization` under your user or organisation.
   Then create a personal access token with **Read & Write** scope under
   *Account settings → Personal access tokens*. Don't use your password.
2. On GitHub, open *Settings → Environments → `container-registry`* and add the secrets
   `DOCKERHUB_USERNAME` (your Docker Hub username) and `DOCKERHUB_TOKEN` (the token). Environment
   secrets are readable only by the publish job, and only on `main` and release tags.
3. Under *Settings → Secrets and variables → Actions → Variables*, add the repository variable
   `DOCKERHUB_NAMESPACE`: the user or organisation the image lives under. It's a variable, not a
   secret, because it's part of every tag, and a secret would be masked as `***` in the logs. It
   has to be a *repository* variable, not one on the environment. The image is named in the build
   job, which runs without the environment. If the variable is only on the environment, publishing
   fails and says why.

Until all three are set, a push to `main` warns and publishes nothing. A `v*` tag fails, so a
release can't look published when it wasn't. A release tag must also match `<Version>` in
`src/Directory.Build.props`.

---

## Configuration Files

| File | Purpose | In source control |
|---|---|---|
| `appsettings.json` | Baseline defaults (non-sensitive) | Yes |
| `appsettings.Development.json` | Local overrides (DB provider, connection string) | Yes |
| `appsettings.Production.json` | Production overrides | Yes |
| `dotnet user-secrets` | Secrets for local, non-container development | No (per-machine) |
| `.env` | Secrets and settings for the container setup | No (gitignored) |
| `docker/.env.example` | Template for `.env`, placeholders only | Yes |

---

## Admin UI

The Blazor WASM client at `/admin` (requires the **Admin** role) provides:

| Page | Route | Description |
|---|---|---|
| Dashboard | `/admin` | User counts, client stats, recent sign-ins |
| Users | `/admin/users` | Paginated list — lock, unlock, activate, deactivate, assign roles |
| Tenants | `/admin/tenants` | Create and manage tenants (name, slug, description, active state) |
| OIDC Apps | `/admin/oidc-apps` | Manage OpenIddict application registrations directly |
| OAuth Clients | `/admin/clients` | Manage the custom OAuth client registry |

---

## OIDC Endpoints

| Endpoint | URL |
|---|---|
| Authorization | `GET  /connect/authorize` |
| Token | `POST /connect/token` |
| UserInfo | `GET  /connect/userinfo` |
| End-session | `GET  /connect/logout` |
| Introspection | `POST /connect/introspect` |
| Revocation | `POST /connect/revoke` |
| JWKS | `GET  /.well-known/jwks` |
| Discovery | `GET  /.well-known/openid-configuration` |

---

## Pre-seeded Clients

| Client ID | Type | Flows | Purpose |
|---|---|---|---|
| `blazor-client` | Public | Authorization Code + PKCE, Password, Refresh Token | Blazor WASM frontend |
| `m2m-client` | Confidential | Client Credentials | Machine-to-machine API access |

To connect an application of your own — registering it, validating its tokens, and driving
permissions from the claims — see **[INTEGRATION.md](INTEGRATION.md)**.

Tenant creation is deliberately not automatable: it requires an interactive human administrator
plus a quorum of offline operator signatures. See
**[docs/TENANT-PROVISIONING.md](docs/TENANT-PROVISIONING.md)**.

Tenants are currently inert — a named record that scopes nothing.
**[docs/MULTI-TENANCY.md](docs/MULTI-TENANCY.md)** is the design (not yet built) for giving them
meaning: platform, company and application tiers over a single identity.

---

## Architecture

```
Domain  ←  Application  ←  Infrastructure  ←  API
                                           ←  DataContext  ←  Repositories  ←  Services
```

Dependencies always point inward. The Domain has no external package references.

| Project | Role |
|---|---|
| `AuthServer.Domain` | Aggregates (`ApplicationUser`, `OAuthClient`, `Tenant`), domain events, `Result<T>` |
| `AuthServer.Infrastructure` | EF Core + OpenIddict + Identity wiring, `OpenIddictSeeder` |
| `PixSmith.Authorization.DataContext` | `ApplicationDbContext`, EF records, shared DTOs |
| `PixSmith.Authorization.Repositories` | EF Core repository implementations |
| `PixSmith.Authorization.Services` | Business logic (`UserService`, `OAuthClientService`, `TenantService`, `OidcAppService`) |
| `AuthServer.API` | Controllers, `Program.cs`, `AdminUserSeeder` |
| `BlazorClient` | Blazor WASM SPA — hosted by the API at the same origin |

---

## Production Checklist

- [ ] Generate a unique M2M client secret (`OpenIddict__M2MClient__ClientSecret`) — startup refuses to run without one. **Never use `m2m-super-secret-change-in-production`**: it was the committed default in early versions, is still in this repository's git history, and must be treated as public. Rotate it on any deployment that ever ran with it
- [ ] Remove `AdminSeed__*` environment variables after first boot
- [ ] Use PostgreSQL (`Database__Provider=Postgres`) rather than the SQLite default
- [ ] Supply X.509 signing and encryption certificates (`OpenIddict:Certificates:Signing:*` / `Encryption:*`) — outside Development and Testing, startup refuses to run without them
- [ ] Mount a persistent volume for `/app/data` (database + data-protection keys)
- [ ] Point `Email:Smtp:*` and `Email:FromAddress` at a real mail relay — confirmation, reset and lockout mail are delivered only by email, and the default targets a local sink on port 1025
- [ ] Configure a reverse proxy (nginx, Traefik) and set `OpenIddict__BlazorClient__BaseUri` to the public URL
- [ ] Name that proxy as trusted (`ForwardedHeaders__KnownNetworks__0` / `TRUSTED_PROXY_NETWORK`) — the server refuses to start without it
- [ ] **Refresh base images on every build, and recreate containers to apply them.** A floating tag such as `postgres:19-alpine` or `dotnet/aspnet:11.0` delivers a fix only when something pulls it, and a build reuses whatever layer is already on the build host indefinitely; a long-lived container goes on running the image it started with however often the tag is rebuilt. Both start scripts pull the bases before building and warn when a running container is behind its pin — a deployment pipeline needs the equivalent, or the pins are decoration
- [ ] **Keep the proxy patched, and pin it to an exact patch release on a branch that is still alive.** nginx published 37 advisories in 2026; staging ran 1.27.5 and was inside the affected range for 32 of them, including two HTTP/2 remote-code-execution bugs, because the pin was the floating `nginx:1.27-alpine` and the 1.27 branch had been abandoned with no fixed release ever issued for it. A floating minor tag tracks fixes only while its branch is maintained and goes silent, not stale-looking, when that ends. Check [nginx.org/en/security_advisories.html](https://nginx.org/en/security_advisories.html) against the running build, and remember `server_tokens off;` means you must ask the binary (`nginx -v`) rather than the wire
- [ ] Restrict the proxy's **TLS 1.2 cipher suites** to Mozilla's intermediate list — copy the `ssl_ciphers` line from [staging/nginx.conf](staging/nginx.conf) verbatim. nginx's default is OpenSSL's, which still accepts static-RSA suites (`AES128-SHA` and friends): those have no forward secrecy, so one recovered server key decrypts every session anyone ever captured. TLS 1.3 ignores the directive and is already AEAD-only, so this is about 1.2 alone. `staging/start.sh` probes it both ways and the production proxy should be probed the same way: `openssl s_client -connect <host>:443 -tls1_2 -cipher AES128-SHA` must fail to negotiate
- [ ] Suppress the proxy's version banner: `server_tokens off;` on nginx (see [staging/nginx.conf](staging/nginx.conf)), or on any other proxy, whatever blanks a `Server` / `X-Powered-By` header that names a product **version** — that string maps straight onto the CVE list for that build
- [ ] Review Identity password and lockout policy in `appsettings.json`

---

## Development Commands

```powershell
# Restore and build
dotnet restore
dotnet build OAuthSolution.sln

# Run (serves API + Blazor WASM at https://localhost:7100)
dotnet run --project src/AuthServer/AuthServer.API

# Add an EF Core migration.
# Migrations live in the provider-specific projects, not in DataContext, and each
# provider needs its own — run this twice, once per provider.
dotnet ef migrations add <MigrationName> `
  --project src/PixSmith.Authorization.DataContext.Migrations.Sqlite `
  --startup-project src/AuthServer/AuthServer.API

dotnet ef migrations add <MigrationName> `
  --project src/PixSmith.Authorization.DataContext.Migrations.Postgres `
  --startup-project src/AuthServer/AuthServer.API

# Apply migrations manually (also runs automatically on startup)
dotnet ef database update `
  --project src/PixSmith.Authorization.DataContext.Migrations.Sqlite `
  --startup-project src/AuthServer/AuthServer.API

# View configured user-secrets
dotnet user-secrets list --project src/AuthServer/AuthServer.API
```
