# Staging stack

A production-shaped copy of the auth server on your machine. Use it to see what production
does: pen tests, checking a release build, anything the debug stack can't tell you because
Development deliberately relaxes it.

```bash
./staging/start.sh          # build, start, and verify
./staging/stop.sh           # remove the server and proxy (Postgres keeps running)
./staging/stop.sh --purge   # delete all staging data and secrets
./staging/provision.sh create '{"name":"Acme Corp"}'   # signed tenant provisioning
```

In VS Code: **Tasks: Run Task** → `staging: start stack` / `staging: stop stack`.

## How it differs from the debug stack

| | Debug (`debug/start.sh`) | Staging (`staging/start.sh`) |
|---|---|---|
| Image | `debug` target: SDK, vsdbg, Debug build | `runtime` target: Release, no SDK, no debugger |
| Environment | `Development` | `Staging` |
| URL | `http://localhost:8080` | `https://localhost:8443` through an nginx TLS proxy |
| HTTPS requirement | off | **on** |
| Token certificates | OpenIddict dev certificates | real PKCS#12 certificates, stable across restarts |
| Forwarded headers | trusted from anyone | trusted only from the proxy's fixed IP |
| HSTS, Swagger | no HSTS, Swagger on | HSTS on, Swagger off |
| Postgres | `pixsmith-postgres`, on the host at `:5432` | `pixsmith-staging-postgres`, not reachable from the host |
| Secrets | `.env` | generated into `staging/secrets/` (gitignored) |

The two stacks are fully separate (networks, databases, volumes, keys), so both can run at
once.

`start.sh` only reports ready after checking these:
- the issuer is `https://`
- plain HTTP sent straight to the app with a faked `X-Forwarded-Proto: https` is refused
- the environment is Staging
- the image has no SDK or debugger
- Swagger is not served
- the proxy's `Server` header carries no version (`server_tokens off;` in [nginx.conf](nginx.conf))
- the proxy's nginx is at or above the `PROXY_MIN_VERSION` floor in [start.sh](start.sh)
- TLS 1.2 negotiates `ECDHE-RSA-AES128-GCM-SHA256` and refuses the static-RSA and CBC/SHA-1
  suites nginx's default list would have allowed (`ssl_ciphers` in [nginx.conf](nginx.conf))
- a NUL byte in the query string is refused with 400, not 500 — checked here because the integration suite runs on SQLite, which does not raise the Postgres error the finding was about

## Using it

- **Browser:** the TLS certificate is self-signed, so expect one warning.
- **curl:** pass `--cacert staging/secrets/tls.crt`.
- **Admin account:** `admin@pixsmith.local`, with the password in `staging/secrets/admin-password`.
- **Pen tests:** target `https://localhost:8443/`. The test fixtures (a test company, the
  `pentest-*` clients and users, and the temporary `oidf-conformance` client) live in the
  pen-testing repository: `PixSmith.PenTesting/tools/staging/seed-fixtures.py`, which writes
  its credentials there too. It expects this repo next to it, or at `PIXSMITH_AUTH_REPO`.
- **OIDF conformance suite:** its OIDC certification plans send no `code_challenge`. Every
  other client requires PKCE, so the suite runs against a temporary exempt client, which
  this server only allows when started with `STAGING_ALLOW_PKCE_EXEMPT=true ./staging/start.sh`.
  Create and delete that client with the fixtures script's `oidf-client create|delete`, then
  restart without the variable. The exempt client may leave PKCE out, but `plain` is still
  refused. If you forget the delete, restarting without the variable puts PKCE back on it anyway.
- **Mail:** every message the server sends is readable at <http://127.0.0.1:8025>. Several
  flows now say nothing on screen and only tell the user by email, so this is where you
  check them. See [Reading the mail](#reading-the-mail).
- **`http://localhost:8090`** goes straight to the app, skipping the proxy. It exists only so
  you can confirm the app refuses protocol requests there. A real deployment must not expose
  this port.

## Limits

- **HSTS** never appears on `localhost`. ASP.NET Core leaves localhost out on purpose, so a
  browser doesn't get pinned to HTTPS for every local port. Seeing it needs a real hostname.
- **Self-signed TLS** is fine for staging but not for production, where you need a real
  certificate.
- **Email** is captured, not delivered. Mailpit accepts everything and keeps it to itself,
  so nothing reaches a real inbox and nothing exercises a real provider's rejections,
  rate limits or spam filtering. See [Reading the mail](#reading-the-mail).

## Rate limits during a pen test

The credential endpoints (`/connect/token`, the login form, registration, password reset) are
capped at 20 requests per 60 seconds **per client IP per endpoint**. Staging runs the same
limits as production so the stack stays representative, which means a brute-force or
credential-stuffing run will start getting `429` with a `Retry-After` — that is the control
working.

If you are testing something else and the limiter is in the way, raise or remove it:

```bash
RATE_LIMIT_PERMITS=100000 ./staging/start.sh     # effectively off, middleware still in path
RATE_LIMITING_ENABLED=false ./staging/start.sh   # middleware bypassed entirely
```

Buckets are per endpoint, so exhausting the token endpoint does not throttle password resets
from the same address. Partitioning is by client IP, which is only meaningful because the
server refuses to believe `X-Forwarded-For` from anyone but the configured proxy — the stack
asserts that at startup.

## Refresh-token lifetimes during a pen test

A chain of refresh tokens dies 30 days after the original grant however often it is refreshed,
and any one token dies after 14 days unused. Staging runs those production values, which makes
the absolute cap true but unobservable: nothing is going to wait a month to see it.

Both are overridable, and `start.sh` warns on the way out when they are not production values:

```bash
# Reach the cap in two minutes. Refreshes succeed, then answer invalid_grant.
STAGING_REFRESH_ABSOLUTE_SECONDS=120 ./staging/start.sh

# No idle timeout: every refresh token is pinned to the original grant's deadline, so exp is
# identical before and after a refresh. The cheapest way to show the cap exists at all.
STAGING_REFRESH_SLIDING_SECONDS=0 ./staging/start.sh

./staging/start.sh                 # production values again
```

Two things to know:

- **Re-authenticate after changing them.** The deadline is stamped into the refresh token at
  the grant, so a token issued under the old setting keeps the old deadline. Restarting the
  stack does not move it — getting a fresh one does.
- **`STAGING_REFRESH_ABSOLUTE_SECONDS=0` is refused.** The server reads a non-positive cap as
  "unset" and falls back to 30 days, so accepting 0 here would hand you a month-long cap when
  you asked for none. Use a large number if that is what you want.

Confirmed on this stack with a two-minute cap: refreshes at 0, 20, 40, 60, 80 and 100 seconds
all returned 200, and the one at 120 seconds returned `400 invalid_grant`.

## Access-token and authorization-code lifetimes

An access token lasts **1 hour** and an authorization code **5 minutes** — OpenIddict's own
defaults, which nothing configures in production. Both are too long to wait out inside a run,
so staging can shorten them:

```bash
# A token that dies in half a minute, and a code too old to redeem after 15 seconds.
STAGING_ACCESS_TOKEN_SECONDS=30 STAGING_AUTH_CODE_SECONDS=15 ./staging/start.sh

./staging/start.sh                 # OpenIddict's defaults again
```

`start.sh` warns on the way out while either is set, and the startup log reports the lifetimes
in force as a warning rather than an information line for the same reason:

```
podman logs pixsmith-staging-auth 2>/dev/null | grep 'Token lifetimes'
```

Four things to know:

- **The range is 10–150 seconds**, narrower than what the server accepts. Below 10s a lifetime
  starts expiring inside the request that uses it, which reads as a broken flow rather than as
  expiry. The ceiling is because this is the knob for watching something expire; the server
  refuses a long value outright (24 hours for an access token, 10 minutes for a code per
  RFC 6749 §4.1.2), since lengthening these is a change of security posture and not a test
  convenience. Zero, negative and non-numeric fail startup in both the script and the server.
- **`expires_in` is checked after the restart.** `start.sh` asks for a client-credentials token
  and asserts the response's `expires_in` matches what was requested. The failure this catches
  is the quiet one: the variable set, the container not recreated, every token still living an
  hour. There is no equivalent probe for the code lifetime — redeeming a code means driving the
  login page — so that one is only reported in the warning.
- **An access token already issued keeps the lifetime it was stamped with.** It is a signed JWT
  validated against the published key with no storage lookup, so nothing can shorten one after
  the fact; restart and get a new token.
- **Nothing here is long enough for ordinary use.** With these set, expect a token or a code to
  expire mid-flow — that is the point. Restart without them before testing anything else.

## Password-reset link lifetime

A reset link lasts **30 minutes** (`Identity:PasswordResetTokenSeconds`, in seconds), not the
one day Identity defaults to when nothing configures it. A reset link is a bearer credential
delivered by email, so it goes on existing in mailboxes, mail archives, forwarded threads and
whatever browser opened it (ASVS 5.0 6.4.1). The figure is quoted in the email, so changing it
changes what the user is told.

It is deliberately a separate token provider from the one email confirmation uses, so
shortening reset does not shorten confirmation — somebody can fairly confirm an address the
next morning.

Staging runs the production lifetime unless you override it:

```bash
STAGING_RESET_TOKEN_SECONDS=60 ./staging/start.sh   # a link that dies in a minute
./staging/start.sh                                  # back to 30 minutes
```

`start.sh` warns on the way out while the override is in force. Three things to know:

- **Zero, negative and over 24 hours are refused**, by the script and by the server, which will
  not start on a bad value. A reset lifetime measured in days is almost always a units mistake,
  and accepting one is silent — nothing looks wrong until a leaked link still works next week.
- **Expiry and invalidation are separate.** The lifetime is one way a link dies; the other is
  the security stamp, which rotates on any password change and is what makes a link single-use.
  Shortening the lifetime does not affect that, and neither does lengthening it.
- **Outstanding links from before this change do not work.** They were sealed under the shared
  provider's data-protection purpose, and this one has its own
  (`PasswordResetDataProtectorTokenProvider`) precisely so tokens cannot be carried between
  providers. They answer like any other dead link; ask for a new one.

Confirmed on this stack with `STAGING_RESET_TOKEN_SECONDS=60`: the link worked immediately and
returned `Invalid or expired reset request.` after 70 seconds.

## Token signing key

The signing and encryption certificates are **RSA 3072**, generated into `staging/secrets/` by
`start.sh`. The signing key is what every integrated application trusts: its public half is
published at `/.well-known/jwks`, and anything able to forge a signature against it can mint a
token for any user with any claim, for as long as the key lives — and these are `-days 825`.
2048 is the floor recommendations have been moving off, not a margin.

**Raising the size does not re-key an existing stack.** `start.sh` creates a certificate only
when the file is missing, so a stack built before the change keeps signing with its old key and
looks no different from outside. Delete the files to re-key:

```bash
rm -f staging/secrets/signing.pfx staging/secrets/encryption.pfx
./staging/start.sh
```

The server says which key it is using on startup, which is how you tell the two apart:

```
Token signing key: RS256, 3072 bits (kid 5B8734F7...).
```

Re-keying invalidates every token and session issued before it, including any pen-test fixture
holding one — fine here, and **not** a model for production, where applications select a key by
`kid` and need the old and new published side by side for a rollover. The server cannot do that
yet; see [../INTEGRATION.md](../INTEGRATION.md).

## Rehearsing a signing-key rollover

Replacing the signing key in production is the change most likely to break integrated
applications, so it is worth doing once here first.

```bash
STAGING_SIGNING_ROLLOVER=1 ./staging/start.sh           # rotate now: the new key signs at once
STAGING_SIGNING_ROLLOVER=prepublish ./staging/start.sh  # new certificate dated one day ahead
./staging/start.sh                                      # undo: stop publishing the retiring key
```

Either variant moves the existing `signing.pfx` aside to `signing-previous.pfx`, generates a
fresh 3072-bit `signing.pfx`, and mounts the old file as
`OpenIddict:Certificates:SigningRetiring`, so both keys appear in the JWKS and tokens signed by
the outgoing key keep validating.

It rotates **once**. A second run with the variable still set says "rollover already done" and
only keeps publishing the retiring key — otherwise it would retire the key it just promoted and
discard the original, which is the one habit a rehearsal must not teach.

To undo, run without the variable. `signing-previous.pfx` stays on disk and simply stops being
mounted, so the retiring key leaves the JWKS and the file is still there if you are not
finished. To rehearse again from scratch, delete it first — while it exists, the variable only
re-publishes it and no rotation happens.

**What `prepublish` shows.** The new certificate's `NotBefore` is one day ahead, so it is
published but does not sign; the previous key goes on signing until the stack is restarted
after that date. That is the gentle rollover of
[../INTEGRATION.md](../INTEGRATION.md#the-gentler-rollover-publish-the-new-key-before-it-signs),
and the restart is a real step rather than a formality: OpenIddict settles the key order once at
startup and never revisits it, so a key becoming valid while the process runs changes nothing.

**Both dates are set explicitly, not with `-days`.** `-days` is not relative to
`-not_before`: it counts from the moment the certificate is created, so a start date a day
ahead with `-days 825` would quietly yield 824 days of validity from that date. The script
passes `-not_before` and `-not_after`, so the window is what it says.

Confirmed on this stack. Immediate rotation — both keys published, the new one signing. And
pre-published, where the new key is published but silent, and the startup log says so:

```
Token signing key [signs]: RS256, 3072 bits, kid E3B50259..., expires 2029-03-05.
Token signing key [published, not valid until 2026-12-02]: RS256, 3072 bits, kid 74E09BDE..., expires 2029-03-06.

JWKS:              E3B50259... (valid), 74E09BDE... (not valid until tomorrow)
token signed with: E3B50259...        ← still the previous key
```

Note the new key expires a day *later*, which is what lets it take over at the restart. After a
plain run, one key in the JWKS with the file kept on disk.

Reading the log needs `2>/dev/null`: Npgsql writes a harmless `libgssapi_krb5.so.2` probe
failure to the container's stderr at startup, since the runtime image carries no Kerberos
libraries and none are needed for `scram-sha-256`.

Note `./staging/stop.sh --purge` deletes the secrets directory, rehearsal files included.

## Keeping the images patched

Four images make up this stack. Two are pinned to an exact version, two float on a maintained
branch, and the difference is deliberate:

| Image | Pin | Why |
|---|---|---|
| nginx | `1.30.8-alpine`, exact | its minor branches get abandoned; see below |
| Mailpit | `v1.34.1`, exact | upstream publishes no floating minor tag |
| `postgres:19-alpine` | floating `19` | the 19 branch is maintained; 19.x is the patch stream |
| `dotnet/aspnet:11.0`, `dotnet/sdk:11.0` | floating `11.0` | .NET 11 is STS, supported to November 2028 |

**A floating tag only delivers a fix when something pulls it**, and a build reuses whatever base
layer is already on the machine, with no expiry and no notice. So `start.sh` refreshes the bases
before building — the list is read out of the `FROM` lines in the Dockerfiles, so adding one
needs no change here. A failed pull warns and carries on, since being offline is not a reason to
refuse to start:

```bash
STAGING_PULL_BASE=false ./staging/start.sh   # skip it: offline, or pin to exactly what is local
```

**Postgres and Mailpit are left running when they are already up**, so a bumped pin or a
refreshed base reaches neither until the container is replaced. The script warns rather than
doing it for you: the database has a volume somebody may be mid-test against, and Mailpit holds
captured mail inside the container with no volume, so an automatic recreate would silently bin
the messages a flow was being checked through. The warning names the command to apply it.

### Why nginx is pinned exactly

`PROXY_IMAGE` pins an **exact** patch release on the stable branch, and `PROXY_MIN_VERSION`
records the floor `start.sh` checks against the running binary. Both move together when an
advisory lands.

It is an exact pin rather than `nginx:1.30-alpine` because of how the previous pin failed. It
read `nginx:1.27-alpine`, which went on resolving and went on looking current after the 1.27
branch was abandoned — nginx issued no fixed 1.27.x for any 2026 advisory, so the tag quietly
served 1.27.5 while the affected ranges of 32 of that year's 37 CVEs grew around it, two of
them HTTP/2 remote-code-execution bugs against a listener this stack has `http2 on`. A floating
minor tag tracks fixes only while its branch lives, and nothing about it changes when that
stops. An exact pin cannot drift, and the floor check means loosening it onto a dead branch
fails the start rather than passing quietly.

The version is checked by asking the binary, not by reading the `Server` header — the header
carries no version, which is the point of `server_tokens off;`:

```bash
podman exec pixsmith-staging-proxy nginx -v
```

Compare against <https://nginx.org/en/security_advisories.html>, which lists the affected and
fixed ranges per CVE. Mainline (`1.31.x`) carries the same fixes if you would rather track it;
`start.sh` only enforces a floor, so a newer image passes.

## Reading the mail

Mailpit runs beside the stack as an SMTP sink: it accepts anything, delivers nothing, and shows
you what it got. The staging server's SMTP settings point at it (`mailpit:1025`, no TLS, no
credentials) — set by `start.sh`, not by `appsettings.json`, so no deployment can inherit them.

```bash
open http://127.0.0.1:8025                                   # web view
curl -s http://127.0.0.1:8025/api/v1/messages | jq '.messages[0]'
curl -s http://127.0.0.1:8025/api/v1/message/latest | jq -r '.HTML'
curl -s -X DELETE http://127.0.0.1:8025/api/v1/messages      # clear the box
```

This matters more than it used to. These flows deliberately tell the user nothing on screen,
because the screen is visible to whoever is probing it — the mail is the whole message:

| Flow | What arrives |
|---|---|
| Registration | the confirmation link (the only way to activate an account) |
| Registering an address that is already taken | a notice to the real owner |
| Repeated failed sign-ins | "your account is temporarily locked", with the unlock time |
| Signing in correctly to an unconfirmed address | a fresh confirmation link |
| Password reset | the reset link |

The confirmation and reset links point at the Blazor UI (`/confirm-email`, `/reset-password`),
which then calls the API. To follow one without a browser, take its query string and call the
API directly: `GET /api/account/confirm-email?email=…&token=…`.

**Port 1025 is not published.** Mail reaches Mailpit over the container network only. An
unauthenticated SMTP sink listening on the host is an open relay for anything else running
there, and the auth server is the only thing that needs to send. The API and web view are bound
to `127.0.0.1`, not `0.0.0.0`, for the same reason.

**Messages live only inside the container** — in a temporary database under `/tmp` there, with
no volume mounted — so they go when the container does. `./staging/stop.sh` leaves Mailpit
running precisely so restarting the app does not throw away what it just sent; `--all` and
`--purge` stop it, and the mail goes with it.

**Mail queued while nothing was listening is not lost, but it is not prompt either.** The
outbox retries up to `Email:Outbox:MaxAttempts` (5) with an exponential backoff of `2^attempts`
**minutes**, capped at 30 — so a message that has already failed three times waits another
eight, however quickly Mailpit appears. Anything that reached the attempt limit is `Failed` and
will not be retried at all. Both are worth knowing before concluding that mail is broken:

```bash
podman exec -e PGPASSWORD="$(cat staging/secrets/db-app-password)" pixsmith-staging-postgres \
  psql -U pixsmith_app -d pixsmith_auth \
  -c 'SELECT "Status", count(*) FROM "EmailOutboxMessages" GROUP BY 1;'
```

To stop waiting and flush everything still pending now:

```bash
podman exec -e PGPASSWORD="$(cat staging/secrets/db-app-password)" pixsmith-staging-postgres \
  psql -U pixsmith_app -d pixsmith_auth \
  -c "UPDATE \"EmailOutboxMessages\" SET \"NextAttemptAt\" = now() WHERE \"Status\" = 'Pending';"
```

Two overrides: `STAGING_MAILPIT=false` leaves Mailpit out entirely (the server then keeps
whatever `appsettings.json` configures, rather than being pointed at a host that is not there),
and `STAGING_MAILPIT_PORT` moves the web view off 8025.

## Container engine

These scripts use **podman** by default. `CONTAINER_ENGINE=docker ./staging/start.sh` switches
back; use the same engine for `stop.sh`, since the two keep separate containers, images and
networks and the wrong one silently finds nothing to stop.

Three podman-specific details are handled in the scripts, and are worth knowing if you edit them:

- **Images are built with `--format docker`.** Podman's default OCI format silently discards
  `HEALTHCHECK`, and the Postgres readiness wait depends on it — without the flag the stack hangs
  at "waiting for health" and then fails.
- **Remote images are fully qualified** (`docker.io/library/nginx:...`). Podman searches
  `registry.fedoraproject.org` and `registry.access.redhat.com` before `docker.io` and prompts
  when a short name is ambiguous, which would hang a non-interactive run.
- **Locally built images carry a `localhost/` prefix**, which is where podman stores them, so
  `image inspect` and `run` agree about what exists.

Rootless podman is fine: the proxy's static IP on the custom network works under netavark, and
every published port is above 1024.
