# Debugging in containers

Brings up Postgres and the auth server as containers, then attaches the VS Code
debugger to the server process — the VS Code equivalent of Visual Studio's
`Container (Dockerfile)` launch profile.

```
debug/
├── start.sh       # network → Postgres → dev keys → debug image → server, waits until ready
├── stop.sh        # tear down (server only by default)
├── provision.sh   # signed tenant-provisioning requests using the dev keys
├── keys/          # generated on first run — gitignored, never leaves this machine
└── README.md
```

---

## Press F5

Pick **Attach to Auth Server (container)** in the Run panel. That is the whole
workflow — there is no process picker and nothing to select.

The configuration's `preLaunchTask` runs `debug/start.sh`, which does not return
until the server is answering with a valid discovery document. The debugger then
attaches to **PID 1** directly.

Pinning the PID is safe because the image uses an exec-form `ENTRYPOINT`, so
`dotnet` is PID 1 with no shell wrapper. `start.sh` asserts that before reporting
ready, and fails with an explicit message if it ever stops being true — attaching
to the wrong process presents as "breakpoints never hit", which is a miserable
thing to diagnose.

Set breakpoints anywhere in the server projects. They bind because the debug image
is published in **Debug** configuration with PDBs, and `sourceFileMap` maps the
container's `/src` build path back onto the workspace.

### Or from a terminal

```bash
./debug/start.sh                       # bring the stack up
./debug/stop.sh                        # remove the server container
./debug/stop.sh --all                  # ...and stop Postgres
./debug/stop.sh --purge                # ...and DELETE the volumes (prompts)
```

`start.sh` is idempotent. Postgres is reused if it is already running, restarted
if stopped, and created if absent. Only the server container is recreated every
run, because that is the one holding your code.

### Or with Compose

```bash
podman compose -f docker-compose.yml -f docker-compose.debug.yml up --build
```

[docker-compose.debug.yml](../docker-compose.debug.yml) is an overlay declaring
only what differs — build target, container name, environment. Everything else
comes from the base file, so the two cannot drift apart.

The overlay also carries the Mailpit service and the SMTP settings pointing at it, so this
route gets the same mail view as `start.sh` (see [Reading the mail](#reading-the-mail)). It is
in the overlay and not in `docker-compose.yml`, which is the file you would actually deploy.
Compose has no conditionals, so `MAILPIT_ENABLED` does not apply here — use
`--scale mailpit=0` to leave it out.

---

## Creating tenants locally

Tenant provisioning requires a quorum of offline signatures and **fails closed** when none
are enrolled, so without keys the debug stack cannot create a tenancy at all.

`start.sh` therefore generates three development keypairs into `debug/keys/` on first run
(threshold 2, one spare — the smallest configuration that is both safe and operable) and
enrols the public halves with the container. The directory is gitignored; the private keys
never leave your machine.

```bash
./debug/provision.sh create '{"name":"Acme Corp","description":"Test tenancy"}'
./debug/provision.sh delete <tenant-id>
./debug/provision.sh raw PUT /api/admin/tenants/<id> '{"name":"Renamed"}'
```

The helper obtains an admin token through the **device authorization grant**, signs the
canonical payload with two dev keys, and sends the request. It will print a URL and a code and
then wait: open the URL, sign in as an administrator, and approve. The password grant it used
to use has been removed, so this script never handles a password — and a provisioning step that
cannot complete without a person at a browser is the same property the signature quorum exists
to guarantee. Override the signer set to exercise the quorum:

```bash
PROVISION_SIGNERS="dev-alice"           ./debug/provision.sh create '{"name":"X"}'  # 403
PROVISION_SIGNERS="dev-alice dev-alice" ./debug/provision.sh create '{"name":"X"}'  # 403
PROVISION_SIGNERS="dev-bob dev-carol"   ./debug/provision.sh create '{"name":"X"}'  # 201
```

> **These keys are for development only.** In production the ceremony is the point: each
> operator generates their key on their own machine with `tools/provision-keygen.sh`, holds
> it offline, and signs independently. `provision.sh` holds every key at once, which is
> precisely what the real control exists to prevent — hence `debug/keys/` and nothing else.
> See [docs/TENANT-PROVISIONING.md](../docs/TENANT-PROVISIONING.md).

---

## How the debug image is built

There is **no separate debug Dockerfile.** The root [Dockerfile](../Dockerfile)
has a `debug` target that reuses the same `build` stage as production:

```bash
podman build --target debug --build-arg BUILD_CONFIGURATION=Debug .
```

`BUILD_CONFIGURATION` defaults to `Release`, so a plain `podman build .` still
produces the production image unchanged. The debug target differs in four ways,
each of them a reason it must never be deployed:

| | `runtime` (production) | `debug` |
|---|---|---|
| Base image | `aspnet:10.0` | `sdk:10.0` — ships compilers |
| Configuration | Release | Debug, with PDBs |
| Debugger | none | `vsdbg` at `/vsdbg` |
| Environment | Production | Development — Swagger, detailed errors |

---

## What start.sh checks, and why

Each step exists because skipping it produces a confusing failure later:

1. **Network** — created if missing. Postgres is attached with the alias
   `postgres`, because that is the hostname in the connection string. A container
   on the wrong network is reachable from the host but invisible to the server.
2. **Postgres health** — waits for `pg_isready`, not merely a running container.
   EF Core migrations run at startup and will fail against a database that is
   still initialising.
3. **Credentials** — connects as the application role before starting the server,
   so a password mismatch reads as a password mismatch instead of surfacing as an
   EF migration stack trace half a minute later.
4. **Provisioning keys** — generated and enrolled before the server starts, because the
   control fails closed and an unconfigured server refuses to create any tenancy.
5. **Discovery returns 200** — not just an open socket. OpenIddict answers on the
   port well before it will serve protocol requests, and a 400 there means the
   OIDC endpoints are unusable even though the process is alive.

---

## Reading the mail

`start.sh` runs Mailpit beside the stack: an SMTP sink that accepts everything the server
sends, delivers none of it, and shows you what it got at **<http://127.0.0.1:8026>**.

```bash
curl -s http://127.0.0.1:8026/api/v1/messages | jq '.messages[0]'
curl -s http://127.0.0.1:8026/api/v1/message/latest | jq -r '.HTML'
curl -s -X DELETE http://127.0.0.1:8026/api/v1/messages      # clear the box
```

This is not a convenience any more. Several flows deliberately say nothing on screen, because
the screen is visible to whoever is probing it, and the email is the whole message:

| Flow | What arrives |
|---|---|
| Registration | the confirmation link — the only way to activate an account |
| Registering an address that is already taken | a notice to the real owner |
| Repeated failed sign-ins | "your account is temporarily locked", with the unlock time |
| Signing in correctly to an unconfirmed address | a fresh confirmation link |
| Password reset | the reset link |

Those links point at the Blazor UI (`/confirm-email`, `/reset-password`), which then calls the
API. To follow one without a browser, take its query string and call the API directly:
`GET /api/account/confirm-email?email=…&token=…`.

**Why 8026 and not 8025.** The staging stack runs its own Mailpit on 8025, and the two stacks
are built to run side by side — binding the same host port twice fails whichever starts second.
`MAILPIT_HOST_PORT=8025` in `.env` if you never run staging.

**SMTP is published on `127.0.0.1:1025`**, unlike staging, which publishes none. That is the
address `appsettings.json` already points at, so mail works for a server you run on the host
with `dotnet run` or the **Auth Server (API)** launch configuration, not just the containerised
one. Both ports are bound to the loopback address and never `0.0.0.0`: an SMTP sink accepts
anything from anyone.

**Mail is not delivered promptly after an outage.** The outbox retries up to
`Email:Outbox:MaxAttempts` (5) with a backoff of `2^attempts` **minutes**, capped at 30, so a
message that has already failed a few times waits minutes however quickly Mailpit appears, and
anything that reached the limit is `Failed` for good. To flush what is still pending:

```bash
podman exec -e PGPASSWORD="$APP_DB_PASSWORD" pixsmith-postgres \
  psql -U pixsmith_app -d pixsmith_auth \
  -c "UPDATE \"EmailOutboxMessages\" SET \"NextAttemptAt\" = now() WHERE \"Status\" = 'Pending';"
```

`MAILPIT_ENABLED=false` leaves Mailpit out entirely; the server then keeps whatever
`appsettings.json` configures rather than being pointed at a host that is not there.
`./debug/stop.sh` leaves Mailpit running so an F5 cycle does not discard captured mail —
`--all` and `--purge` stop it, and the mail goes with it (it is held inside the container, with
no volume).

---

## Keeping the images patched

`start.sh` refreshes the floating base images before it builds, because a build otherwise
reuses whatever base layer is already on the machine — for as long as it is there, with no
expiry and no notice. The list comes from the `FROM` lines in the Dockerfiles, so adding one
needs no change to the script, and a failed pull warns and carries on rather than blocking an
offline run:

```bash
PULL_BASE_IMAGES=false ./debug/start.sh     # skip the registry round trip
```

`postgres:17-alpine` and `dotnet/*:10.0` float on purpose: both branches are maintained, and
the patch stream is the point. Mailpit is pinned exactly (`v1.34.1`) because upstream publishes
no floating minor tag.

Postgres and Mailpit are left running when they are already up, so an F5 cycle does not bin the
database or the captured mail — which means a bumped pin or a refreshed base does not reach
them until the container is replaced. `start.sh` warns when it sees that rather than recreating
anything, and names the command to apply it.

---

## Gotchas

**Plain HTTP.** The debug container serves HTTP on 8080. OpenIddict refuses
protocol requests over HTTP, so `DisableTransportSecurityRequirement()` is enabled
**in Development only** ([InfrastructureServiceExtensions.cs](../src/AuthServer/AuthServer.API/InfrastructureServiceExtensions.cs)).
Production keeps the requirement, and `UseForwardedHeaders` lets OpenIddict see
the original `https` scheme behind a TLS-terminating proxy.

**Postgres passwords are baked into the volume.** The init script only runs
against an empty data directory. Changing `APP_DB_PASSWORD` in `.env` after the
first run will not change the role's password — `start.sh` detects this and tells
you the `ALTER ROLE` to run.

**Rebuilds are image rebuilds.** There is no Fast-mode equivalent here: editing
code means `start.sh` rebuilds the image and recreates the container. Layer caching
keeps that to a few seconds, but it is not the sub-second edit-and-continue you get
debugging locally. For a tight inner loop, use the plain **Auth Server (API)**
launch configuration and point it at the containerised Postgres:

```
ConnectionStrings__DefaultConnection=Host=localhost;Port=5432;Database=pixsmith_auth;Username=pixsmith_app;Password=<APP_DB_PASSWORD>
Database__Provider=Postgres
```

---

## Verified

Exercised end to end on this machine, under **podman** (the whole list was re-run when the
stack moved off docker):

- `start.sh` brings the stack from nothing to ready, and is safe to re-run — cold run and
  re-run both reach the ready block
- Postgres reaches `healthy` in about 11s on a cold start. This works only because the build
  passes `--format docker`: podman's default OCI format discards `HEALTHCHECK` silently, and
  the readiness wait reads `.State.Health.Status`. The same Dockerfile built without the flag
  inspects as `healthcheck: NONE`
- both Dockerfile targets build; `--target runtime` is unaffected by the debug work
- the debug image contains `vsdbg` and 9 PDBs
- the server reaches Postgres over the network alias, applies migrations and serves
  `/.well-known/openid-configuration` (200)
- mail reaches Mailpit: the admin seed's confirmation on startup, and a registration's a
  sweep later
- `start.sh` asserts PID 1 is the app (`dotnet PixSmith.Authorization.API.dll`), vsdbg is
  present, and PDBs shipped
- **auto-attach works**: driving vsdbg over `podman exec -i` — the exact transport
  `pipeTransport` uses — a DAP `initialize` and then `attach` to `processId: 1`
  both returned `success: true`, with no process picker involved. Drive it as a real client
  would, keeping the pipe open; piping both requests in one shot makes vsdbg see EOF and fail
  the `initialize`, which is an artefact of the test and not of the transport

Not re-confirmed since the move to podman:

- **breakpoints binding and hitting in the editor.** That was confirmed in VS Code under
  docker, and the pieces it depends on — `processId: 1`, the vsdbg transport, the PDBs, the
  `/src` build path — are all verified above, but pressing F5 is the only way to prove the
  last step and it needs a person at the keyboard

That last point depends on the container build path staying `/src`. If the
`Dockerfile`'s `WORKDIR` changes, or a `PathMap` / `DeterministicSourcePaths`
setting is ever added to the build, the mapping has to change with it — the symptom
is breakpoints showing as hollow circles.
