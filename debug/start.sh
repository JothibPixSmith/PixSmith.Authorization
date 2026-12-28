#!/usr/bin/env bash
#
# Brings up the full debug stack, in order, and does not return until it is
# genuinely ready to attach to:
#
#   1. the shared Docker network
#   2. PostgreSQL — started if stopped, created if missing, waited on until healthy
#   3. a connectivity check as the application role, so a credential mismatch is
#      reported here instead of surfacing as a confusing EF migration failure
#   4. development provisioning keys, so tenancies can actually be created locally
#   5. the auth server debug image (built from the `debug` target)
#   6. the auth server container, waited on until it is serving HTTP
#
# Safe to re-run. Existing containers are reused where possible; only the server
# container is recreated, because that is the one holding your code.
#
# VS Code runs this as the preLaunchTask for "Attach to Auth Server (container)",
# so F5 does all of the above and then attaches. It also works standalone.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
REPO_ROOT="$PWD"

# Defined before the configuration below, which validates its input with die(). A function
# does not exist until its definition runs, so further down a bad value exited with
# "die: command not found" and no explanation.
step() { printf '\n\033[1;36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die()  { printf '  \033[31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

# Postgres and Mailpit are left alone when they are already up -- an F5 cycle must not bin the
# database or the captured mail -- so a bumped pin or a rebuilt base reaches neither until the
# container is replaced. This says so rather than doing it, for the same reason. Image ids are
# compared, not tags, so a floating tag rebuilt under the same name is caught too. Kept in step
# with the copy in staging/start.sh.
image_drift() {   # container, configured image, how to apply it
    running="$($ENGINE inspect -f '{{.Image}}' "$1" 2>/dev/null || true)"
    configured="$($ENGINE image inspect "$2" --format '{{.Id}}' 2>/dev/null || true)"
    if [ -z "$configured" ]; then
        warn "$2 is not on this machine, so the running container is an older image -- $3 to pick it up"
    elif [ -n "$running" ] && [ "$running" != "$configured" ]; then
        warn "running a different image than $2 -- $3 to pick it up"
    fi
}

# ── Configuration ────────────────────────────────────────────────────────────
# Values come from .env when present so this matches what Compose would do.

if [ -f "$REPO_ROOT/.env" ]; then
    set -a
    # shellcheck disable=SC1091
    source "$REPO_ROOT/.env"
    set +a
fi

# Podman by default, same as the staging stack. Set CONTAINER_ENGINE=docker to go back —
# every command used here exists in both. The two keep separate container stores and
# networks, so a stack started under one engine is invisible to the other: switching means
# the old containers are still there, just not where this script is looking.
ENGINE="${CONTAINER_ENGINE:-podman}"

# Podman defaults to the OCI image format, which silently discards HEALTHCHECK — and the
# Postgres readiness wait below reads .State.Health.Status, so without this the wait times
# out on an otherwise healthy database. Docker builds in its own format already.
BUILD_FORMAT=()
# if/then rather than `[ ... ] && ...`: under `set -e` a false test as the last command of
# the line would abort the script whenever the engine is docker.
if [ "$ENGINE" = podman ]; then
    BUILD_FORMAT=(--format docker)
fi

NETWORK="${DOCKER_NETWORK_NAME:-pixsmith-authorization}"

PG_CONTAINER="${PG_CONTAINER:-pixsmith-postgres}"
PG_IMAGE="${PG_IMAGE:-pixsmith/postgres:17}"
PG_HOST_PORT="${POSTGRES_HOST_PORT:-5432}"
POSTGRES_USER="${POSTGRES_USER:-postgres}"
POSTGRES_DB="${POSTGRES_DB:-pixsmith_auth}"
APP_DB_USER="${APP_DB_USER:-pixsmith_app}"
APP_DB_PASSWORD="${APP_DB_PASSWORD:-}"

SERVER_CONTAINER="${SERVER_CONTAINER:-pixsmith-authserver-debug}"
SERVER_IMAGE="${SERVER_IMAGE:-pixsmith/authserver:debug}"
SERVER_HOST_PORT="${SERVER_HOST_PORT:-8080}"
AUTH_BASE_URI="${AUTH_BASE_URI:-http://localhost:${SERVER_HOST_PORT}}"

# Mailpit: an SMTP sink with a web view and a JSON API, so the mail this server sends can be
# read instead of vanishing into a connection refused. Set MAILPIT_ENABLED=false in .env to
# leave it out, which also leaves the SMTP settings alone so the server keeps whatever
# appsettings.json configures.
#
# Two deliberate differences from the staging stack:
#
#   • The web view is on 8026, because staging's is on 8025 and the two stacks are built to
#     run side by side — binding the same host port twice would fail whichever started second.
#     Set MAILPIT_HOST_PORT=8025 if you only ever run this one.
#
#   • SMTP *is* published here, on the loopback address. appsettings.json already points at
#     localhost:1025, so this makes mail work for a server run on the host with `dotnet run`
#     as well as the one in the container — which is the whole point of the debug stack.
#     Staging publishes no SMTP port, because nothing on the host sends mail there.
MAILPIT_ENABLED="${MAILPIT_ENABLED:-true}"
MAILPIT_CONTAINER="${MAILPIT_CONTAINER:-pixsmith-mailpit}"
MAILPIT_IMAGE="${MAILPIT_IMAGE:-axllent/mailpit:v1.34.1}"

# Refresh the floating base images before building. PULL_BASE_IMAGES=false skips the registry
# round trip, for working offline or pinning a build to exactly what is already local.
PULL_BASE_IMAGES="${PULL_BASE_IMAGES:-true}"
MAILPIT_HOST_PORT="${MAILPIT_HOST_PORT:-8026}"
MAILPIT_SMTP_HOST_PORT="${MAILPIT_SMTP_HOST_PORT:-1025}"
MAILPIT_URL="http://127.0.0.1:${MAILPIT_HOST_PORT}"

case "$MAILPIT_ENABLED" in
    true|false) ;;
    *) die "MAILPIT_ENABLED must be true or false (it is '$MAILPIT_ENABLED')." ;;
esac

for port in "$MAILPIT_HOST_PORT" "$MAILPIT_SMTP_HOST_PORT"; do
    case "$port" in
        ''|*[!0-9]*) die "MAILPIT_HOST_PORT and MAILPIT_SMTP_HOST_PORT must be port numbers." ;;
    esac
done

READY_TIMEOUT="${READY_TIMEOUT:-90}"

# ── Admin seed password ──────────────────────────────────────────────────────
# Checked here, before anything starts. The seeder refuses a password the Identity policy
# turns down — 12 characters and not one of the breached ones — and refusing it is right, but
# finding out means a container that boots, throws and dies, with the reason in podman logs.
# The same check up front costs one line of output instead.
if [ -n "${ADMIN_SEED_PASSWORD:-}" ]; then
    COMMON_PASSWORDS="$REPO_ROOT/src/PixSmith.Authorization.Services/Security/common-passwords.txt"

    if [ "${#ADMIN_SEED_PASSWORD}" -lt 12 ]; then
        die "ADMIN_SEED_PASSWORD in .env is ${#ADMIN_SEED_PASSWORD} characters; the Identity
     policy requires 12. No digit, uppercase letter or symbol is needed — length and not
     being a known-breached password are the whole policy (Identity:Password:*)."
    fi

    if [ -f "$COMMON_PASSWORDS" ]; then
        # Lowercased, and again with the outer punctuation stripped: the same two comparisons
        # CommonPasswordValidator makes, so this agrees with the server rather than guessing.
        # Piped rather than passed as an argument, to keep the password out of the process list.
        seed_lowered="$(printf '%s' "$ADMIN_SEED_PASSWORD" | tr 'A-Z' 'a-z')"
        seed_stripped="$(printf '%s' "$seed_lowered" | sed -E 's/^[^a-z0-9]+//; s/[^a-z0-9]+$//')"

        if printf '%s\n' "$seed_lowered" "$seed_stripped" \
            | grep -qixFf - "$COMMON_PASSWORDS"; then
            die "ADMIN_SEED_PASSWORD in .env is on the breached-password list the server
     checks, so seeding would fail at startup. Pick something else — a passphrase of
     several unrelated words clears both bars."
        fi
    fi
fi

command -v "$ENGINE" >/dev/null 2>&1 || die "$ENGINE is not on PATH."

# Podman is daemonless, so this is a sanity check on the installation rather than on a
# service — but `podman info` still fails when, for instance, the rootless storage is in a
# bad state, which is worth catching here rather than three commands later.
$ENGINE info >/dev/null 2>&1 \
    || die "$ENGINE is installed but not working ('$ENGINE info' failed). For podman this is
     usually a rootless storage or subuid/subgid problem; for docker, a daemon that is
     not running."

# ── 1. Network ───────────────────────────────────────────────────────────────

step "Network: $NETWORK"
if $ENGINE network inspect "$NETWORK" >/dev/null 2>&1; then
    ok "already exists"
else
    $ENGINE network create "$NETWORK" >/dev/null
    ok "created"
fi

# ── 2. Base images ───────────────────────────────────────────────────────────
# A floating tag only delivers a fix when something pulls it, and `$ENGINE build` reuses
# whatever base layer is already here for as long as it is here -- no expiry, no notice. That
# mechanism, not the pin, is what left the staging proxy on a 19-month-old nginx. The list is
# read out of the Dockerfiles so a new FROM needs no change here; stage names from multi-stage
# builds (`FROM build AS publish`) are dropped by requiring a registry path. A failed pull
# warns and carries on, because being offline is not a reason to refuse to start.
step "Base images"
if [ "$PULL_BASE_IMAGES" = true ]; then
    base_stale=0
    for img in $(grep -ohE '^FROM[[:space:]]+[^[:space:]]+' \
                     "$REPO_ROOT/Dockerfile" "$REPO_ROOT/docker/postgres/Dockerfile" \
                 | awk '{print $2}' | grep '/' | sort -u); do
        before="$($ENGINE image inspect "$img" --format '{{.Digest}}' 2>/dev/null || true)"
        if ! $ENGINE pull -q "$img" >/dev/null 2>&1; then
            warn "could not pull $img -- building on the local copy"
            continue
        fi
        after="$($ENGINE image inspect "$img" --format '{{.Digest}}' 2>/dev/null || true)"
        if [ -n "$before" ] && [ "$before" != "$after" ]; then
            ok "$img updated"
            base_stale=1
        fi
    done
    [ "$base_stale" = 1 ] || ok "up to date"
else
    warn "not refreshed (PULL_BASE_IMAGES=false) -- the build will reuse whatever is local"
fi

# ── 3. PostgreSQL ────────────────────────────────────────────────────────────

step "PostgreSQL: $PG_CONTAINER"

pg_state="$($ENGINE inspect -f '{{.State.Status}}' "$PG_CONTAINER" 2>/dev/null)" || pg_state=missing

case "$pg_state" in
    running)
        ok "already running"
        image_drift "$PG_CONTAINER" "$PG_IMAGE" "./debug/stop.sh --all && ./debug/start.sh"
        ;;
    exited|created|paused)
        $ENGINE start "$PG_CONTAINER" >/dev/null
        ok "restarted (was: $pg_state)"
        ;;
    missing)
        # Built every time a container is created, rather than only when the tag is absent:
        # it is one COPY over the base image, so it costs nothing when nothing changed, and
        # reusing an old local copy is how a fixed base never reaches the new container.
        $ENGINE build ${BUILD_FORMAT[@]+"${BUILD_FORMAT[@]}"} \
            -t "$PG_IMAGE" "$REPO_ROOT/docker/postgres" >/dev/null \
            || die "failed to build $PG_IMAGE"

        [ -n "$APP_DB_PASSWORD" ] || die \
            "APP_DB_PASSWORD is not set and no Postgres container exists yet.
     Create one: cp docker/.env.example .env   (then edit the passwords)"

        $ENGINE run -d --name "$PG_CONTAINER" \
            --network "$NETWORK" \
            --network-alias postgres \
            -e POSTGRES_USER="$POSTGRES_USER" \
            -e POSTGRES_PASSWORD="${POSTGRES_PASSWORD:?POSTGRES_PASSWORD must be set to create the container}" \
            -e POSTGRES_DB="$POSTGRES_DB" \
            -e APP_DB_USER="$APP_DB_USER" \
            -e APP_DB_PASSWORD="$APP_DB_PASSWORD" \
            -p "127.0.0.1:${PG_HOST_PORT}:5432" \
            -v pixsmith-postgres-data:/var/lib/postgresql/data \
            "$PG_IMAGE" >/dev/null
        ok "created"
        ;;
    *)
        die "container is in an unexpected state: $pg_state"
        ;;
esac

# An existing container may predate the network (e.g. created before this script)
# and would then be invisible to the server under the hostname it dials.
if ! $ENGINE inspect -f '{{range $k,$_ := .NetworkSettings.Networks}}{{$k}} {{end}}' \
        "$PG_CONTAINER" | grep -qw "$NETWORK"; then
    warn "not attached to $NETWORK — connecting it"
    $ENGINE network connect --alias postgres "$NETWORK" "$PG_CONTAINER"
    ok "connected with alias 'postgres'"
fi

printf '  waiting for health'
for _ in $(seq 1 "$READY_TIMEOUT"); do
    [ "$($ENGINE inspect -f '{{.State.Health.Status}}' "$PG_CONTAINER" 2>/dev/null)" = "healthy" ] && break
    printf '.'; sleep 1
done
printf '\n'
[ "$($ENGINE inspect -f '{{.State.Health.Status}}' "$PG_CONTAINER" 2>/dev/null)" = "healthy" ] \
    || die "Postgres did not become healthy within ${READY_TIMEOUT}s. Logs: $ENGINE logs $PG_CONTAINER"
ok "healthy"

# ── 4. Mailpit ───────────────────────────────────────────────────────────────
# Before the server, so the first mail it tries to send has somewhere to go.

if [ "$MAILPIT_ENABLED" = true ]; then
    step "Mailpit: $MAILPIT_CONTAINER"

    mp_state="$($ENGINE inspect -f '{{.State.Status}}' "$MAILPIT_CONTAINER" 2>/dev/null)" || mp_state=missing

    case "$mp_state" in
        running)
            ok "already running"
            image_drift "$MAILPIT_CONTAINER" "$MAILPIT_IMAGE" \
                "$ENGINE rm -f $MAILPIT_CONTAINER (discards captured mail), then re-run"
            ;;
        exited|created|paused)
            $ENGINE start "$MAILPIT_CONTAINER" >/dev/null
            ok "restarted (was: $mp_state)"
            ;;
        missing)
            $ENGINE image inspect "$MAILPIT_IMAGE" >/dev/null 2>&1 \
                || $ENGINE pull "$MAILPIT_IMAGE" >/dev/null \
                || die "could not pull $MAILPIT_IMAGE"

            # Both ports on the loopback address, never 0.0.0.0: an SMTP sink accepts anything
            # from anyone, so it is reachable from this machine and nowhere else.
            $ENGINE run -d --name "$MAILPIT_CONTAINER" \
                --network "$NETWORK" \
                --network-alias mailpit \
                -p "127.0.0.1:${MAILPIT_SMTP_HOST_PORT}:1025" \
                -p "127.0.0.1:${MAILPIT_HOST_PORT}:8025" \
                "$MAILPIT_IMAGE" >/dev/null \
                || die "could not start $MAILPIT_CONTAINER. Is 127.0.0.1:${MAILPIT_HOST_PORT} or
     127.0.0.1:${MAILPIT_SMTP_HOST_PORT} already taken? The staging stack uses 8025 for its
     own Mailpit, and docker/.env.example documents MAILPIT_HOST_PORT."
            ok "created"
            ;;
        *) die "$MAILPIT_CONTAINER is in an unexpected state: $mp_state" ;;
    esac

    printf '  waiting for the API'
    for _ in $(seq 1 "$READY_TIMEOUT"); do
        curl -fsS -o /dev/null "$MAILPIT_URL/api/v1/info" 2>/dev/null && break
        printf '.'; sleep 1
    done
    printf '\n'
    curl -fsS -o /dev/null "$MAILPIT_URL/api/v1/info" 2>/dev/null \
        || die "Mailpit's API did not answer at $MAILPIT_URL. Logs: $ENGINE logs $MAILPIT_CONTAINER"
    ok "SMTP at mailpit:1025 in the network, 127.0.0.1:${MAILPIT_SMTP_HOST_PORT} from the host"
    ok "web view and API at $MAILPIT_URL"
fi

# ── 5. Credentials actually work ─────────────────────────────────────────────
# Checked here so a password mismatch reads as a password mismatch, rather than
# as an EF Core migration stack trace 30 seconds later.

if [ -n "$APP_DB_PASSWORD" ]; then
    if $ENGINE exec -e PGPASSWORD="$APP_DB_PASSWORD" "$PG_CONTAINER" \
            psql -h 127.0.0.1 -U "$APP_DB_USER" -d "$POSTGRES_DB" -tAc "SELECT 1" >/dev/null 2>&1; then
        ok "application role '$APP_DB_USER' can connect"
    else
        die "role '$APP_DB_USER' cannot connect to '$POSTGRES_DB' with the password in .env.
     The init script only runs on a fresh volume, so an existing database keeps its
     original password. Either fix .env, or change it in place:
       $ENGINE exec $PG_CONTAINER psql -U $POSTGRES_USER -d $POSTGRES_DB \\
         -c \"ALTER ROLE $APP_DB_USER WITH PASSWORD '<the password in .env>';\""
    fi
else
    warn "APP_DB_PASSWORD not set — skipping the credential check"
fi


# ── 6. Provisioning keys (development only) ──────────────────────────────────
#
# Tenant provisioning requires a quorum of offline signatures and fails closed when
# none are enrolled, so without keys the debug stack cannot create a tenancy at all.
#
# These are DEVELOPMENT keys, generated on this machine and kept in debug/keys/
# (gitignored). They exist so the tenant lifecycle is exercisable locally. Production
# keys are generated by each operator on their own machine with
# tools/provision-keygen.sh and never live in the repository — see
# docs/TENANT-PROVISIONING.md.

step "Provisioning keys (development)"

KEY_DIR="$REPO_ROOT/debug/keys"
DEV_KEY_IDS=(dev-alice dev-bob dev-carol)

mkdir -p "$KEY_DIR"

generated=""
for key_id in "${DEV_KEY_IDS[@]}"; do
    if [ ! -f "$KEY_DIR/$key_id.key" ]; then
        (cd "$KEY_DIR" && "$REPO_ROOT/tools/provision-keygen.sh" "$key_id" "Development key $key_id" >/dev/null)
        generated="yes"
    fi
done

if [ -n "$generated" ]; then
    warn "generated development signing keys in debug/keys/ — never use these outside dev"
fi

# Three keys with a threshold of two: the smallest configuration that is both safe and
# operable, matching the guidance in docs/TENANT-PROVISIONING.md.
PROVISIONING_ENV=()
index=0
for key_id in "${DEV_KEY_IDS[@]}"; do
    spki="$(grep -v '^-----' "$KEY_DIR/$key_id.pub" | tr -d '\n')"
    PROVISIONING_ENV+=(
        -e "TenantProvisioning__Keys__${index}__KeyId=$key_id"
        -e "TenantProvisioning__Keys__${index}__Holder=Development key $key_id"
        -e "TenantProvisioning__Keys__${index}__PublicKey=$spki"
    )
    index=$((index + 1))
done
PROVISIONING_ENV+=(-e "TenantProvisioning__RequiredSignatures=${PROVISIONING_REQUIRED_SIGNATURES:-2}")

ok "${#DEV_KEY_IDS[@]} keys enrolled, ${PROVISIONING_REQUIRED_SIGNATURES:-2} signatures required"

# ── 7. Debug image ───────────────────────────────────────────────────────────

step "Building $SERVER_IMAGE (target: debug)"
$ENGINE build ${BUILD_FORMAT[@]+"${BUILD_FORMAT[@]}"} \
    --target debug \
    --build-arg BUILD_CONFIGURATION=Debug \
    -t "$SERVER_IMAGE" \
    "$REPO_ROOT" >/dev/null || die "debug image build failed. Re-run without >/dev/null to see why."
ok "built"

# ── 8. Auth server ───────────────────────────────────────────────────────────

# Only point the server at Mailpit when Mailpit is running; otherwise it keeps whatever
# appsettings.json says, rather than being aimed at a host that is not there. No TLS and no
# credentials: MailKitSmtpSender authenticates only when a username is set.
SMTP_ENV=()
if [ "$MAILPIT_ENABLED" = true ]; then
    SMTP_ENV=(
        -e Email__Smtp__Host=mailpit
        -e Email__Smtp__Port=1025
        -e Email__Smtp__EnableSsl=false
        -e Email__Smtp__Username=
        -e Email__Smtp__Password=
    )
fi

step "Auth server: $SERVER_CONTAINER"

# Always recreated — this is the container holding the code you just changed.
$ENGINE rm -f "$SERVER_CONTAINER" >/dev/null 2>&1 || true

$ENGINE run -d --name "$SERVER_CONTAINER" \
    --network "$NETWORK" \
    -p "127.0.0.1:${SERVER_HOST_PORT}:8080" \
    -v pixsmith-auth-data:/app/data \
    -e ASPNETCORE_ENVIRONMENT=Development \
    -e Database__Provider=Postgres \
    -e ConnectionStrings__DefaultConnection="Host=postgres;Port=5432;Database=${POSTGRES_DB};Username=${APP_DB_USER};Password=${APP_DB_PASSWORD}" \
    -e OpenIddict__BlazorClient__BaseUri="$AUTH_BASE_URI" \
    ${M2M_CLIENT_SECRET:+-e OpenIddict__M2MClient__ClientSecret="$M2M_CLIENT_SECRET"} \
    ${ADMIN_SEED_EMAIL:+-e AdminSeed__Email="$ADMIN_SEED_EMAIL"} \
    ${ADMIN_SEED_USERNAME:+-e AdminSeed__Username="$ADMIN_SEED_USERNAME"} \
    ${ADMIN_SEED_PASSWORD:+-e AdminSeed__Password="$ADMIN_SEED_PASSWORD"} \
    ${SMTP_ENV[@]+"${SMTP_ENV[@]}"} \
    "${PROVISIONING_ENV[@]}" \
    "$SERVER_IMAGE" >/dev/null
ok "started"

printf '  waiting for HTTP'
ready=""
for _ in $(seq 1 "$READY_TIMEOUT"); do
    if ! $ENGINE inspect -f '{{.State.Running}}' "$SERVER_CONTAINER" 2>/dev/null | grep -q true; then
        printf '\n'
        $ENGINE logs --tail 30 "$SERVER_CONTAINER" 2>&1 | sed 's/^/     /'
        die "the server container exited during startup (logs above)."
    fi
    # Requires a 200 from the discovery document, not merely an open socket:
    # OpenIddict answers on the port well before it will serve protocol requests,
    # and a 400 here means the OIDC endpoints are unusable even though the process
    # is alive.
    code="$(curl -s -o /dev/null -w '%{http_code}' \
        "http://localhost:${SERVER_HOST_PORT}/.well-known/openid-configuration" 2>/dev/null || true)"
    if [ "$code" = "200" ]; then
        ready="yes"; break
    fi
    printf '.'; sleep 1
done
printf '\n'

[ -n "$ready" ] || {
    warn "last response from the discovery endpoint was HTTP ${code:-none}"
    curl -s "http://localhost:${SERVER_HOST_PORT}/.well-known/openid-configuration" 2>/dev/null \
        | head -5 | sed 's/^/     /'
    $ENGINE logs --tail 20 "$SERVER_CONTAINER" 2>&1 | sed 's/^/     /'
    die "the server did not serve a valid discovery document within ${READY_TIMEOUT}s (details above)."
}
ok "serving at http://localhost:${SERVER_HOST_PORT}"

# ── Ready ────────────────────────────────────────────────────────────────────

# ── 9. The debugger's assumptions actually hold ──────────────────────────────
#
# .vscode/launch.json attaches to PID 1 with no process picker. That is only safe
# because the image uses an exec-form ENTRYPOINT, so dotnet is PID 1 directly.
# Assert it here rather than letting VS Code attach to the wrong process — a
# silent mis-attach looks like "breakpoints never hit", which is a miserable thing
# to debug.

step "Debugger preconditions"

pid1_cmd="$($ENGINE exec "$SERVER_CONTAINER" sh -c 'tr "\0" " " < /proc/1/cmdline' 2>/dev/null || true)"
case "$pid1_cmd" in
    *PixSmith.Authorization.API*)
        ok "PID 1 is the app process"
        ;;
    *)
        die "PID 1 is '$pid1_cmd', not the app.
     .vscode/launch.json attaches to PID 1 unconditionally, so it would attach to
     the wrong process. This usually means the Dockerfile ENTRYPOINT was changed to
     shell form, which wraps the app in /bin/sh. Restore the exec form:
       ENTRYPOINT [\"dotnet\", \"PixSmith.Authorization.API.dll\"]"
        ;;
esac

if $ENGINE exec "$SERVER_CONTAINER" test -x /vsdbg/vsdbg 2>/dev/null; then
    ok "vsdbg present at /vsdbg/vsdbg"
else
    die "vsdbg is missing from the image — the attach will fail.
     Rebuild without cache: $ENGINE build --no-cache --target debug \\
       --build-arg BUILD_CONFIGURATION=Debug -t $SERVER_IMAGE ."
fi

pdb_count="$($ENGINE exec "$SERVER_CONTAINER" sh -c 'ls /app/*.pdb 2>/dev/null | wc -l' || echo 0)"
if [ "${pdb_count:-0}" -gt 0 ]; then
    ok "$pdb_count PDBs present — breakpoints can bind"
else
    warn "no PDBs in the image; breakpoints will not bind. Was BUILD_CONFIGURATION=Debug used?"
fi

# ── Ready ────────────────────────────────────────────────────────────────────

printf '\n\033[1;32m▸ Debug stack ready — attaching automatically\033[0m\n'
printf '  auth server   http://localhost:%s\n' "$SERVER_HOST_PORT"
printf '  discovery     http://localhost:%s/.well-known/openid-configuration\n' "$SERVER_HOST_PORT"
printf '  postgres      127.0.0.1:%s  (as %s)\n' "$PG_HOST_PORT" "$APP_DB_USER"
printf '  container     %s  (app is PID 1)\n' "$SERVER_CONTAINER"
if [ "$MAILPIT_ENABLED" = true ]; then
    printf '  mail          %s   (every message the server sends)\n' "$MAILPIT_URL"
fi
printf '  logs          %s logs -f %s\n' "$ENGINE" "$SERVER_CONTAINER"
printf '  tear down     ./debug/stop.sh\n\n'
