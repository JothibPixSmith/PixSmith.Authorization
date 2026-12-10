#!/usr/bin/env bash
#
# Brings up a production-shaped stack locally: the Release image (the Dockerfile's
# `runtime` target, no debugger, no SDK) running as ASPNETCORE_ENVIRONMENT=Staging behind a
# TLS-terminating nginx proxy. Every production code path is active:
#
#   • OpenIddict's HTTPS requirement           (off in Development)
#   • real signing/encryption certificates     (Development uses dev certs)
#   • forwarded headers from the proxy only    (Development trusts any sender)
#   • HSTS, no Swagger, no detailed errors
#
# It is entirely separate from the debug stack — its own network, Postgres, volumes and
# secrets — so the two can run side by side and staging never touches debug data.
#
#   https://localhost:8443   through the proxy: the way users reach it
#   http://localhost:8090    straight to the app, bypassing the proxy. Only exposed so you
#                            can confirm it refuses protocol requests; production must not
#                            expose this port at all.
#
# Secrets (database passwords, token certificates, TLS certificate, admin password) are
# generated on first run into staging/secrets/ (gitignored) and reused after that.
#
# Safe to re-run. Only the auth server and proxy containers are recreated.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
REPO_ROOT="$PWD"

# Defined before the configuration below, which validates its input with die(). Further
# down — where they used to be — a bad STAGING_* value exited with "die: command not
# found" and no explanation, since a function does not exist until its definition runs.
step() { printf '\n\033[1;36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die()  { printf '  \033[31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

# Postgres and Mailpit are deliberately left alone when they are already up, so a bumped pin
# or a rebuilt base reaches neither of them until the container is replaced -- a pin that says
# one thing while the runtime does another. This says so rather than recreating either: the
# database holds a volume somebody may be mid-test against, and Mailpit keeps captured mail
# inside the container with no volume at all, so an automatic recreate would silently bin the
# messages a flow was being checked through. Image *ids* are compared, not tags, so a floating
# tag rebuilt underneath the same name is caught too.
image_drift() {   # container, configured image, how to apply it
    running="$($ENGINE inspect -f '{{.Image}}' "$1" 2>/dev/null || true)"
    configured="$($ENGINE image inspect "$2" --format '{{.Id}}' 2>/dev/null || true)"
    if [ -z "$configured" ]; then
        # The pinned image is not on this machine at all, so whatever is running is not it.
        # This is the case a bumped pin lands in first, and comparing ids would have skipped
        # it for want of anything to compare against.
        warn "$2 is not on this machine, so the running container is an older image -- $3 to pick it up"
    elif [ -n "$running" ] && [ "$running" != "$configured" ]; then
        warn "running a different image than $2 -- $3 to pick it up"
    fi
}

# ── Configuration ────────────────────────────────────────────────────────────
# Deliberately not read from .env: that file configures the debug stack, and sharing it
# would let a debug-only setting leak into what is meant to look like production.

# Podman by default. Set CONTAINER_ENGINE=docker to go back — every command used here
# exists in both, and the two keep separate image stores and networks, so the staging stack
# under one engine is invisible to the other.
ENGINE="${CONTAINER_ENGINE:-podman}"

# Podman defaults to the OCI image format, which silently discards HEALTHCHECK — and the
# Postgres readiness wait below depends on it, so without this the stack hangs there and
# then fails. Docker builds in its own format already and has no such flag.
BUILD_FORMAT=()
# if/then rather than `[ ... ] && ...`: under `set -e` a false test on the last command of
# the line would abort the script whenever the engine is docker.
if [ "$ENGINE" = podman ]; then
    BUILD_FORMAT=(--format docker)
fi

NETWORK="${STAGING_NETWORK:-pixsmith-staging}"
SUBNET="${STAGING_SUBNET:-172.31.250.0/24}"
PROXY_IP="${STAGING_PROXY_IP:-172.31.250.10}"

PG_CONTAINER=pixsmith-staging-postgres
PG_IMAGE=localhost/pixsmith/postgres:17
PG_VOLUME=pixsmith-staging-postgres-data
POSTGRES_DB=pixsmith_auth
APP_DB_USER=pixsmith_app

SERVER_CONTAINER=pixsmith-staging-authserver
SERVER_IMAGE=localhost/pixsmith/authserver:staging
SERVER_VOLUME=pixsmith-staging-auth-data
DIRECT_PORT="${STAGING_DIRECT_PORT:-8090}"

# Mailpit: an SMTP sink with a web view and a JSON API, so the mail this server sends can be
# read instead of vanishing into a connection refused. Staging only — it accepts anything from
# anyone and stores it in the clear, which is exactly what makes it useful here and
# unacceptable anywhere real. That is why it lives in this script and not in the image or in
# appsettings.json, where a production deployment could inherit it.
#
# Skip it with STAGING_MAILPIT=false, which also leaves the SMTP settings alone so the server
# keeps whatever appsettings.json configures.
MAILPIT_CONTAINER=pixsmith-staging-mailpit
MAILPIT_IMAGE=docker.io/axllent/mailpit:v1.34.1
MAILPIT_ENABLED="${STAGING_MAILPIT:-true}"
MAILPIT_UI_PORT="${STAGING_MAILPIT_PORT:-8025}"
MAILPIT_URL="http://127.0.0.1:${MAILPIT_UI_PORT}"

case "$MAILPIT_ENABLED" in
    true|false) ;;
    *) die "STAGING_MAILPIT must be true or false." ;;
esac

case "$MAILPIT_UI_PORT" in
    ''|*[!0-9]*) die "STAGING_MAILPIT_PORT must be a port number." ;;
esac

PROXY_CONTAINER=pixsmith-staging-proxy
# Pinned to an exact patch release on the **stable** branch, not a floating `1.30-alpine`.
# This used to read `nginx:1.27-alpine`, which kept resolving and kept looking current while
# the 1.27 branch was abandoned: nginx shipped no fixed 1.27.x for any 2026 advisory, so the
# tag went on quietly serving 1.27.5 through 32 of the 37 CVEs published that year. A floating
# minor tag only tracks fixes while its branch is alive, and says nothing when it stops being.
#
# Bumping this is the whole remediation for an nginx advisory; PROXY_MIN_VERSION below is
# checked against the running binary so loosening the pin back onto a dead branch fails loudly.
# Mainline (1.31.x) is equally patched if you want the newer branch.
PROXY_IMAGE=docker.io/library/nginx:1.30.8-alpine
PROXY_MIN_VERSION=1.30.8

# The hybrid key-exchange group the proxy must negotiate over TLS 1.3. This image's OpenSSL
# (3.5.9) puts X25519MLKEM768 first in its *default* group list, so nginx.conf configures no
# `ssl_ecdh_curve` and gets post-quantum key agreement anyway -- which is the problem: a
# property nothing asserts, acquired by accident of a default, is a property that leaves again
# without a word. It is worth holding onto because the threat is retrospective: traffic
# captured today is decrypted whenever a quantum computer arrives, so a classical-only
# handshake cannot be fixed after the fact the way a weak cipher can.
#
# Checked, therefore declared. Set it empty to skip the check -- which is what to do if an
# advisory ever forces the proxy back onto a build older than OpenSSL 3.5, since the check
# would otherwise stop the stack from starting over a group that build cannot offer.
PROXY_PQ_GROUP=X25519MLKEM768

# Refresh the floating base images before building. Off (STAGING_PULL_BASE=false) skips the
# registry round trip, for working offline or pinning a build to exactly what is local.
PULL_BASE_IMAGES="${STAGING_PULL_BASE:-true}"   # see https://nginx.org/en/security_advisories.html
HTTPS_PORT=8443   # fixed: nginx.conf listens on it and the issuer URL includes it

BASE_URI="https://localhost:${HTTPS_PORT}"
ADMIN_EMAIL=admin@pixsmith.local

SECRETS="$REPO_ROOT/staging/secrets"
READY_TIMEOUT="${READY_TIMEOUT:-120}"

# Off unless asked for. When on, a client flagged PKCE-exempt may use the authorization
# code grant without PKCE, for conformance-suite plans that send no code_challenge:
# Rate limits on the credential endpoints. Production-shaped by default so staging stays
# representative. A pen test of something other than brute-force resistance will trip these,
# so they are overridable from the environment:
#
#   RATE_LIMIT_PERMITS=100000 ./staging/start.sh     # effectively off, limiter still in path
#   RATE_LIMITING_ENABLED=false ./staging/start.sh   # middleware bypassed entirely
RATE_LIMITING_ENABLED="${RATE_LIMITING_ENABLED:-true}"
RATE_LIMIT_PERMITS="${RATE_LIMIT_PERMITS:-20}"
RATE_LIMIT_WINDOW="${RATE_LIMIT_WINDOW:-60}"

#   STAGING_ALLOW_PKCE_EXEMPT=true ./staging/start.sh
#   (PixSmith.PenTesting) ./tools/staging/seed-fixtures.py oidf-client create
#   ... run the suite ...
#   (PixSmith.PenTesting) ./tools/staging/seed-fixtures.py oidf-client delete
#   ./staging/start.sh                               restart with it off again
# Restarting without it puts PKCE back on any flagged client that is left.
ALLOW_PKCE_EXEMPT="${STAGING_ALLOW_PKCE_EXEMPT:-false}"
case "$ALLOW_PKCE_EXEMPT" in true|false) ;; *) die "STAGING_ALLOW_PKCE_EXEMPT must be true or false." ;; esac

# Refresh-token lifetimes. Production values by default, for the same reason the rate limits
# are: staging is only useful if it behaves like production. But a check that has to *reach*
# the absolute cap cannot wait thirty days, so both are overridable:
#
#   STAGING_REFRESH_ABSOLUTE_SECONDS=120 ./staging/start.sh   # cap reached in two minutes
#   STAGING_REFRESH_SLIDING_SECONDS=0 ./staging/start.sh      # exp pinned to the deadline,
#                                                             # identical across a refresh
#   ./staging/start.sh                                        # production values again
#
# Sliding=0 is the cheap way to observe the cap: with no idle timeout every refresh token is
# pinned to the original grant's deadline, so exp does not move however often it is refreshed.
# The cost is that the idle timeout is gone, which is why it is not the default.
REFRESH_ABSOLUTE_DEFAULT=2592000   # 30 days — keep in step with appsettings.json
REFRESH_SLIDING_DEFAULT=1209600    # 14 days

REFRESH_ABSOLUTE_SECONDS="${STAGING_REFRESH_ABSOLUTE_SECONDS:-$REFRESH_ABSOLUTE_DEFAULT}"
REFRESH_SLIDING_SECONDS="${STAGING_REFRESH_SLIDING_SECONDS:-$REFRESH_SLIDING_DEFAULT}"

case "$REFRESH_ABSOLUTE_SECONDS" in
    ''|*[!0-9]*) die "STAGING_REFRESH_ABSOLUTE_SECONDS must be a whole number of seconds." ;;
esac
case "$REFRESH_SLIDING_SECONDS" in
    ''|*[!0-9]*) die "STAGING_REFRESH_SLIDING_SECONDS must be a whole number of seconds (0 pins exp to the absolute deadline)." ;;
esac

# Zero means "fall back to the default" to the server, not "no cap", so saying it here would
# quietly get you a thirty-day cap when you asked for none. Refuse it instead.
[ "$REFRESH_ABSOLUTE_SECONDS" -gt 0 ] 2>/dev/null \
    || die "STAGING_REFRESH_ABSOLUTE_SECONDS must be greater than zero: the server treats a non-positive cap as unset and uses its default."

# Password-reset token lifetime (CR-17). Unset by default, unlike the refresh lifetimes above:
# the production figure is 30 minutes rather than 30 days, so there is nothing a check cannot
# simply wait out, and staging should run the production number unless asked otherwise.
#
#   STAGING_RESET_TOKEN_SECONDS=60 ./staging/start.sh   # a link that dies in a minute
#   ./staging/start.sh                                  # appsettings.json's 30 minutes
#
# Seconds rather than minutes because a check that waits for a link to expire wants 60s, not
# 60 minutes. The server validates it as well and refuses to start on a bad value; this is here
# so the answer comes from the script rather than from a container that boots and dies.
RESET_TOKEN_MAX=86400   # 24 hours — keep in step with PasswordResetTokenProviderOptions
RESET_TOKEN_ENV=()
RESET_TOKEN_SECONDS="${STAGING_RESET_TOKEN_SECONDS:-}"

if [ -n "$RESET_TOKEN_SECONDS" ]; then
    case "$RESET_TOKEN_SECONDS" in
        # A negative is well-formed and out of range, not malformed; saying "not a whole
        # number" about -60 sends the reader looking for a typo that is not there.
        -[0-9]*)  die "STAGING_RESET_TOKEN_SECONDS is $RESET_TOKEN_SECONDS. It must be greater than zero: a zero or negative lifetime would refuse every reset link the moment it was sent. Unset it for the production lifetime." ;;
        *[!0-9]*) die "STAGING_RESET_TOKEN_SECONDS must be a whole number of seconds." ;;
    esac
    [ "$RESET_TOKEN_SECONDS" -gt 0 ] 2>/dev/null \
        || die "STAGING_RESET_TOKEN_SECONDS must be greater than zero: a zero lifetime would refuse every reset link the moment it was sent. Unset it for the production lifetime."
    [ "$RESET_TOKEN_SECONDS" -le "$RESET_TOKEN_MAX" ] 2>/dev/null \
        || die "STAGING_RESET_TOKEN_SECONDS is $RESET_TOKEN_SECONDS, over the ${RESET_TOKEN_MAX}s (24h) the server accepts. It would refuse to start."
    RESET_TOKEN_ENV=(-e Identity__PasswordResetTokenSeconds="$RESET_TOKEN_SECONDS")
fi

# Access-token and authorization-code lifetimes (CR-22). Unset by default: OpenIddict's own
# hour and five minutes are what production runs, and staging is only useful while it behaves
# like production. They exist because neither can be waited out inside a run — an hour to see
# an access token refused, five minutes to see a code go stale.
#
#   STAGING_ACCESS_TOKEN_SECONDS=30 ./staging/start.sh   # a token that dies in half a minute
#   STAGING_AUTH_CODE_SECONDS=15 ./staging/start.sh      # a code too old to redeem in 15s
#   ./staging/start.sh                                   # OpenIddict's defaults again
#
# The range is 10-150s, narrower than the server's own ceilings on purpose: this is the knob
# for watching something expire, and the server refuses a *long* value anyway (lengthening
# these is a security posture, not a test convenience). Below 10s the lifetime starts to
# expire inside the request that uses it, which reads as a broken flow rather than as expiry.
LIFETIME_MIN=10
LIFETIME_MAX=150
LIFETIME_ENV=()
ACCESS_TOKEN_SECONDS="${STAGING_ACCESS_TOKEN_SECONDS:-}"
AUTH_CODE_SECONDS="${STAGING_AUTH_CODE_SECONDS:-}"

# Same shape for both, and the same reason the reset lifetime is validated here as well as in
# the server: the answer should come from the script, not from a container that boots and dies.
check_lifetime() {   # variable name, value
    case "$2" in
        # A negative is well-formed and out of range, not malformed; "not a whole number"
        # about -30 sends the reader hunting for a typo that is not there.
        -[0-9]*)  die "$1 is $2. It must be between ${LIFETIME_MIN} and ${LIFETIME_MAX} seconds. Unset it for the production lifetime." ;;
        *[!0-9]*) die "$1 must be a whole number of seconds." ;;
    esac
    [ "$2" -ge "$LIFETIME_MIN" ] 2>/dev/null \
        || die "$1 is $2, under the ${LIFETIME_MIN}s floor: a lifetime that short expires inside the request that uses it, which looks like a broken flow rather than expiry."
    [ "$2" -le "$LIFETIME_MAX" ] 2>/dev/null \
        || die "$1 is $2, over the ${LIFETIME_MAX}s ceiling. This knob is for watching something expire inside a run; unset it for the production lifetime."
}

if [ -n "$ACCESS_TOKEN_SECONDS" ]; then
    check_lifetime STAGING_ACCESS_TOKEN_SECONDS "$ACCESS_TOKEN_SECONDS"
    LIFETIME_ENV+=(-e Tokens__AccessTokenSeconds="$ACCESS_TOKEN_SECONDS")
fi
if [ -n "$AUTH_CODE_SECONDS" ]; then
    check_lifetime STAGING_AUTH_CODE_SECONDS "$AUTH_CODE_SECONDS"
    LIFETIME_ENV+=(-e Tokens__AuthorizationCodeSeconds="$AUTH_CODE_SECONDS")
fi

# Podman (netavark) exposes a network's subnets as .Subnets[].Subnet; Docker nests them
# under .IPAM.Config[].Subnet. Each engine errors on the other's template, so try both —
# and a non-existent network fails both, which is the signal to create it.
network_subnet() {
    $ENGINE network inspect -f '{{range .Subnets}}{{.Subnet}}{{end}}' "$1" 2>/dev/null \
        || $ENGINE network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$1" 2>/dev/null
}

# Podman has reported health under both .State.Health.Status and .State.Healthcheck.Status
# across versions, and Docker only uses the former. Try both rather than tie the script to
# one engine's field name; an unknown container or one with no health check yields "".
health_of() {
    $ENGINE inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null \
        || $ENGINE inspect -f '{{.State.Healthcheck.Status}}' "$1" 2>/dev/null \
        || true
}

# "$ENGINE", not a hardcoded docker: this line read `command -v docker` while the script
# defaults to podman, so a podman-only machine was told "docker is not on PATH" before
# anything else ran — the one engine the script is documented to use being the one it refused
# to start with.
command -v "$ENGINE" >/dev/null 2>&1 || die "$ENGINE is not on PATH (CONTAINER_ENGINE selects the engine)."
command -v openssl   >/dev/null 2>&1 || die "openssl is required to generate the staging secrets."
$ENGINE info >/dev/null 2>&1 || die "$ENGINE is not reachable. Is it running?"

# ── 1. Secrets ───────────────────────────────────────────────────────────────

step "Secrets: staging/secrets/"

umask 077
mkdir -p "$SECRETS/keys"

# Satisfies the Identity password policy (upper, lower, digit, symbol) by construction.
random_password() { printf 'Stg-9%s' "$(openssl rand -base64 24 | tr '+/' '-_' | tr -d '=')"; }

# The database passwords are baked into the Postgres volume on first initialisation.
# Regenerating them against an existing volume would lock the app out, so refuse.
if [ ! -f "$SECRETS/db-app-password" ] && $ENGINE volume inspect "$PG_VOLUME" >/dev/null 2>&1; then
    die "the database volume $PG_VOLUME exists but its passwords in staging/secrets/ are gone.
     Start over with: ./staging/stop.sh --purge"
fi

generated=""
for name in db-superuser-password db-app-password m2m-client-secret admin-password certificate-password; do
    if [ ! -s "$SECRETS/$name" ]; then random_password > "$SECRETS/$name"; generated="yes"; fi
done

POSTGRES_PASSWORD="$(cat "$SECRETS/db-superuser-password")"
APP_DB_PASSWORD="$(cat "$SECRETS/db-app-password")"
M2M_CLIENT_SECRET="$(cat "$SECRETS/m2m-client-secret")"
ADMIN_PASSWORD="$(cat "$SECRETS/admin-password")"
CERT_PASSWORD="$(cat "$SECRETS/certificate-password")"

# Token signing and encryption: separate certificates, as production requires, each
# restricted to its own key usage.
#
# 3072-bit, not 2048. The signing key is the one thing every integrated application trusts:
# its public half is published at /.well-known/jwks and anything that can forge a signature
# can mint a token for any user, with any claim, for as long as the key lives. These are
# -days 825, so the horizon is years, and 2048 is the floor that recommendations have been
# moving off rather than a comfortable margin (NIST SP 800-57 puts 2048 at 112-bit security
# and dates it to 2030; 3072 is the 128-bit tier). The encryption certificate follows, not
# because anything outside checks it, but so a future reader does not have to work out
# whether the difference was deliberate.
#
# This only creates what is missing, so raising the size does NOT re-key an existing stack:
# delete staging/secrets/signing.pfx and encryption.pfx first. Startup logs the key size, so
# a stack that was never re-keyed says 2048 there.
token_cert() {
    local name="$1" usage="$2" cn="$3"
    [ -s "$SECRETS/$name.pfx" ] && return
    openssl req -x509 -newkey rsa:3072 -nodes -days 825 \
        -keyout "$SECRETS/$name.key.pem" -out "$SECRETS/$name.crt.pem" \
        -subj "/CN=$cn" -addext "keyUsage=critical,$usage" 2>/dev/null
    openssl pkcs12 -export -inkey "$SECRETS/$name.key.pem" -in "$SECRETS/$name.crt.pem" \
        -out "$SECRETS/$name.pfx" -passout "pass:$CERT_PASSWORD"
    rm -f "$SECRETS/$name.key.pem" "$SECRETS/$name.crt.pem"
    generated="yes"
}
token_cert signing    digitalSignature "PixSmith Authorization Staging Signing"
token_cert encryption keyEncipherment  "PixSmith Authorization Staging Encryption"

# ── Signing-key rollover rehearsal ───────────────────────────────────────────
# STAGING_SIGNING_ROLLOVER=1           rotate now: the new key signs immediately
# STAGING_SIGNING_ROLLOVER=prepublish  rotate with the new certificate dated one day ahead,
#                                      so it is published but does not sign until a restart
#                                      after that date -- the gentle rollover of INTEGRATION.md
#
# What it does once, and only once: moves the existing signing.pfx aside to
# signing-previous.pfx, generates a fresh 3072-bit signing.pfx, and mounts the old file as
# OpenIddict:Certificates:SigningRetiring so both keys appear in the JWKS.
#
# "Only once" is keyed on signing-previous.pfx already existing: a second run with the
# variable still set would otherwise retire the key it just promoted and throw away the
# original, which is the one thing a rehearsal must not teach you to do.
#
# To undo, run without the variable. signing-previous.pfx is deliberately left on disk and
# simply stops being mounted, so the retiring key disappears from the JWKS and the file is
# still there if the rehearsal is not finished.
ROLLOVER="${STAGING_SIGNING_ROLLOVER:-}"
RETIRING_MOUNT=()
RETIRING_ENV=()
PREVIOUS_PFX="$SECRETS/signing-previous.pfx"

case "$ROLLOVER" in
    ""|1|prepublish) ;;
    *) die "STAGING_SIGNING_ROLLOVER is '$ROLLOVER'. Use 1 to rotate now, or prepublish to date the new certificate one day ahead." ;;
esac

if [ -n "$ROLLOVER" ]; then
    if [ ! -s "$PREVIOUS_PFX" ]; then
        [ -s "$SECRETS/signing.pfx" ] || die "there is no signing.pfx to roll over from. Start the stack once first."

        mv "$SECRETS/signing.pfx" "$PREVIOUS_PFX"

        if [ "$ROLLOVER" = prepublish ]; then
            # Both dates are given explicitly. -days is NOT relative to -not_before: it counts
            # from the moment the certificate is created, so `-not_before +1day -days 825`
            # yields a certificate valid for 824 days from its start date, not 825. Measured on
            # OpenSSL 4.0.3 -- created at T, -not_before T+10d, -days 100 gave notAfter T+100d.
            # That is a day of silent drift here and would be a surprise in a real rollover, so
            # the window is stated rather than inferred. Both options arrived in OpenSSL 3.4.
            openssl req -help 2>&1 | grep -q -- '-not_before' \
                && openssl req -help 2>&1 | grep -q -- '-not_after' \
                || die "this openssl has no -not_before/-not_after, so it cannot date a certificate ahead. Use STAGING_SIGNING_ROLLOVER=1, or upgrade to OpenSSL 3.4+."
            NOT_BEFORE="$(date -u -d '+1 day' +%Y%m%d%H%M%SZ)"
            NOT_AFTER="$(date -u -d '+1 day +825 days' +%Y%m%d%H%M%SZ)"
            openssl req -x509 -newkey rsa:3072 -nodes \
                -not_before "$NOT_BEFORE" -not_after "$NOT_AFTER" \
                -keyout "$SECRETS/signing.key.pem" -out "$SECRETS/signing.crt.pem" \
                -subj "/CN=PixSmith Authorization Staging Signing (rolled $(date -u +%Y-%m-%d))" \
                -addext "keyUsage=critical,digitalSignature" 2>/dev/null \
                || die "could not generate the pre-published signing certificate."
        else
            openssl req -x509 -newkey rsa:3072 -nodes -days 825 \
                -keyout "$SECRETS/signing.key.pem" -out "$SECRETS/signing.crt.pem" \
                -subj "/CN=PixSmith Authorization Staging Signing (rolled $(date -u +%Y-%m-%d))" \
                -addext "keyUsage=critical,digitalSignature" 2>/dev/null \
                || die "could not generate the new signing certificate."
        fi

        openssl pkcs12 -export -inkey "$SECRETS/signing.key.pem" -in "$SECRETS/signing.crt.pem" \
            -out "$SECRETS/signing.pfx" -passout "pass:$CERT_PASSWORD"
        rm -f "$SECRETS/signing.key.pem" "$SECRETS/signing.crt.pem"
        generated="yes"
        ROLLOVER_DID_ROTATE="yes"
    fi

    [ -s "$PREVIOUS_PFX" ] || die "signing-previous.pfx is missing after the rollover step."
    RETIRING_MOUNT=(-v "$PREVIOUS_PFX":/run/secrets/signing-previous.pfx:ro,z)
    RETIRING_ENV=(
        -e OpenIddict__Certificates__SigningRetiring__Path=/run/secrets/signing-previous.pfx
        -e OpenIddict__Certificates__SigningRetiring__Password="$CERT_PASSWORD"
    )
fi

# The proxy's TLS certificate. Self-signed, so browsers warn once; curl needs
# --cacert staging/secrets/tls.crt.
if [ ! -s "$SECRETS/tls.crt" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
        -keyout "$SECRETS/tls.key" -out "$SECRETS/tls.crt" \
        -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
    generated="yes"
fi

# Tenant provisioning keys: staging's own, never the debug stack's.
STAGING_KEY_IDS=(staging-alice staging-bob staging-carol)
for key_id in "${STAGING_KEY_IDS[@]}"; do
    if [ ! -f "$SECRETS/keys/$key_id.key" ]; then
        (cd "$SECRETS/keys" && "$REPO_ROOT/tools/provision-keygen.sh" "$key_id" "Staging key $key_id" >/dev/null)
        generated="yes"
    fi
done

# Owner-only. The containers read them as root through bind mounts.
find "$SECRETS" -type f -exec chmod 600 {} +

[ -n "$generated" ] && warn "generated new staging secrets" || ok "reusing existing secrets"

PROVISIONING_ENV=()
index=0
for key_id in "${STAGING_KEY_IDS[@]}"; do
    spki="$(grep -v '^-----' "$SECRETS/keys/$key_id.pub" | tr -d '\n')"
    PROVISIONING_ENV+=(
        -e "TenantProvisioning__Keys__${index}__KeyId=$key_id"
        -e "TenantProvisioning__Keys__${index}__Holder=Staging key $key_id"
        -e "TenantProvisioning__Keys__${index}__PublicKey=$spki"
    )
    index=$((index + 1))
done
PROVISIONING_ENV+=(-e "TenantProvisioning__RequiredSignatures=2")

# ── 2. Network ───────────────────────────────────────────────────────────────
# A fixed subnet so the proxy can have a fixed address, and the app can trust exactly that
# address. Trusting the whole subnet would also trust Docker's gateway, which is where
# host port-mapped traffic appears to come from — i.e. everyone.

step "Network: $NETWORK ($SUBNET)"
if existing="$(network_subnet "$NETWORK")"; then
    [ "$existing" = "$SUBNET" ] || die "network $NETWORK exists with subnet $existing, not $SUBNET.
     Remove it (./staging/stop.sh --purge) or set STAGING_SUBNET/STAGING_PROXY_IP to match."
    ok "already exists"
else
    $ENGINE network create --subnet "$SUBNET" "$NETWORK" >/dev/null \
        || die "could not create $NETWORK. If $SUBNET overlaps another network, set STAGING_SUBNET and STAGING_PROXY_IP."
    ok "created"
fi

# ── 3. Base images ───────────────────────────────────────────────────────────
# A floating tag only delivers a fix when something pulls it, and `$ENGINE build` reuses
# whatever base layer is already on the machine for as long as it is there -- no expiry, no
# notice. That is the mechanism, not the pin, that left the proxy on nginx 1.27.5 for 19
# months. These bases are deliberately floating (`dotnet/*:10.0`, `postgres:17-alpine`),
# because unlike nginx 1.27 their branches are maintained and the patch stream is the point.
#
# The list is read out of the Dockerfiles rather than repeated here, so a new FROM is covered
# without anybody remembering this step. Multi-stage names (`FROM build AS publish`) are
# dropped by requiring a registry path.
#
# A failed pull warns and carries on: being offline is not a reason to refuse to start, and
# the local copy is what the build was going to use anyway.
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
    warn "not refreshed (STAGING_PULL_BASE=false) -- the build will reuse whatever is local"
fi

# ── 4. PostgreSQL ────────────────────────────────────────────────────────────
# Not published to the host — production databases are not reachable from outside.

step "PostgreSQL: $PG_CONTAINER"

# Rebuilt every run, not just when the tag is absent. It is a single COPY over the base
# image, so this costs nothing when nothing changed -- and building only when the tag was
# missing meant the local `pixsmith/postgres:17` outlived every fix to its base, which is the
# same way the proxy pin rotted. Recreating the *container* is a separate matter: the running
# one is left alone below, so a new image reaches the database at the next recreate.
$ENGINE build ${BUILD_FORMAT[@]+"${BUILD_FORMAT[@]}"} \
     -t "$PG_IMAGE" "$REPO_ROOT/docker/postgres" >/dev/null \
    || die "failed to build $PG_IMAGE"

pg_state="$($ENGINE inspect -f '{{.State.Status}}' "$PG_CONTAINER" 2>/dev/null)" || pg_state=missing
case "$pg_state" in
    running)
        ok "already running"
        image_drift "$PG_CONTAINER" "$PG_IMAGE" "./staging/stop.sh --all && ./staging/start.sh"
        ;;
    exited|created|paused) $ENGINE start "$PG_CONTAINER" >/dev/null; ok "restarted (was: $pg_state)" ;;
    missing)
        $ENGINE run -d --name "$PG_CONTAINER" \
            --network "$NETWORK" --network-alias postgres \
            -e POSTGRES_USER=postgres \
            -e POSTGRES_PASSWORD="$POSTGRES_PASSWORD" \
            -e POSTGRES_DB="$POSTGRES_DB" \
            -e APP_DB_USER="$APP_DB_USER" \
            -e APP_DB_PASSWORD="$APP_DB_PASSWORD" \
            -v "$PG_VOLUME":/var/lib/postgresql/data \
            "$PG_IMAGE" >/dev/null
        ok "created"
        ;;
    *) die "container is in an unexpected state: $pg_state" ;;
esac

printf '  waiting for health'
for _ in $(seq 1 "$READY_TIMEOUT"); do
    [ "$(health_of "$PG_CONTAINER")" = healthy ] && break
    printf '.'; sleep 1
done
printf '\n'
[ "$(health_of "$PG_CONTAINER")" = healthy ] \
    || die "Postgres did not become healthy. Logs: $ENGINE logs $PG_CONTAINER"
ok "healthy"

# ── 5. Mailpit ───────────────────────────────────────────────────────────────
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
        exited|created|paused) $ENGINE start "$MAILPIT_CONTAINER" >/dev/null; ok "restarted (was: $mp_state)" ;;
        missing)
            $ENGINE image inspect "$MAILPIT_IMAGE" >/dev/null 2>&1 \
                || $ENGINE pull "$MAILPIT_IMAGE" >/dev/null \
                || die "could not pull $MAILPIT_IMAGE"

            # SMTP on 1025 is reachable inside the network and nowhere else: the auth server
            # is the only thing that sends mail, and an open relay on the host — which is
            # what an unauthenticated sink published to the host is — buys nothing for it.
            # The API and web view are bound to the loopback address for the same reason.
            $ENGINE run -d --name "$MAILPIT_CONTAINER" \
                --network "$NETWORK" --network-alias mailpit \
                -p "127.0.0.1:${MAILPIT_UI_PORT}:8025" \
                "$MAILPIT_IMAGE" >/dev/null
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
    # Pins the intent above: an unauthenticated SMTP sink must not be reachable from the
    # host, where anything else running would have an open relay. /dev/tcp rather than nc,
    # which is not installed everywhere.
    if timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/1025' 2>/dev/null; then
        die "something is accepting SMTP on 127.0.0.1:1025. Mailpit's SMTP port is meant to
     stay inside the container network — check for a stray -p 1025:1025."
    fi

    ok "SMTP at mailpit:1025 (in-network only; not reachable from the host)"
    ok "API and web view at $MAILPIT_URL"
fi

# ── 6. Release image ─────────────────────────────────────────────────────────

step "Building $SERVER_IMAGE (target: runtime, Release)"
$ENGINE build ${BUILD_FORMAT[@]+"${BUILD_FORMAT[@]}"} \
    --target runtime -t "$SERVER_IMAGE" "$REPO_ROOT" >/dev/null 2>&1 \
    || die "image build failed. To see why: $ENGINE build --target runtime -t $SERVER_IMAGE ."
ok "built"

# ── 7. Auth server ───────────────────────────────────────────────────────────

# The SMTP settings only point at Mailpit when Mailpit is running; otherwise the server keeps
# whatever appsettings.json says, rather than being aimed at a host that does not exist.
# No TLS and no credentials: it accepts anything, and MailKitSmtpSender authenticates only
# when a username is set, so empty values keep the conversation plain.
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
$ENGINE rm -f "$SERVER_CONTAINER" >/dev/null 2>&1 || true

$ENGINE run -d --name "$SERVER_CONTAINER" \
    --network "$NETWORK" --network-alias authserver \
    -p "127.0.0.1:${DIRECT_PORT}:8080" \
    -v "$SERVER_VOLUME":/app/data \
    -v "$SECRETS/signing.pfx":/run/secrets/signing.pfx:ro,z \
    -v "$SECRETS/encryption.pfx":/run/secrets/encryption.pfx:ro,z \
    ${RETIRING_MOUNT[@]+"${RETIRING_MOUNT[@]}"} \
    -e ASPNETCORE_ENVIRONMENT=Staging \
    -e Database__Provider=Postgres \
    -e ConnectionStrings__DefaultConnection="Host=postgres;Port=5432;Database=${POSTGRES_DB};Username=${APP_DB_USER};Password=${APP_DB_PASSWORD}" \
    -e DataProtection__KeyPath=/app/data/keys \
    -e OpenIddict__BlazorClient__BaseUri="$BASE_URI" \
    -e OpenIddict__M2MClient__ClientSecret="$M2M_CLIENT_SECRET" \
    -e OpenIddict__Certificates__Signing__Path=/run/secrets/signing.pfx \
    -e OpenIddict__Certificates__Signing__Password="$CERT_PASSWORD" \
    -e OpenIddict__Certificates__Encryption__Path=/run/secrets/encryption.pfx \
    -e OpenIddict__Certificates__Encryption__Password="$CERT_PASSWORD" \
    ${RETIRING_ENV[@]+"${RETIRING_ENV[@]}"} \
    -e ForwardedHeaders__KnownProxies__0="$PROXY_IP" \
    -e Security__AllowPkceExemptClients="$ALLOW_PKCE_EXEMPT" \
    -e RateLimiting__Enabled="$RATE_LIMITING_ENABLED" \
    -e RateLimiting__Auth__PermitLimit="$RATE_LIMIT_PERMITS" \
    -e RateLimiting__Auth__WindowSeconds="$RATE_LIMIT_WINDOW" \
    ${SMTP_ENV[@]+"${SMTP_ENV[@]}"} \
    -e RefreshTokens__AbsoluteLifetimeSeconds="$REFRESH_ABSOLUTE_SECONDS" \
    -e RefreshTokens__SlidingLifetimeSeconds="$REFRESH_SLIDING_SECONDS" \
    ${RESET_TOKEN_ENV[@]+"${RESET_TOKEN_ENV[@]}"} \
    ${LIFETIME_ENV[@]+"${LIFETIME_ENV[@]}"} \
    -e AdminSeed__Email="$ADMIN_EMAIL" \
    -e AdminSeed__Username=admin \
    -e AdminSeed__Password="$ADMIN_PASSWORD" \
    "${PROVISIONING_ENV[@]}" \
    "$SERVER_IMAGE" >/dev/null
ok "started"

# ── 8. Proxy ─────────────────────────────────────────────────────────────────

step "TLS proxy: $PROXY_CONTAINER ($PROXY_IP)"
$ENGINE rm -f "$PROXY_CONTAINER" >/dev/null 2>&1 || true

$ENGINE run -d --name "$PROXY_CONTAINER" \
    --network "$NETWORK" --ip "$PROXY_IP" \
    -p "127.0.0.1:${HTTPS_PORT}:8443" \
    -v "$REPO_ROOT/staging/nginx.conf":/etc/nginx/conf.d/default.conf:ro,z \
    -v "$SECRETS/tls.crt":/etc/nginx/tls/tls.crt:ro,z \
    -v "$SECRETS/tls.key":/etc/nginx/tls/tls.key:ro,z \
    "$PROXY_IMAGE" >/dev/null
ok "started"

# ── 9. Ready ─────────────────────────────────────────────────────────────────

curl_tls() { curl -s --cacert "$SECRETS/tls.crt" "$@"; }

printf '  waiting for HTTPS'
ready=""
for _ in $(seq 1 "$READY_TIMEOUT"); do
    for c in "$SERVER_CONTAINER" "$PROXY_CONTAINER"; do
        if [ "$($ENGINE inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" != true ]; then
            printf '\n'
            $ENGINE logs --tail 40 "$c" 2>&1 | sed 's/^/     /'
            die "$c exited during startup (logs above)."
        fi
    done
    code="$(curl_tls -o /dev/null -w '%{http_code}' "$BASE_URI/.well-known/openid-configuration" || true)"
    [ "$code" = 200 ] && { ready=yes; break; }
    printf '.'; sleep 1
done
printf '\n'
[ -n "$ready" ] || {
    $ENGINE logs --tail 30 "$SERVER_CONTAINER" 2>&1 | sed 's/^/     /'
    die "no valid discovery document at $BASE_URI within ${READY_TIMEOUT}s (last HTTP ${code:-none})."
}
ok "serving at $BASE_URI"

# ── 10. The production behaviour actually holds ───────────────────────────────
# Each of these is a property Development deliberately relaxes. Checked here so a stack
# that quietly fell back to development behaviour does not report itself as ready.

step "Production-shape checks"

issuer="$(curl_tls "$BASE_URI/.well-known/openid-configuration" \
    | sed -n 's/.*"issuer": *"\([^"]*\)".*/\1/p')"
[ "$issuer" = "$BASE_URI/" ] \
    || die "issuer is '$issuer', expected '$BASE_URI/'. The proxy's forwarded headers are not being honoured."
ok "issuer is $issuer"

direct="$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-Proto: https' \
    "http://localhost:${DIRECT_PORT}/.well-known/openid-configuration" || true)"
[ "$direct" = 400 ] \
    || die "plain HTTP straight to the app with a spoofed X-Forwarded-Proto returned $direct, not 400.
     Forwarded headers are being trusted from someone other than the proxy."
ok "plain HTTP with a spoofed X-Forwarded-Proto is refused (bypassing the proxy)"

env_name="$($ENGINE inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$SERVER_CONTAINER" \
    | sed -n 's/^ASPNETCORE_ENVIRONMENT=//p')"
[ "$env_name" = Staging ] || die "ASPNETCORE_ENVIRONMENT is '$env_name', not Staging."
ok "environment is Staging"

if $ENGINE exec "$SERVER_CONTAINER" sh -c '[ -e /vsdbg ] || [ -d /usr/share/dotnet/sdk ]' 2>/dev/null; then
    die "the image contains a debugger or the .NET SDK — it was not built from the runtime target."
fi
ok "release runtime image (no SDK, no debugger)"

swagger="$(curl_tls -o /dev/null -w '%{http_code}' "$BASE_URI/swagger/index.html" || true)"
[ "$swagger" != 200 ] || die "Swagger is being served — the server is running with development settings."
ok "Swagger is not served"

# CR-16. The version is what matters: it maps onto the CVE list for the exact build. The
# product name survives `server_tokens off;` and would need the headers-more module.
banner="$(curl_tls -I "$BASE_URI/.well-known/openid-configuration" \
    | sed -n 's/^[Ss]erver: *//p' | tr -d '\r')"
case "$banner" in
    *[0-9].[0-9]*) die "the proxy advertises '$banner'. server_tokens off; is missing from staging/nginx.conf." ;;
esac
ok "proxy advertises no version ('${banner:-no Server header}')"

# CR-15. A NUL used to reach the database and come back as a 500 with a stack trace; the only
# acceptable answer is a 400. Checked here because the finding was about what a real request
# does to a real server, and the integration suite runs on SQLite, which does not raise it.
nul="$(curl_tls -o /dev/null -w '%{http_code}' "$BASE_URI/.well-known/openid-configuration?probe=%00" || true)"
[ "$nul" = 400 ] || die "a NUL byte in the query string returned $nul, not 400. NulByteGuard is not in the pipeline."
ok "a NUL byte in the query string is refused with 400"

# The proxy must be new enough to carry the published fixes. `server_tokens off;` means the
# version is not on the wire, which is the point of it -- so this asks the binary. The check
# is a floor and not an equality: a newer image is fine, an older one is the 1.27 situation
# that made this check necessary. sort -V puts the floor first iff the running version is at
# least the floor.
proxy_version="$($ENGINE exec "$PROXY_CONTAINER" nginx -v 2>&1 | sed -n 's|^nginx version: nginx/||p')"
[ -n "$proxy_version" ] || die "could not read the proxy's nginx version."
if [ "$(printf '%s\n%s\n' "$PROXY_MIN_VERSION" "$proxy_version" | sort -V | head -1)" \
     != "$PROXY_MIN_VERSION" ]; then
    die "the proxy is nginx $proxy_version, older than the $PROXY_MIN_VERSION floor. Check https://nginx.org/en/security_advisories.html and raise PROXY_IMAGE -- note that a floating minor tag on an end-of-life branch resolves happily and receives nothing."
fi
ok "proxy is nginx $proxy_version (floor $PROXY_MIN_VERSION)"

# CR-18. TLS 1.2 must offer nothing but forward-secret AEAD suites. Probed in both directions
# on purpose: a proxy that is simply unreachable refuses the weak suite too, so the weak
# refusal only means anything once a strong suite is known to connect. TLS 1.3 is not probed
# — it ignores ssl_ciphers and has no weak suite to offer.
# Prints the negotiated suite, or nothing if the server refused it. Two details here, both of
# which killed this script with no message before they were handled: a refused suite prints
# `Cipher is (NONE)` rather than nothing, and that line is dropped with sed and not `grep -v`,
# which exits 1 when it filters every line away; and openssl exits non-zero on a refused
# handshake, which is the expected outcome for most of these probes, so under
# `set -euo pipefail` the pipeline needs the trailing `|| true`.
tls_suite() {
    openssl s_client -connect "127.0.0.1:$HTTPS_PORT" -tls1_2 -cipher "$1" </dev/null 2>&1 \
        | sed -n 's/^New, .*Cipher is \(.*\)$/\1/p' | sed '/^(NONE)$/d' | head -1 || true
}
[ -n "$(tls_suite ECDHE-RSA-AES128-GCM-SHA256)" ] \
    || die "the proxy would not negotiate ECDHE-RSA-AES128-GCM-SHA256 over TLS 1.2. ssl_ciphers in staging/nginx.conf has excluded every suite this certificate can use."
ok "TLS 1.2 negotiates ECDHE-RSA-AES128-GCM-SHA256"

# Static RSA: no forward secrecy, CBC with SHA-1. If the local openssl has dropped the suite
# from its own build this passes without having asked the server anything — which the strong
# probe above cannot paper over, but is the one gap here.
for weak in AES128-SHA AES256-SHA AES128-SHA256 ECDHE-RSA-AES128-SHA; do
    got="$(tls_suite "$weak")"
    [ -z "$got" ] || die "the proxy accepted $weak over TLS 1.2. ssl_ciphers is missing from staging/nginx.conf, or has been widened."
done
ok "TLS 1.2 refuses static-RSA and CBC/SHA-1 suites"

# Hybrid post-quantum key exchange over TLS 1.3. Two things this check is careful about:
#
# The local openssl has to know the group before its refusal means anything -- an older client
# fails inside SSL_CONF_cmd without sending a byte, which is indistinguishable from a server
# that would not negotiate it. `openssl list -tls-groups` answers that without a handshake.
#
# And it asserts the *negotiated* group rather than a successful connection. `-groups` replaces
# the client's whole list, so the server cannot fall back to a classical group -- but it can
# still negotiate TLS 1.2, which has no hybrid group at all and prints no "Negotiated TLS1.3
# group" line. An empty answer therefore covers both "no shared group" and "not TLS 1.3",
# measured: against an s_server offering only X25519 and P-256 this reads back nothing.
if [ -n "$PROXY_PQ_GROUP" ]; then
    if ! openssl list -tls-groups 2>/dev/null | tr ':' '\n' | grep -qx "$PROXY_PQ_GROUP"; then
        warn "this machine's openssl does not implement $PROXY_PQ_GROUP (needs OpenSSL 3.5+), so the hybrid handshake was NOT checked."
    else
        pq_group="$(openssl s_client -connect "127.0.0.1:$HTTPS_PORT" \
            -groups "$PROXY_PQ_GROUP" </dev/null 2>&1 \
            | sed -n 's/^Negotiated TLS1.3 group: *//p' | head -1 || true)"
        [ "$pq_group" = "$PROXY_PQ_GROUP" ] \
            || die "the proxy negotiated '${pq_group:-nothing}' rather than $PROXY_PQ_GROUP over TLS 1.3.
     Post-quantum key agreement is gone: either the proxy image is older than OpenSSL 3.5, or
     an ssl_ecdh_curve line in staging/nginx.conf has excluded the hybrid group. Traffic
     captured now would be decryptable later, which is not something a later fix repairs."
        ok "TLS 1.3 negotiates $PROXY_PQ_GROUP (hybrid ML-KEM key agreement)"
    fi
fi

# CR-22. A short access-token lifetime is only useful if it is the one the server is actually
# issuing against, and the way that goes wrong is silent: the variable is set, the container
# was not recreated, and every token still lives an hour. `expires_in` in the token response is
# the server's own statement of the lifetime it just used, so this asks it.
#
# The secret is read by curl out of the file rather than passed as an argument: argv is world-
# readable on this machine for as long as the request lasts. --data-urlencode also covers a
# future generator whose alphabet is not URL-safe (today's is base64url, so nothing is escaped).
#
# Client credentials because it needs no browser. There is no equivalent probe for the
# authorization-code lifetime: redeeming a code means driving the login page, so the summary
# warning below is what reports that one.
if [ -n "$ACCESS_TOKEN_SECONDS" ]; then
    expires_in="$(curl_tls -X POST "$BASE_URI/connect/token" \
        -d grant_type=client_credentials -d client_id=m2m-client \
        --data-urlencode "client_secret@$SECRETS/m2m-client-secret" \
        | sed -n 's/.*"expires_in":[[:space:]]*\([0-9]*\).*/\1/p')"
    [ -n "$expires_in" ] \
        || die "the token endpoint returned no expires_in for a client_credentials grant, so the access-token lifetime could not be confirmed."
    # A second can pass between OpenIddict stamping exp and computing expires_in from it, so
    # the response may be a second or two short of the configured lifetime. It must never be
    # longer, and it must not be the one-hour default.
    if [ "$expires_in" -gt "$ACCESS_TOKEN_SECONDS" ] \
        || [ "$expires_in" -lt "$((ACCESS_TOKEN_SECONDS - 2))" ]; then
        die "expires_in is ${expires_in}s but STAGING_ACCESS_TOKEN_SECONDS is ${ACCESS_TOKEN_SECONDS}s.
     The running container is not the one this setting was passed to -- it was not recreated."
    fi
    ok "access tokens expire in ${expires_in}s, as configured (${ACCESS_TOKEN_SECONDS}s)"
fi

# ── Summary ──────────────────────────────────────────────────────────────────

printf '\n\033[1;32m▸ Staging stack ready\033[0m\n'
printf '  auth server   %s   (self-signed: curl --cacert staging/secrets/tls.crt)\n' "$BASE_URI"
printf '  discovery     %s/.well-known/openid-configuration\n' "$BASE_URI"
printf '  admin         %s / password in staging/secrets/admin-password\n' "$ADMIN_EMAIL"
printf '  direct (bypass, should refuse)  http://localhost:%s\n' "$DIRECT_PORT"
if [ "$MAILPIT_ENABLED" = true ]; then
    printf '  mail          %s   (every message the server sends; API at %s/api/v1/messages)\n' \
        "$MAILPIT_URL" "$MAILPIT_URL"
fi
printf '  logs          %s logs -f %s\n' "$ENGINE" "$SERVER_CONTAINER"
printf '  tear down     ./staging/stop.sh   (--purge to delete data and secrets)\n\n'
if [ "$ALLOW_PKCE_EXEMPT" = true ]; then
    warn "PKCE exemptions are ON. Delete the test client when done (PixSmith.PenTesting: ./tools/staging/seed-fixtures.py oidf-client delete)"
    warn "and restart without STAGING_ALLOW_PKCE_EXEMPT."
    printf '\n'
fi
if [ -n "$ROLLOVER" ]; then
    if [ "${ROLLOVER_DID_ROTATE:-}" = yes ]; then
        warn "Signing key ROTATED. The previous key is in staging/secrets/signing-previous.pfx and is published as the retiring key."
    else
        warn "Signing rollover already done; still publishing staging/secrets/signing-previous.pfx as the retiring key."
    fi
    if [ "$ROLLOVER" = prepublish ]; then
        warn "The new certificate is dated one day ahead, so it is published but does NOT sign yet -- restart after that date to switch over."
    fi
    warn "The startup log says which key signs: $ENGINE logs $SERVER_CONTAINER | grep 'signing key'"
    warn "Run without STAGING_SIGNING_ROLLOVER to stop publishing the retiring key (the file is kept)."
fi

if [ -n "$RESET_TOKEN_SECONDS" ]; then
    warn "Password-reset links expire after ${RESET_TOKEN_SECONDS}s, not the production lifetime. Restart without STAGING_RESET_TOKEN_SECONDS to put it back."
    printf '\n'
fi
if [ "$REFRESH_ABSOLUTE_SECONDS" != "$REFRESH_ABSOLUTE_DEFAULT" ] \
    || [ "$REFRESH_SLIDING_SECONDS" != "$REFRESH_SLIDING_DEFAULT" ]; then
    warn "Refresh-token lifetimes are NOT production values: absolute ${REFRESH_ABSOLUTE_SECONDS}s, sliding ${REFRESH_SLIDING_SECONDS}s (production: ${REFRESH_ABSOLUTE_DEFAULT}s / ${REFRESH_SLIDING_DEFAULT}s)."
    warn "Tokens already issued keep the deadline they were stamped with; restart without the overrides and re-authenticate for production behaviour."
    printf '\n'
fi
if [ -n "$ACCESS_TOKEN_SECONDS" ] || [ -n "$AUTH_CODE_SECONDS" ]; then
    warn "Token lifetimes are NOT production values: access ${ACCESS_TOKEN_SECONDS:-3600 (OpenIddict default)}s, authorization code ${AUTH_CODE_SECONDS:-300 (OpenIddict default)}s."
    warn "Nothing here is long enough for ordinary use -- a token or code will expire mid-flow. Restart without STAGING_ACCESS_TOKEN_SECONDS / STAGING_AUTH_CODE_SECONDS to put them back."
    printf '\n'
fi
