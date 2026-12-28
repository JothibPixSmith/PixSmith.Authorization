#!/usr/bin/env bash
# Boots a built runtime image the way production does — Production environment, real X.509
# token certificates, a supplied M2M secret — and checks that it actually serves.
#
#   .github/scripts/smoke-test-image.sh <image-ref>
#
# A successful `docker build` says nothing about whether the image starts: a missing secret, a
# certificate that will not load or a migration that throws all build fine and die at boot.
#
# Everything here is throwaway: certificates and secrets are generated per run and the
# container uses SQLite inside itself. CONTAINER_ENGINE=podman works too.
set -euo pipefail

IMAGE="${1:?usage: $0 <image-ref>}"
ENGINE="${CONTAINER_ENGINE:-docker}"
PORT="${SMOKE_PORT:-18080}"
NAME="pixsmith-smoke-$$"
WORK="$(mktemp -d)"

cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        echo "::group::Container log"
        "$ENGINE" logs "$NAME" 2>&1 | tail -n 200 || true
        echo "::endgroup::"
    fi
    "$ENGINE" rm -f "$NAME" >/dev/null 2>&1 || true
    rm -rf "$WORK"
    exit "$status"
}
trap cleanup EXIT

fail() { echo "::error::smoke test: $*" >&2; exit 1; }

# ── Throwaway secrets ────────────────────────────────────────────────────────
CERT_PASSWORD="$(openssl rand -hex 16)"
token_cert() {
    local name="$1" usage="$2"
    openssl req -x509 -newkey rsa:3072 -nodes -days 2 \
        -keyout "$WORK/$name.key.pem" -out "$WORK/$name.crt.pem" \
        -subj "/CN=PixSmith smoke $name" -addext "keyUsage=critical,$usage" 2>/dev/null
    openssl pkcs12 -export -inkey "$WORK/$name.key.pem" -in "$WORK/$name.crt.pem" \
        -out "$WORK/$name.pfx" -passout "pass:$CERT_PASSWORD"
}
token_cert signing digitalSignature
token_cert encryption keyEncipherment
chmod 644 "$WORK"/*.pfx   # readable by whatever user the image runs as

# ── Start ────────────────────────────────────────────────────────────────────
# KnownNetworks 0.0.0.0/0 trusts X-Forwarded-Proto from anyone. That is exactly what the
# server refuses to do by default, and is acceptable only because this container is
# reachable from the runner's loopback alone and is deleted at the end.
"$ENGINE" run -d --name "$NAME" \
    -p "127.0.0.1:$PORT:8080" \
    -v "$WORK:/run/secrets:ro,Z" \
    -e ASPNETCORE_ENVIRONMENT=Production \
    -e Database__Provider=Sqlite \
    -e "ConnectionStrings__DefaultConnection=Data Source=/app/data/auth.db" \
    -e DataProtection__KeyPath=/app/data/keys \
    -e "OpenIddict__BlazorClient__BaseUri=https://localhost:$PORT" \
    -e "OpenIddict__M2MClient__ClientSecret=$(openssl rand -base64 32)" \
    -e OpenIddict__Certificates__Signing__Path=/run/secrets/signing.pfx \
    -e "OpenIddict__Certificates__Signing__Password=$CERT_PASSWORD" \
    -e OpenIddict__Certificates__Encryption__Path=/run/secrets/encryption.pfx \
    -e "OpenIddict__Certificates__Encryption__Password=$CERT_PASSWORD" \
    -e ForwardedHeaders__KnownNetworks__0=0.0.0.0/0 \
    "$IMAGE" >/dev/null

BASE="http://127.0.0.1:$PORT"
HTTPS=(-H "X-Forwarded-Proto: https")

echo "Waiting for $IMAGE to serve discovery…"
for _ in $(seq 1 60); do
    [ "$("$ENGINE" inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = "true" ] \
        || fail "container exited during startup"
    if curl -fsS "${HTTPS[@]}" "$BASE/.well-known/openid-configuration" -o "$WORK/discovery.json" 2>/dev/null; then
        break
    fi
    sleep 2
done
[ -s "$WORK/discovery.json" ] || fail "discovery document not served within 120s"

# ── Checks ───────────────────────────────────────────────────────────────────
issuer="$(jq -r '.issuer // empty' "$WORK/discovery.json")"
[ -n "$issuer" ] || fail "discovery document has no issuer"
echo "✓ discovery served, issuer $issuer"

# Fetch the advertised JWKS path, not a hard-coded one, against our own port.
jwks_uri="$(jq -r '.jwks_uri' "$WORK/discovery.json")"
jwks_path="/${jwks_uri#*://*/}"
curl -fsS "${HTTPS[@]}" "$BASE$jwks_path" -o "$WORK/jwks.json" \
    || fail "JWKS not served at $jwks_path"
keys="$(jq '.keys | length' "$WORK/jwks.json")"
[ "$keys" -ge 1 ] || fail "JWKS publishes no keys"
echo "✓ JWKS publishes $keys key(s)"

# Without the forwarded HTTPS header the request is plain HTTP, which OpenIddict refuses
# outside Development. Being served here would mean the image is not running as Production.
plain="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/.well-known/openid-configuration")"
[ "$plain" != "200" ] || fail "plain HTTP was served discovery (HTTP 200): transport security is off"
echo "✓ plain HTTP refused (HTTP $plain)"

# Matches the key labelled [signs], not merely any 3072-bit key in the JWKS. The log goes to a
# file first: `logs | grep -q` fails under pipefail, because grep exits at the first match and
# the writer dies of SIGPIPE.
"$ENGINE" logs "$NAME" > "$WORK/container.log" 2>&1
grep -q 'Token signing key \[signs\]: .*3072 bits' "$WORK/container.log" \
    || fail "startup log does not report a 3072-bit signing key"
echo "✓ signing with the supplied 3072-bit certificate"

echo "Smoke test passed."
