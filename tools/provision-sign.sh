#!/usr/bin/env bash
#
# Signs a tenant-provisioning request with one operator key.
#
# The private key never leaves the machine it lives on. Each holder runs this script
# independently against the SAME nonce, timestamp and body; the resulting signature headers
# are collected and sent together as one request. No single holder can produce a complete
# request alone.
#
# Usage:
#   ./provision-sign.sh <key-id> <private-key.pem> <METHOD> <path> <body-file|-> [nonce] [timestamp]
#
# Example — operator A starts a tenant creation:
#   echo -n '{"name":"Acme Corp","description":"Acme"}' > /tmp/body.json
#   ./provision-sign.sh ops-alice alice.pem POST /api/admin/tenants /tmp/body.json
#
# It prints the nonce and timestamp; operator B signs with those exact values:
#   ./provision-sign.sh ops-bob bob.pem POST /api/admin/tenants /tmp/body.json <nonce> <timestamp>
#
set -euo pipefail

if [ $# -lt 5 ]; then
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
  exit 1
fi

KEY_ID="$1"
KEY_FILE="$2"
METHOD="$(echo "$3" | tr '[:lower:]' '[:upper:]')"
REQ_PATH="$4"
BODY_FILE="$5"
NONCE="${6:-$(head -c 24 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')}"
TIMESTAMP="${7:-$(date -u +%s)}"

if [ "$BODY_FILE" = "-" ]; then
  BODY="$(cat)"
else
  BODY="$(cat "$BODY_FILE")"
fi

# The signature digest is decided by the key's curve, not chosen here: the server pairs
# P-256 with SHA-256 and P-384 with SHA-384, and refuses the other combinations. Signing a
# P-384 key's requests with SHA-256 would verify nowhere and look like a bad key.
CURVE="$(openssl pkey -in "$KEY_FILE" -noout -text 2>/dev/null | sed -n 's/^ *NIST CURVE: *//p' | head -1)"
case "$CURVE" in
  P-256) DIGEST=sha256 ;;
  P-384) DIGEST=sha384 ;;
  "")    echo "Could not read a NIST curve from $KEY_FILE — is it an EC private key?" >&2; exit 1 ;;
  *)     echo "$KEY_FILE is on $CURVE. The server accepts P-256 and P-384 only." >&2; exit 1 ;;
esac

# The BODY hash is SHA-256 for every signer regardless of curve, because all signers on one
# request must sign byte-identical canonical payloads — a per-signer digest would make a
# mixed-curve quorum impossible. It is part of the v1 canonical format; changing it means
# bumping the version string on both sides.
BODY_HASH="$(printf '%s' "$BODY" | openssl dgst -sha256 -hex | awk '{print $NF}')"

# Canonical payload — must match ProvisioningSignature.BuildPayload exactly.
PAYLOAD="$(printf 'PIXSMITH-TENANT-PROVISION-v1\n%s\n%s\n%s\n%s\n%s' \
  "$METHOD" "$REQ_PATH" "$NONCE" "$TIMESTAMP" "$BODY_HASH")"

SIGNATURE="$(printf '%s' "$PAYLOAD" \
  | openssl dgst "-$DIGEST" -sign "$KEY_FILE" \
  | openssl base64 -A)"

cat <<EOF
Key curve: $CURVE (signed with ${DIGEST^^})
Nonce:     $NONCE
Timestamp: $TIMESTAMP

  Give the nonce and timestamp above to the other signer(s) — every signature on a
  request must cover identical values.

Headers for this signer:

  -H 'X-Provision-Nonce: $NONCE' \\
  -H 'X-Provision-Timestamp: $TIMESTAMP' \\
  -H 'X-Provision-Signature: $KEY_ID:$SIGNATURE'
EOF
