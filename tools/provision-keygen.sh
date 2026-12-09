#!/usr/bin/env bash
#
# Generates one operator provisioning keypair (ECDSA P-384).
#
# P-384, not the P-256 this used to generate: a December 2026 NSA advisory urging an immediate
# post-quantum transition was widely read as implying that 256-bit curves are weaker than
# their advertised 128-bit security, and Chrome will distrust P-256 CA keys from 2027-03-15.
# No attack is public and none of this is a demonstrated break — but these are the offline
# human-held keys that gate creating a tenancy, they are the highest-value signatures in the
# system, and they are cheap to replace. The server accepts both curves while holders are
# migrated, and pairs each with its own digest (P-384 signs SHA-384).
#
# Run this on the holder's own machine — ideally offline, ideally onto removable media or a
# hardware token. The private key must never be copied to the server, committed, or pasted
# into a chat. The server only ever receives the public half printed at the end.
#
# Usage:  ./provision-keygen.sh <key-id> <holder name>
# Example: ./provision-keygen.sh ops-alice "Alice Nguyen"
#
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "Usage: $0 <key-id> <holder name>" >&2
  exit 1
fi

KEY_ID="$1"; shift
HOLDER="$*"
PRIVATE="${KEY_ID}.key"
PUBLIC="${KEY_ID}.pub"

if [ -e "$PRIVATE" ]; then
  echo "Refusing to overwrite existing $PRIVATE" >&2
  exit 1
fi

umask 077
openssl ecparam -name secp384r1 -genkey -noout -out "$PRIVATE"
openssl ec -in "$PRIVATE" -pubout -out "$PUBLIC" 2>/dev/null
chmod 400 "$PRIVATE"

CURVE="$(openssl pkey -in "$PRIVATE" -noout -text 2>/dev/null | sed -n 's/^ *NIST CURVE: *//p' | head -1)"

echo
echo "Private key: $PRIVATE  (mode 400 — keep offline, never share)"
echo "Public key:  $PUBLIC"
echo "Curve:       ${CURVE:-unknown}  (provision-sign.sh picks the matching digest)"
echo
echo "Add this entry to the server's TenantProvisioning:Keys configuration:"
echo
python3 - "$KEY_ID" "$HOLDER" "$PUBLIC" <<'PY'
import json, sys
key_id, holder, pub_path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(pub_path) as f:
    pub = f.read().strip()
print(json.dumps({"KeyId": key_id, "Holder": holder, "PublicKey": pub}, indent=2))
PY
