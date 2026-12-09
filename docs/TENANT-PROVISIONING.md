# Tenant Provisioning

Creating a tenancy is the highest-privilege operation this server exposes: a tenancy is the
unit that everything else attaches to, so an attacker who can mint one has established a
foothold that looks legitimate to every downstream application. It is therefore the one
operation that **cannot be performed by software**.

## The rule

> No application identity can provision a tenancy under any circumstances. A tenancy is
> created only when a named human submits the request from an interactive session **and** a
> quorum of operators, holding key material distributed to them physically, have each signed
> that exact request offline.

Two independent controls enforce this, and both must pass:

| Control | Answers | Defeated only by |
|---|---|---|
| **Human-principal check** | "Did a person initiate this, or did a program?" | Stealing an admin's interactive session |
| **M-of-N signature quorum** | "Did the required operators approve *this specific* request?" | Stealing M private keys from M different humans |

Neither is sufficient alone, which is the point. A stolen admin token gets you nothing without
the keys. A stolen key gets you nothing without a human session and a second key holder.

---

## What is protected

Every mutating tenant operation:

| Endpoint | Gated |
|---|---|
| `POST /api/admin/tenants` | ✅ |
| `PUT /api/admin/tenants/{id}` | ✅ |
| `DELETE /api/admin/tenants/{id}` | ✅ |
| `POST /api/admin/tenants/{id}/activate` | ✅ |
| `POST /api/admin/tenants/{id}/deactivate` | ✅ |
| `GET /api/admin/tenants` | ❌ — reading the registry does not confer control |

Delete is gated alongside create deliberately. An attacker who can delete a tenancy and
recreate it under their own control has taken the registry just as effectively as one who can
create at will, so gating creation alone would be a half-measure.

---

## Why the public keys are not in the database

`TenantProvisioning:Keys` is bound from configuration — appsettings, environment, user-secrets,
or your secret store — and never from the database.

A registry whose trust anchor is stored inside the registry is not protected. If the enrolled
public keys lived in a table, anyone who reached the database (SQL injection, a leaked
connection string, a restored backup, a careless migration) would simply insert their own
public key and then sign anything they liked, and every signature check would pass and every
audit entry would look correct. Putting the anchor in configuration means bypassing the control
requires compromising the deployment pipeline itself.

The same reasoning is why this is not a "disable" flag. There is no setting that turns the
check off. If fewer usable keys are configured than `RequiredSignatures`, provisioning is
**denied** — an unconfigured server refuses to provision rather than falling back to
"an admin token is good enough."

---

## Setting it up

### 1. Each operator generates their own keypair

Run this **on the holder's own machine**, ideally offline. The private key must never be
copied to the server, committed, emailed, or pasted into chat.

```bash
./tools/provision-keygen.sh ops-alice "Alice Nguyen"
```

This writes `ops-alice.key` (private, mode 400 — hers alone) and `ops-alice.pub`, and prints
the config entry to hand back. Only the public half ever leaves her machine.

**The key is on NIST P-384**, and the server pairs each accepted curve with its own digest:

| Curve | Digest its signatures must use | Status |
|---|---|---|
| P-384 (`secp384r1`) | SHA-384 | What `provision-keygen.sh` generates |
| P-256 (`secp256r1`) | SHA-256 | Still accepted, for holders not yet migrated |
| anything else | — | Refused, including other 256-bit curves and P-521 |

`provision-sign.sh` reads the curve out of the key file and picks the digest itself, so a
holder never chooses. A P-384 key signing SHA-256 digests is refused rather than accepted as a
weaker signature: it would look like a completed migration without being one.

Two notes on the shape of that rule. The check is an allowlist of curve **OIDs**, not a key
size — until this change it was `KeySize != 256`, which mandated P-256 only as long as nobody
brought a different 256-bit curve, and which would have accepted a `secp256k1` key as an
authorization to create a tenancy. And the **body** digest in the canonical payload stays
SHA-256 for every signer whatever their curve, because all signers on one request must sign a
byte-identical string; moving it to SHA-384 means bumping the `PIXSMITH-TENANT-PROVISION-v1`
version string on both sides, which is worth doing once no P-256 key is left.

Hand the private key to its holder the way the threat model demands: on removable media,
in person, or generated on a hardware token that never exports it. If two "independent"
signers received their keys over the same Slack thread, you have one key, not two.

### 2. Enrol the public keys on the server

```jsonc
"TenantProvisioning": {
  "RequiredSignatures": 2,
  "MaxClockSkewSeconds": 300,
  "Keys": [
    {
      "KeyId": "ops-alice",
      "Holder": "Alice Nguyen",
      "PublicKey": "-----BEGIN PUBLIC KEY-----\nMFkwEwYH...\n-----END PUBLIC KEY-----"
    },
    {
      "KeyId": "ops-bob",
      "Holder": "Bob Chen",
      "PublicKey": "-----BEGIN PUBLIC KEY-----\nMFkwEwYH...\n-----END PUBLIC KEY-----"
    }
  ]
}
```

PEM or bare base64 SPKI are both accepted. Keys may carry `NotBefore` / `NotAfter` for planned
rotation, and `Disabled: true` to revoke a holder immediately.

**Enrol at least one more key than `RequiredSignatures`.** With exactly two keys and a
threshold of two, one operator on leave or one lost laptop means nobody can provision anything.
Three keys at a threshold of two is the smallest configuration that is both safe and operable.

`Holder` is recorded in the audit log. Make it a person's name, never a team or a role — the
entire value of this control is that it names individuals who can be asked what they approved.

### 3. Replacing a key, and the move to P-256 → P-384

Both curves are accepted at once precisely so this can happen **one holder at a time**. These
keys are held offline by separate humans; a migration that required all of them to reissue
simultaneously would not happen, and refusing P-256 before they had would lock everyone out of
a control that fails closed — tenancy creation has no other path.

For each holder, in any order and at any pace:

1. The holder runs `./tools/provision-keygen.sh ops-alice-2026 "Alice Nguyen"` on their own
   machine and hands back the new public half. **Use a new key id**; reusing the old one makes
   the audit trail ambiguous about which key approved what.
2. Enrol the new key *alongside* the old one, then confirm the server sees it (below).
3. Once a request has been signed with the new key, remove the old entry, or set
   `Disabled: true` on it to keep the id resolvable in audit records.

The server names every key's curve at startup, so there is one place to look for how far the
migration has got and whether anything is broken:

```
Tenant provisioning: 3 of 3 enrolled keys can sign (ops-alice=P-384, ops-bob=P-256,
                     ops-carol=P-256); 2 signatures required.
Tenant provisioning: 2 key(s) still on P-256 — ops-bob, ops-carol. P-384 is preferred; …
```

That log is also the only warning you get for a **key that cannot be used at all** — one that
is unparseable, or on a curve the server refuses. Such a key never counts toward the quorum,
and because provisioning fails closed the result is a request refused in exactly the words a
forged signature gets. Without the startup line the obvious suspect is the signing script,
which is the wrong place to look.

Why P-384 at all: a December 2026 NSA advisory urging an immediate post-quantum transition was
widely read as implying 256-bit curves are weaker than their advertised 128-bit security, and
Chrome will distrust P-256 CA keys from 2027-03-15. No attack is public and nothing here is a
demonstrated break. These are simply the highest-value signatures in the system and the
cheapest keys in it to replace — and note that P-384 is *not* post-quantum either. It buys
classical margin while the standards for post-quantum signatures settle; moving to ML-DSA
later is a third entry in the curve table above, by which time this rollover will have been
rehearsed.

---

## Making a provisioning request

### What gets signed

```
PIXSMITH-TENANT-PROVISION-v1
POST
/api/admin/tenants
<nonce>
<unix-timestamp>
<sha256-hex of the exact request body bytes>
```

Every field that determines the effect of the request is covered. Change the tenant name, the
HTTP verb, or the target id, and the signatures stop verifying. A signature therefore authorizes
**one specific action**, not "whatever the bearer wants" — it cannot be captured and redirected.

### The flow

**Alice** starts. She writes the exact body bytes that will be sent and signs them:

```bash
printf '%s' '{"name":"Acme Corp","description":"Acme tenancy"}' > body.json
./tools/provision-sign.sh ops-alice ops-alice.key POST /api/admin/tenants body.json
```

It prints a nonce, a timestamp, and her signature header.

**Bob** signs the same body with Alice's nonce and timestamp — he should read the body first,
because that is the entire point of him being a second signer:

```bash
./tools/provision-sign.sh ops-bob ops-bob.key POST /api/admin/tenants body.json <nonce> <timestamp>
```

**An administrator** submits both signatures from their interactive session:

```bash
curl -X POST https://localhost:7100/api/admin/tenants \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -H "X-Provision-Nonce: $NONCE" \
  -H "X-Provision-Timestamp: $TIMESTAMP" \
  -H "X-Provision-Signature: ops-alice:$SIG_ALICE" \
  -H "X-Provision-Signature: ops-bob:$SIG_BOB" \
  --data-binary @body.json
```

Use `--data-binary`, not `-d`. The body is hashed byte-for-byte; `-d` strips newlines and will
silently produce a body that does not match what was signed.

The whole exchange must complete inside `MaxClockSkewSeconds` (default 300). This is a
coordination window, not a security boundary — the single-use nonce is what actually stops
replay — but it does mean the operators need to be signing at roughly the same time, which is
itself a useful property.

---

## What each defence stops

| Attack | Result | Why |
|---|---|---|
| Machine token with `admin` scope creates a tenancy | **403** | Client-credentials tokens carry no `role` claim and their subject is a client ID, not a user |
| Compromised admin token, no signatures | **403** | Quorum unsatisfied |
| One operator acts alone | **403** | 1 of 2 signatures |
| Same key presented twice | **403** | Quorum counts *distinct* key IDs |
| Unenrolled key signs | **403** | Key ID not in the configuration anchor |
| Attacker claims a real key ID with their own private key | **403** | Signature verifies against the enrolled public key |
| Valid request captured and replayed | **403** | Nonce is single-use, enforced by a unique index |
| Valid signatures redirected at a different body or verb | **403** | Body hash, method, and path are inside the signed payload |
| Attacker sends garbage to burn a coordinated nonce | Nonce survives | Nonces are consumed only after signatures verify |
| Admin's role revoked, token still valid | **403** | Role is re-checked against the store, not read from the token |

Every one of these is covered by a test in
`tests/PixSmith.Authorization.UnitTests/Services/ProvisioningAuthorizerTests.cs`, and all were
additionally exercised against a live server over HTTP.

---

## Audit

Every attempt, authorized or denied, writes an `AuditLogs` row:

```
tenant.provision.authorized | POST /api/admin/tenants — Signed by: ops-alice, ops-bob
tenant.provision.denied     | POST /api/admin/tenants — This provisioning nonce has already been used.
```

Because signatures are over the request content, the audit trail is more than a log entry: given
the body and the enrolled public keys, you can prove after the fact which individuals approved a
specific tenancy. Retain the request bodies alongside the log if you need that property to hold
in a dispute.

---

## Consequences you should know about

**The admin UI can no longer change tenants.** The Blazor Tenants page can still list them, but
create / edit / delete / activate now return 403 and the page explains why. Producing signatures
in a browser would require the private keys to reach the browser, which would defeat the control.
If you want a smoother workflow, the right shape is a UI that *prepares* the canonical payload
and displays the nonce and timestamp for operators to sign offline — never one that signs.

**Rotation is a config change plus a restart.** Set `NotAfter` on the outgoing key, add the new
one, deploy. Keep the retired key enrolled but `Disabled` rather than deleting the entry, so old
audit records still resolve to a named holder.

**This does not protect the OIDC client registry.** `POST /api/admin/oidc-apps` is still governed
only by the `AdminAccess` policy, which a machine token holding `admin` scope satisfies. If
registering a client is comparable in blast radius to creating a tenancy in your threat model —
and it may well be, since a client is how an application gets tokens — the same
`[RequireProvisioningSignature]` attribute can be applied to those endpoints. That is a
deliberate decision left to you, not an oversight.

**The password grant is gone.** It used to weaken this control: the human check verifies a real
user with a live `Admin` role, and a token obtained through the password grant satisfied that
while being exactly the grant a program can perform with stored credentials. The server no longer
supports it. `debug/provision.sh` and `staging/provision.sh` use the device authorization grant,
so obtaining the administrator's token now *requires* a person at a browser — which is the same
property the signature quorum exists to guarantee.
