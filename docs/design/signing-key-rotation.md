# Design: signing key rotation, a next key and revocation

**Status:** proposed · **Date:** 2026-12-12 · **Issues:** clavia-auth/clavia#362 (a next key),
clavia-auth/clavia#363 (rotate and revoke), and the dashboard's clavia-auth/clavia-dashboard#125 ·
**Specifications:** RFC 7517 §5 (JWK Set), OpenID Connect Core 1.0 §10.1.1 (rotation of asymmetric
signing keys), RFC 9068 (JWT access tokens), RFC 7662 (introspection)

## 1. Summary

Clavia signs ID tokens, logout tokens and JWT access tokens with one active key. Rotating it
(`keys:rotate`, `POST /api/v1/signing-keys/rotate`) makes a new key and signs with it at once; the
replaced key stays in the JWKS for a grace period (twice the longest token lifetime plus a day), so
every token it signed keeps verifying. Two needs are not met:

- **Relying parties that do not refetch the JWKS.** OpenID Connect Core §10.1.1 asks a relying party
  to refetch on an unknown `kid`, and most do. Some pin keys or certificates by hand (a gateway, a
  SaaS integration, an older SAML-minded stack), or cache the JWKS on a schedule. To them a rotation
  is an outage until someone updates their configuration. They need the next key **published before
  it signs**, so it can be added ahead of time.
- **A key that may be compromised.** A retired key keeps verifying for the whole grace period, a
  forged token included. An operator needs to **withdraw a key at once**, and Clavia to stop
  honouring what it signed.

This design adds both, as two halves of one rotation model:

- a **next key**: made ahead of time, published in the JWKS with its certificate, never used to
  sign a token; a rotation promotes it and makes a new one;
- **revocation**: a key taken out of the JWKS at once, and everything Clavia recorded that it signed
  refused; with **rotate and revoke**, the operation for a key that may be compromised.

### Goals

- Three places in the rotation, **next → active → retired**, and a fourth, **revoked**, that a
  retired key can be sent to early.
- The next key in the JWKS with its certificate (#364), from the moment it is made.
- Rotation promotes the next key, retires the active one as today, and makes a new next key.
- Revoking a retired key, and rotating and revoking in one operation, on the Management API and the
  shell, audited.
- The remote backends (AWS KMS, Google Cloud KMS, Azure Key Vault, a custom key) able to publish a
  next key too, configured as their active and retired keys are.
- The dashboard's three pieces of #125 on top: the next key in the list, the red **Rotate and
  revoke**, the certificate dialog.

### Not in scope

- **Rotating on a schedule.** A rotation is an operator's act; a cron job can call the API. A
  schedule is a separate feature.
- **Revocation for keys held at a provider.** Clavia does not choose those keys: the operator takes
  a reference out of `CLAVIA_SIGNING_RETIRED_KEY_REFS` and disables the key version at the provider.
  The API answers `409` there, as rotation does.
- **Ending sessions on a revocation.** A revoked key's tokens are refused; the sessions they came
  from carry on, and their next tokens are signed by the new key (§10.2).
- **Reaching relying parties faster than their JWKS cache.** A relying party that cached the JWKS
  keeps a revoked key until its copy expires (`PublishSigningKeys::CACHE_MAX_AGE`, an hour). Nothing a
  server says can reach into a cache; the dashboard and the document say so (§7).

## 2. Decisions

| Topic | Decision | Why (the alternatives rejected) |
|---|---|---|
| The places | `SigningKeyStatus` gains **`next`** and **`revoked`**: `next → active → retired`, and `retired → revoked` (or `active → revoked` within *rotate and revoke*). At most one next key and one active key (unique partial indexes, as today's one active) | One model for both issues. The SAML keys already rotate next → current → retired (docs/design/saml-connections.md §2); token keys follow the same words where they can. Revoked is a place of its own, not a flag on retired: a revoked key is never published again, whatever its window said |
| What a next key does | **Published, never signs a token.** It is in the JWKS (after the active key) with its certificate, and in the list. `TokenSigner::sign()` refuses it as it refuses a retired key | Publishing ahead is the whole point; signing with it before the rotation would defeat it, since a relying party that had not added it yet would refuse the token |
| When there is a next key | **Always, once one exists**: `keys:generate` makes the active key and a next key; every rotation makes a new next key. A server upgraded with an active key and no next key gets one when the operator asks: **Prepare next key** (`POST /api/v1/signing-keys/next`, `create:signing_keys`, `keys:generate --next`), or at its first rotation, which then switches at once, as today. Never on its own | A next key that is sometimes there would make "rotate" mean two different things. Nothing creates a key by itself (CLAUDE.md, "Nothing creates a key on first use"): a key that appears by accident is one nobody knows to back up. A migration cannot make one anyway (SQL cannot generate a key). The upgrade note and the dashboard say how to get one (§10.1) |
| Rotation | **Promote the next key**: the active key retires (grace unchanged), the next key becomes active, a new next key is made. Without a next key (the upgrade case), a fresh key becomes active, as today, and a next key is made. One transaction, the active and next keys locked first. **No minimum** age for the next key before it is promoted | What Auth0 calls "Rotate key", and what OIDC Core §10.1.1 describes. A relying party caching the JWKS refetches it on an unknown `kid` (§10.1.1); one that pins keys updates by hand, on a schedule no minimum could match. The list and the dashboard show how long the next key has been published, for the operator to judge (§10.3) |
| Certificates of a next key | The next key **signs its own certificate**, through a narrow method, `TokenSigner::signCertificate()`, which accepts the active or the next key and **only a DER `SEQUENCE`** (first byte `0x30`); `sign()` stays the active key's alone | #364 builds a key's certificate the first time it is asked for while the key is active, because only the active key signs. A relying party that pins certificates needs the next key's *before* it is active. Opening `sign()` to the next key would let it sign tokens; a method that signs only something no JWS signing input can be (base64url never starts with `0x30`) keeps the invariant "only the active key signs a token" exact |
| Revoking | **Retired keys only**, by `kid`. A revoked key leaves the JWKS **at once** (`published_until` becomes now), keeps its row (`revoked_at`), and is never published again | The active key cannot be revoked alone: there would be no key to sign with. Revoking the active key is *rotate and revoke* (next row). Rows are kept as today, so the list can still say which key a stored token named |
| Rotate and revoke | One operation: a **fresh** key becomes active (made now, never the next key), the active key is **revoked**, and the next key is **revoked and replaced** too. Nothing waits | If the active key may be compromised, whatever exposed it (a backup with the encryption key, a host) exposed the next key as well: both are sealed in the same table under the same key. Promoting the next key would hand the attacker a key that is still trusted. Auth0's "Rotate & Revoke" makes the same choice for the active key |
| What Clavia refuses | Everything it **recorded** under the revoked key: **JWT access tokens** it signed (recorded by digest; introspection answers `active: false`, userinfo refuses them, the Management API stops accepting them), found by a new `signing_kid` column, and for tokens issued before it, by the key's active window. **ID tokens** presented back (`id_token_hint`) fail on their own: they are verified against the published keys | Clavia resolves its own tokens from its database, not by their signature, so leaving the JWKS is not enough there. Recording the `kid` makes the match exact; the window (one active key at a time, enforced by the database) covers rows written before the column existed |
| Refresh tokens and sessions | **Untouched.** Refresh tokens are opaque, sessions are held by digest, and the next access and ID tokens they bring are signed by the new key. The confirmation names the sessions, for an operator who wants to end them too | A compromised signing key exposes neither: it signs, it does not authenticate a session. Revoking every refresh token would sign out every person and every application at once, which is a separate decision the operator can take (§10.2) |
| Scope | **`delete:signing_keys`**, for revoking and for *rotate and revoke*; rotating stays `create:signing_keys` | Revoking is the destructive act, as `delete:initial_access_tokens` revokes an initial access token. An operator who may rotate on a schedule need not be able to break every relying party's tokens |
| Remote backends | A **next key** is a reference too: `CLAVIA_SIGNING_NEXT_KEY_REF`, published and certified, never signing a token. Rotation stays the operator's act at the provider: the next reference becomes `CLAVIA_SIGNING_KEY_REF`, the old one moves to the retired list, a new next one is named. Revocation: take the reference out, and disable it at the provider. Both operations answer `409` there, as rotation does today | The provider keeps the keys, and Clavia never creates or deletes one there; configuration is how those keys are named today. A key version disabled at the provider stops signing anyway |
| Audit | `signing_key.rotated` gains the next key; new **`signing_key.revoked`** (the `kid`, whether within a rotation). Never key material | Revocation is the most consequential act on keys; the trail must show who did it and when |
| Order in the JWKS | **Active, next, then retired** newest first | Some libraries take the first key when a token has no `kid`; it must be the one that signs |
| Order in the list | **Next, active, retired, revoked**, each newest first; **every** revoked key is listed, as every retired key is today | The order the rotation moves keys in, as the hosted providers show it. Auth0 lists the last three revoked keys; the table holds a handful of rows, and the list is what says which key a stored token named (§10.4) |

## 3. Settings

| Setting | Default | Range | Why |
|---|---|---|---|
| `CLAVIA_SIGNING_NEXT_KEY_REF` | none | a key version reference of the configured remote backend, checked like `CLAVIA_SIGNING_KEY_REF` (an alias refused, exit 78) | The next key of a remote backend: published and certified, never signing a token. Refused with the `postgres` backend, whose next key is in its table |

No setting for `postgres`: its next key lives in `oidc_signing_keys`.

## 4. Model

### Domain

- `SigningKeyStatus`: `Next`, `Active`, `Retired`, `Revoked`.
- `SigningKey`:
  - `prepare(PublicJwk, now)` makes a next key (no dates but `createdAt`);
  - `activate()` on a next key makes it active (`activatedAt`, new; for a key made active at once it
    is its `createdAt`);
  - `retire(now, grace)` as today;
  - `revoke(now)`: a retired key, or the active key within *rotate and revoke*, becomes revoked,
    `revokedAt = now`, `publishedUntil = now`; revoking a revoked key changes nothing;
  - `isPublishedAt(now)`: next, active, or retired within its window; never revoked;
  - `reconstitute()` checks the dates against the place, as today.
- `SigningKeyRevoked` (event): the `kid`, whether it was within a rotation.
- `SigningKeyRotated` gains `next` (the new next key) and `revoked` (true within *rotate and revoke*).

### Application

- Port `SigningKeyStore`: `create(algorithm, status, now)` (a next or an active key),
  `lockNext()` beside `lockActive()`, `lockByKid(kid)` for revoking.
- Port `TokenSigner`: `signCertificate(SigningKeyReference, string $tbsCertificate): string`, the
  active or the next key, a DER `SEQUENCE` only (`SigningFailed` otherwise). `publicKeys()` includes
  the next key, after the active one.
- Port `AccessTokenRepository`: `revokeSignedBy(kid, activeFrom, activeUntil, now)`.
- Use cases:
  - `RotateSigningKey` promotes, as in §5.1;
  - `RotateAndRevokeSigningKey` (§5.2), `RevokeSigningKey` (§5.3);
  - `GenerateSigningKey` makes the next key too; `PrepareNextSigningKey` (`keys:generate --next`)
    makes one when there is none.
- `SelfSignedSigningKeyCertificates` (#364) certifies the next key through `signCertificate()`.

### Migrations

1. `oidc_signing_keys`: the status check gains `next` and `revoked`; `activated_at` and `revoked_at`
   columns; a unique partial index on `status = 'next'` beside the one on `'active'`; the dates'
   check rewritten per place. Existing rows: `activated_at = created_at`.
2. `oauth2_access_tokens`: `signing_kid varchar(64)`, null for opaque tokens and for JWTs issued
   before it; an index on it.

## 5. Flows

### 5.1 Rotate (`keys:rotate`, `POST /api/v1/signing-keys/rotate`, `create:signing_keys`)

1. In one transaction: lock the active key, then the next key.
2. The active key retires for the grace period, as today.
3. The next key, if there is one, becomes active; otherwise a fresh key is made active (the upgrade
   case).
4. A new next key is made.
5. `SigningKeyRotated` (active, retired, next), committed with the change.
6. After the commit, the new active key's certificate is built if it has none (it has, if anything
   asked while it was next), and the new next key's.

Refusals: a remote backend, `409`; the encryption key unavailable, `503`, nothing written.

### 5.1.1 Prepare a next key (`keys:generate --next`, `POST /api/v1/signing-keys/next`, `create:signing_keys`)

For a server upgraded with an active key and no next key.

1. Lock the next key. One already: `409` ("there is a next key: rotate to promote it").
2. A next key is made and certified (§2, *Certificates of a next key*).

Refusals: a remote backend, `409`; the encryption key unavailable, `503`, nothing written.

### 5.2 Rotate and revoke (`keys:rotate --revoke`, `POST /api/v1/signing-keys/rotate` with `{"revoke": true}`, `delete:signing_keys` as well)

1. In one transaction: lock the active key, then the next key.
2. A **fresh** key is made active.
3. The active key is **revoked**: out of the JWKS at once.
4. The next key, if any, is **revoked**, and a new next key is made.
5. Every JWT access token recorded under a revoked key is revoked (`revokeSignedBy`, by
   `signing_kid`, or by issuance within the key's active window when it has none).
6. `SigningKeyRotated` with `revoked: true`, and one `SigningKeyRevoked` per key.

Refusals: a token lacking `delete:signing_keys`, `403` naming it; a remote backend, `409`; no active
key, `409` ("nothing to revoke: generate a key").

### 5.3 Revoke a retired key (`keys:revoke <kid>`, `POST /api/v1/signing-keys/{kid}/revoke`, `delete:signing_keys`)

For a key found compromised after it was rotated away normally.

1. Lock the key by `kid`. Unknown, `404`.
2. Active or next: `409`, naming *rotate and revoke* instead. Revoked already: `200`, nothing changes
   (idempotent).
3. Retired: revoked, out of the JWKS at once; its JWT access tokens revoked as in §5.2 step 5.
4. `SigningKeyRevoked`.

## 6. Interfaces

### Management API (`docs/openapi/management-api.yaml`)

- `SigningKey.status`: `next | active | retired | revoked`; new `activated_at` (null for a next
  key) and `revoked_at` (null unless revoked).
- `GET /api/v1/signing-keys`: the order of §2.
- `POST /api/v1/signing-keys/rotate`: an optional body `{"revoke": boolean}`; the answer gains
  `next` (the new next key) and `revoked` (the keys revoked, empty unless asked).
- `POST /api/v1/signing-keys/{kid}/revoke`: new, `delete:signing_keys`, answers the key.
- `POST /api/v1/signing-keys/next`: new, `create:signing_keys`, makes a next key when there is none
  and answers it; `409` when there is one already, and on a remote backend.
- `ManagementPermission::DeleteSigningKeys` (`delete:signing_keys`), registered by
  `management-api:register` like every scope.

### JWKS

The next key, with `x5c` and `x5t#S256`, after the active key. A revoked key never.

### Shell

`keys:list` shows the next and revoked keys, and how long the next key has been published;
`keys:rotate --revoke`; `keys:revoke <kid>`; `keys:generate --next`.

### Dashboard (clavia-auth/clavia-dashboard#125)

- The keys table shows **Next**, **Active**, **Retired** and **Revoked**, in the order of §2.
- **Rotate key** says the next key takes over and a new one is made, and how long the next key has
  been published.
- With no next key (after an upgrade): "No next key: rotating switches at once", and a **Prepare next
  key** button.
- **Rotate and revoke**, red, under `delete:signing_keys`, through `ConfirmAction` with a typed
  confirmation: it says that every token the current key signed stops verifying at Clavia at once
  and at relying parties within an hour, that the next key is replaced too, and that sessions carry
  on, with a link to them for an operator who wants to end them.
- **Revoke** in a retired key's row menu, same confirmation.
- **View certificate** in every published key's row menu (the PEM, both fingerprints, copy and
  download), already possible from #364.
- The dashboard asks for every scope the contract lists, so `delete:signing_keys` must be registered
  on the Clavia it signs in to (`management-api:register`) before it is deployed.

## 7. Security rules

- **Only the active key signs a token.** The next key signs its own certificate only, through
  `signCertificate()`, which takes a DER `SEQUENCE` and nothing else: no JWS signing input
  (base64url text) can pass for one. Tested both ways.
- **A revoked key is never published again**, and never signs: the domain refuses to reactivate one,
  the store's checks refuse the row, and `publicKeys()` never lists one.
- **Clavia refuses what it recorded under a revoked key** in the same transaction as the revocation:
  there is no window in which introspection still answers `active: true`.
- **Rotate and revoke never promotes the next key**, which may be exposed by the same compromise.
- **Relying parties are told the truth**: a revoked key leaves the JWKS at once, but a relying party
  that cached it keeps it until its cache expires, at most `CACHE_MAX_AGE` (an hour) for one that
  honours `Cache-Control`. The document, the dashboard's confirmation and the guide say so.
- **No key material** in an answer, a log line or an audit event, as today.

## 8. Tests

- **Domain**: the places and their moves; reconstitution refusing contradictory dates; a revoked key
  never published; revoking twice changes nothing.
- **Use cases** (doubles): rotation promotes and makes a next key; the upgrade case switches at once
  and makes one; rotate and revoke makes a fresh key, revokes the active and next keys and their JWT
  access tokens; revoking an active or next key is refused; events.
- **Signer contract**, both backends: `sign()` refuses the next key; `signCertificate()` signs a DER
  `SEQUENCE` with the active or next key and refuses anything else and any other key.
- **Integration**: the store's indexes (a second next key refused), `revokeSignedBy` by `kid` and by
  window.
- **Acceptance**: the JWKS lists active, next and retired in order, each with `x5c`; preparing a next
  key once, and `409` the second time; a rotation
  promotes the next key without a new `kid` appearing in tokens before it; rotate and revoke takes
  both keys out of the JWKS and introspection answers `active: false` for a JWT access token signed
  before; an `id_token_hint` signed by a revoked key is refused at end-session; the scopes; `409` on
  a remote backend; the audit events.
- **Remote**: `CLAVIA_SIGNING_NEXT_KEY_REF` published and certified through a custom backend, never
  signing a token; an alias refused at boot.
- **End to end** (`test/e2e`): rotate and revoke through the Management API, then the JWKS and
  introspection seen from outside.

## 9. Slices

1. **The next key (`postgres`).** Domain places `next` and `activated_at`; the migration; generate
   and rotate as in §5.1; `signCertificate()` on `PostgresTokenSigner`, and the next key certified;
   the JWKS and list orders; the API's `status` and `activated_at`, the rotation's `next`,
   `POST /api/v1/signing-keys/next`; `keys:list`, `keys:generate --next`; the upgrade note; CLAUDE.md and
   the guides.
   *Done when* a rotation promotes the key the JWKS already showed, with its certificate.
2. **The next key for remote backends.** `CLAVIA_SIGNING_NEXT_KEY_REF`, checked at boot;
   `RemoteTokenSigner::signCertificate()`; `docs/PRODUCTION.md` §4's rotation steps.
   *Done when* a custom backend's next key is published and certified, and never signs a token.
3. **Revocation.** The `revoked` place and `revoked_at`; `signing_kid` on access tokens and
   `revokeSignedBy`; rotate and revoke, revoke a retired key; `delete:signing_keys`; the audit event;
   the shell commands; the API; the guides and the upgrade note (`management-api:register`).
   *Done when* rotate and revoke takes the keys out of the JWKS and Clavia refuses their JWT access
   tokens and ID token hints at once.
4. **The dashboard** (clavia-auth/clavia-dashboard#125), after the release carrying slices 1 and 3:
   the places, *Rotate and revoke*, *Revoke*, and the certificate dialog.

## 10. Questions settled

Agreed with the maintainer on the design's pull request (clavia-auth/clavia#368), each as recommended:

1. **A server upgraded with no next key** gets one only when asked: **Prepare next key**
   (`POST /api/v1/signing-keys/next`, `keys:generate --next`), or at its first rotation, which then
   switches at once. Never made on its own.
2. **Rotate and revoke leaves sessions and refresh tokens alone.** A signing key authenticates no
   session; the confirmation links to the sessions for an operator who wants to end them too.
3. **No minimum age** before a next key is promoted. The list and the dashboard show how long it has
   been published.
4. **Every revoked key stays listed**, as retired keys are.
