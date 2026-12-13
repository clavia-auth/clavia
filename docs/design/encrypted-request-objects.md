# Design: encrypted request objects (JWE)

**Status:** built · **Date:** 2026-12-13 · **Issue:** clavia-auth/clavia#380 ·
**Specifications:** RFC 9101 §6.1 (encrypted request objects), RFC 7516 (JWE), RFC 7518 §4.3 (RSA-OAEP), §5.2, §5.3
(content encryption), RFC 7517 §4.2 (`use: enc`), RFC 8725 §3.1 and §3.11, OpenID Connect Core §6.1 and Discovery §3,
OpenID Connect Dynamic Client Registration §2 (`request_object_encryption_alg`, `request_object_encryption_enc`)

## 1. Summary

A client can sign its authorization requests (`docs/design/signed-authorization-requests.md`, built), but anybody who
sees a signed object can read it. Pushed to `/oauth2/par` it travels over an authenticated TLS channel, which is
enough for most deployments. Sent by value to `/oauth2/authorize` it passes through the browser, its history and every
proxy's log; and some deployments' policies ask for request contents to be encrypted end to end whatever the channel.

An **encrypted request object** is a JWE (RFC 7516) whose payload is the signed request object (RFC 9101 §6.1: "signed
then encrypted"). The client encrypts it to a public key this server publishes in its JWKS (`use: enc`); this server
decrypts it, then reads the signed object it contains exactly as today.

### Goals

- An encryption key of this server's own, published in the JWKS with `use: enc` and rotated like the signing keys
  (next, active, retired), on every key backend (`postgres` and the KMSs), never extractable through a port.
- A JWE request object accepted wherever a signed one is: in a push to `/oauth2/par` and by value at
  `/oauth2/authorize`, decrypted and then verified by the existing door (`ReadRequestObject`).
- Per client, `request_object_encryption_alg` and `request_object_encryption_enc` (OpenID Connect Registration §2), in
  the Management API and dynamic registration.
- Discovery says what is true: `request_object_encryption_alg_values_supported` and
  `request_object_encryption_enc_values_supported`.

### Not in scope

- **Encrypted ID tokens, userinfo answers or authorization responses** (JARM): other directions, other keys.
- **ECDH-ES key agreement**: question 2.
- **An unsigned object inside a JWE.** It proves nothing about who wrote it, and accepting one would let encryption
  stand in for a signature (§2).

## 2. Decisions

| Topic | Decision | Why (the alternatives rejected) |
|---|---|---|
| Which key | **A key of its own**: an RSA 3072 encryption key for request objects, beside the token signing keys, not the SAML service provider's encryption key | The SAML key would work (RSA-OAEP with SHA-256, every backend), but one key would then serve two protocols, rotate on SAML's schedule (`CLAVIA_SAML_KEY_OVERLAP_DAYS`) and be published in two places. One key, one purpose (RFC 8725 §3.1's spirit; the SAML design §2's own rule). The machinery is reused, not the key |
| Key management | Like the signing keys: **next → active → retired**, in the same table with a `use` of `enc`, the same backends (`CLAVIA_SIGNING_BACKEND`), a `kid` that is the RFC 7638 thumbprint. Published: active and next (so clients can encrypt to the next one ahead of a rotation); retired keys decrypt for a grace and are not published | A client caches the JWKS (an hour, `PublishSigningKeys::CACHE_MAX_AGE`) and may encrypt to the key it fetched: an object encrypted to a key just retired must still be read. Publishing a retired key would invite new objects to it |
| The port | **Decrypt, never fetch the key**: a port that unwraps a content-encryption key with the key a `kid` names, as `TokenSigner` signs and SAML's `ServiceProviderKeys::decryptKey()` decrypts | A port returning a private key could only be implemented by backends that let key material into memory, which excludes the KMSs (CLAUDE.md, *Signing keys*) |
| Key algorithm | **`RSA-OAEP-256` only** (RSAES-OAEP with SHA-256 and MGF1-SHA-256) | It is what every KMS decrypts (AWS `RSAES_OAEP_SHA_256`, GCP `RSA_DECRYPT_OAEP_3072_SHA256`, Azure `RSA-OAEP-256`), and the strongest RSA key transport JOSE names. Never `RSA1_5` (RFC 8725 §3.2: Bleichenbacher). `RSA-OAEP` with SHA-1 (question 1) and ECDH-ES (question 2) are left out |
| Content encryption | **`A256GCM`, `A128GCM`, `A256CBC-HS512` and `A128CBC-HS256`** | All four are authenticated (RFC 7518 §5.2, §5.3): the CBC ones carry an HMAC checked before anything is decrypted, so they are not SAML's unauthenticated CBC (the SAML design refuses that). `A128CBC-HS256` is the default of several relying-party libraries |
| Signed inside | The payload is a **compact JWS** (`cty: JWT`, or a payload of three base64url parts): anything else is `invalid_request_object` | RFC 9101 §6.1 allows an unsigned object inside a JWE; this server does not. `require_signed_request_object` keeps meaning signed |
| Where | **At `/oauth2/par` and by value at `/oauth2/authorize`**, as signed objects are | The same door reads both. By value is where encryption matters most: it is the object that passes through the browser. Question 3 asks whether to bound by value further |
| Per client | `request_object_encryption_alg` and `request_object_encryption_enc` **pin** what a client's JWE uses, when set; unset, any accepted one. **No "require encrypted" flag** | OIDC Registration §2 defines the two as what the client "may use", not a requirement, and no specification defines a requirement. Over PAR, encryption adds nothing TLS does not; a client that wants its requests unreadable in the browser pushes them |
| Order of checks | The **client is identified first** (the outer `client_id`, authenticated at PAR), then the JWE's header (`alg`, `enc`, `kid`, the client's pins), **then** one decryption, then the signed object as today | A decryption is a private-key operation, and with a KMS a network call: nothing anybody sends reaches it before the cheap checks. A `kid` naming no key this server holds stops before any decryption |
| Abuse bound | A failed decryption counts against the client address in the sign-in throttle (`LoginThrottle`, as a refused SAML response does), which refuses before decrypting once reached | By value, anybody can send a JWE naming any client. Without a bound, a stream of them would cost a private-key operation each, and with a KMS a billed call |
| No oracle | Every failure, from the header to the signature inside, is one `invalid_request_object` after the same steps; a content key that will not unwrap is replaced by a random one and the decryption goes on to fail its tag (RFC 7516 §11.5) | Whether the key unwrapped must not show in the answer or its time (RFC 7516 §11.5, RFC 8725 §3.2) |
| Size | The JWE is held to the existing 32 KiB (`ReadRequestObject::MAX_BYTES`), and so is the JWS it contains | Nothing grows: a JWE is larger than its payload, so a JWS that fits once encrypted fits once decrypted |

## 3. Settings

| Setting | Default | Range | Why |
|---|---|---|---|
| `CLAVIA_ENCRYPTION_KEY_GRACE_DAYS` | 7 | 1–90 | How long a retired encryption key still decrypts: past any client's JWKS cache, and past a request held behind a sign-in (a day at most) |
| `CLAVIA_ENCRYPTION_KEY_REF` | — | | With a remote backend: the key version request objects are encrypted to (an asymmetric decryption key, RSA 3072 or 4096, OAEP SHA-256) |
| `CLAVIA_ENCRYPTION_NEXT_KEY_REF` | — | | With a remote backend: the next one, published ahead of a rotation |
| `CLAVIA_ENCRYPTION_RETIRED_KEY_REFS` | — | | With a remote backend: retired versions that still decrypt |

The remote references are checked at boot as the signing references are (`Bootstrap\RemoteSigningKeys`): a provider's
form, an alias refused (exit 78), no provider called. With `postgres` they are refused, and keys are made by commands.

## 4. Model

### Domain

- `Domain\Oidc\EncryptionKey` (with `EncryptionKeyStatus` and `EncryptionJwk`), an aggregate of its own beside
  `SigningKey`: **next → active → retired**, at most one active and one next key (the database enforces both, as for
  signing); an encryption key is RSA 3072, published as `use: enc`, `alg: RSA-OAEP-256`, and a retired one decrypts
  until `decrypts_until`. (As built, #395: apart from the signing keys rather than a `use` on them; see §11.)
- `Domain\OAuth2\RequestObject\EncryptionAlgorithm` (enum `RSA-OAEP-256`) and `ContentEncryption` (enum `A256GCM`,
  `A128GCM`, `A256CBC-HS512`, `A128CBC-HS256`), each with its JOSE name. Discovery reads `cases()`.
- `Client` gains `?EncryptionAlgorithm $requestObjectEncryptionAlgorithm` and `?ContentEncryption
  $requestObjectEncryption`.
- `RequestObjectRefusal` gains `decryption` (one reason for every decryption failure, for the log) and `unsigned`
  (a JWE whose payload is not a JWS); `encrypted` goes.

### Application

- Port `RequestObjectDecrypter`: `decrypt(string $jwe, list<EncryptionAlgorithm>, list<ContentEncryption>):
  string|RequestObjectRefusal`: the header read and checked (`alg`, `enc`, `kid` of an `enc` key this server holds,
  no `zip`, which RFC 8725 §3.6 warns about), the content key unwrapped through `ServerKeys::decryptKey()`, the
  content decrypted and authenticated, the payload returned. One adapter, `JoseRequestObjectDecrypter`, on
  `web-token/jwt-library`'s content decryption with the key unwrapping done by the port below.
- Port `EncryptionKeys` (the signing side is `TokenSigner`): `publicKeys()` for the JWKS, and `decryptKey(string $kid,
  string $encryptedKey): string`, RSA-OAEP-256, `DecryptionFailed` whatever went wrong. `PostgresEncryptionKeys` is the
  one class that opens an encryption key's private half; with a KMS, `RemoteEncryptionKeys` has the provider decrypt
  through the decryption keys SAML has, `RemoteDecryptionKey` and its three, generalised out of `Saml` into
  `Signing\Remote` (#396); a KMS deployment naming no key has `NoEncryptionKeys`.
  Port `EncryptionKeyStore` makes, locks, saves and lists them (`postgres` only), as `SigningKeyStore` does.
- `ReadRequestObject`, step 2: a five-part object is decrypted first (`RequestObjectDecrypter`, with the client's
  pins), counted in the throttle on failure, then its payload is the signed object read as today.
- Key lifecycle use cases: `GenerateEncryptionKeys` (the plural: `GenerateEncryptionKey` is `secrets:generate-key`'s),
  `PrepareNextEncryptionKey`, `RotateEncryptionKey` (promote the next, retire the active for the grace, make a new next,
  in one transaction), `ListEncryptionKeys`, `PublishEncryptionKeys`.

### Adapters

- `PostgresEncryptionKeyStore` makes the keys (RSA 3072, sealed under `encryption-key:<kid>`); the JWKS lists the
  active and next keys after the signing keys (`PublishEncryptionKeys`), with `use: enc` and `alg: RSA-OAEP-256`, and
  no `x5c` (a certificate says nothing a relying party needs about an encryption key).
- Console: `encryption-keys:generate [--next]`, `encryption-keys:rotate`, `encryption-keys:list`; the Management API
  as for signing keys (`GET /api/v1/encryption-keys`, `POST …/rotate`, `POST …/next`; `read:signing_keys`,
  `create:signing_keys`), `409` with a remote backend.

### Migrations

- `oidc_encryption_keys` (`0065`): `kid`, the public JWK, the sealed private key, the status, its dates and
  `decrypts_until`, with one-active and one-next unique indexes. `oidc_signing_keys` is untouched.
- `oauth2_clients` gains `request_object_encryption_alg` and `request_object_encryption_enc`, each `NULL` or one of its
  values.

## 5. Flows

### 5.1 Keys

`encryption-keys:generate` makes an active `enc` key and a next one when there is none (with `postgres`); with a KMS the
operator names the references. `encryption-keys:rotate` promotes the next key, retires the active one for
`CLAVIA_ENCRYPTION_KEY_GRACE_DAYS`, and makes a new next one. The JWKS then lists, after the signing keys, the active and
next encryption keys. A retired key decrypts until its grace ends, and is never published.

### 5.2 A request object, read

`ReadRequestObject`, for parameters carrying `request` (today's steps, a new second one):

1. `request` with `request_uri`, or sent twice, is `invalid_request`; the object is at most 32 KiB.
2. **A five-part object is a JWE.** Once the address has reached the throttle, `invalid_request_object` unread.
   Otherwise `RequestObjectDecrypter::decrypt()` with the client's pins (or every accepted algorithm): its header names
   an accepted `alg` and `enc`, a `kid` of an `enc` key this server holds (active, next, or retired within its grace),
   and no `zip`; the content key unwraps; the content authenticates. Any failure is `invalid_request_object`
   (`decryption`), counted against the address. The payload must be a compact JWS (`unsigned` otherwise); it is the
   object from here on.
3. The client's keys, the verification and the claims, as today.

### 5.3 Registering what a client encrypts with

`POST` and `PATCH /api/v1/clients[/{id}]` take `request_object_encryption_alg` (`RSA-OAEP-256`) and
`request_object_encryption_enc` (one of the four), each nullable. Dynamic registration takes them under both policies,
and the answers echo them, as for the other request object members.

## 6. Interfaces

- **JWKS**: the active and next encryption keys, `use: enc`, `alg: RSA-OAEP-256`.
- **Discovery**: `request_object_encryption_alg_values_supported: ["RSA-OAEP-256"]`,
  `request_object_encryption_enc_values_supported: ["A256GCM", "A128GCM", "A256CBC-HS512", "A128CBC-HS256"]`.
- **`docs/openapi/authorization-server.yaml`**: the JWE form of `request` at PAR and authorize, the two discovery
  members, the registration members.
- **`docs/openapi/management-api.yaml`**: the two client members; the encryption key operations.
- **Guides**: *Getting a token*'s signed requests section gains encrypting one; `docs/PRODUCTION.md` gains the
  encryption key's rotation and, with a KMS, the key's purpose (`ENCRYPT_DECRYPT`, OAEP SHA-256).
- **Dashboard**: the two members on an application's Keys tab, and the encryption keys beside the signing keys. Issues
  in clavia-dashboard once the slices land.

## 7. Security rules

- **Signed inside, always.** A JWE carrying anything but a JWS is refused; encryption never stands in for a
  signature.
- **No private key leaves its backend**: the port decrypts a content key and returns it, as signing returns a
  signature.
- **No oracle**: one answer and the same steps for every failure; a content key that does not unwrap goes on with a
  random one (RFC 7516 §11.5).
- **No decryption before the cheap checks**, and none past the throttle: a forged JWE costs a header check, or at most
  one private-key operation per address within the throttle.
- **Never `RSA1_5`, never `zip`, never a `kid` this server does not hold.**
- **A sig key never decrypts, an enc key never signs**: the use is checked by the backend's one class that opens a key.

## 8. Tests

- **Unit**: the algorithms and refusals (`alg`, `enc`, `kid`, `zip`, the pins, unsigned inside), `ReadRequestObject`
  with a fake decrypter (the throttle, the order of checks), the key lifecycle rules per use.
- **Contract**: `RequestObjectDecrypterContract` on real JWEs made by a test client with each `enc`, encrypted to a key
  of the store, and the attacks: `RSA1_5`, `dir`, a `kid` this server does not hold, a swapped ciphertext, a bad tag, a
  `zip` header, an unsigned payload. Run against the adapter, as the verifier's contract is.
- **Integration**: `PostgresSigningKeyStore` making and sealing `enc` keys, the per-use unique indexes; the remote
  decryption against the providers' recorded answers, as SAML's KMS decryption keys are tested today.
- **Acceptance**: a JWE pushed and by value, through sign-in, yields a code for the signed object inside; a retired key
  within its grace still decrypts and not after; the throttle stops decrypting; the JWKS and discovery.
- **End to end**: one scenario encrypting a signed object to the key the JWKS publishes, and pushing it.

## 9. Slices

1. **Encryption keys.** Their own table, the migration, keys made, rotated, listed and published with `postgres`, the
   console commands and the Management API operations, `EncryptionKeys::decryptKey()` for `postgres`.
   *Done when* the JWKS publishes an active and a next encryption key that rotate, and a content key encrypted to either
   is unwrapped by the port.
2. **Remote encryption keys.** The `CLAVIA_ENCRYPTION_*` references, checked at boot, and `decryptKey()` through each KMS.
   *Done when* a content key encrypted to a KMS key is unwrapped there, and the JWKS publishes it.
3. **Encrypted request objects.** `RequestObjectDecrypter` and its contract, `ReadRequestObject`'s second step with the
   throttle, discovery, the authorization server's document and the guide. *Done when* a JWE carrying a signed object
   is read at PAR and by value, and every refusal is one `invalid_request_object`.
4. **What a client encrypts with.** The two client members in the Management API and dynamic registration, enforced by
   `ReadRequestObject`. *Done when* a client that pinned them is refused a JWE using others.

Slices 2 and 3 depend on slice 1; slice 4 on slice 3.

## 10. Open questions

1. **`RSA-OAEP` (SHA-1) beside `RSA-OAEP-256`?** Some relying-party libraries default to it, and every KMS decrypts it
   too. *Recommendation:* no. OAEP with SHA-1 is not broken, but one algorithm is one less to get wrong, and a client
   library that offers `RSA-OAEP` offers `RSA-OAEP-256`. Add it if a client cannot.
2. **ECDH-ES key agreement?** Smaller keys and faster, but AWS KMS alone offers ECDH (`DeriveSharedSecret`); Google Cloud
   KMS and Azure Key Vault do not, so it would exist on `postgres` only. *Recommendation:* no, for the backends' sake.
3. **JWE by value at all, or only pushed?** By value is where encryption hides something from the browser; it is also
   where anybody can make this server decrypt. With the throttle and the order of checks, *recommendation:* both.
4. **One rotation for both uses?** `keys:rotate` could rotate the signing and the encryption keys together.
   *Recommendation:* apart. They answer to different audiences (relying parties verifying tokens, clients encrypting
   requests), and a compromise of one is no reason to rotate the other.

## 11. Settled

The open questions were settled as recommended when the design was merged: `RSA-OAEP-256` alone, no ECDH-ES, a JWE by
value and pushed, and the encryption keys rotated apart from the signing keys.

Two choices were made while building slice 1 (#395):

- **A table of their own** (`oidc_encryption_keys`), not a `use` column on `oidc_signing_keys`. With one table, every
  query of the signing keys (the JWKS, the active key, rotation, revocation) would need a filter on `use`, and one
  forgotten would let an encryption key sign or be published as a signing key. Apart, no query can reach the wrong kind.
- **`EncryptionKeys`** names the port, not `ServerKeys`: it serves the encryption keys alone, as `TokenSigner` serves
  the signing keys.

Slice 3 (#397) added one reason to `RequestObjectRefusal`, `throttled`, for a JWE refused unread because its address is
past its throttle, so the log tells it from one that did not decrypt. That throttle, `RequestObjectThrottle`, is
a counter of its own rather than the sign-in throttle's §5.2 named: an object by value is a GET any page can make a
visitor's browser send, so sharing the counter would let a hostile page lock its visitors out of signing in. Every
refusal once a JWE is opened counts, the signed object's own included, since anybody can encrypt a badly signed
object to the public key. And `seed-dev` makes the encryption keys
as it makes a signing key, so a development server and the end-to-end stack read a JWE.

Slice 2 (#396) takes the remote keys from the signing backend's provider, a built-in KMS only (a backend of the
operator's own keeps no encryption key), and `CLAVIA_ENCRYPTION_KEY_REF` is optional there: unset, nothing is
published, as before. A provider that cannot be read takes the encryption keys out of the JWKS and leaves the signing
keys, so a KMS outage on one key never stops tokens verifying. The keys' public halves are cached by reference beside
the signing keys' (`PublicKeyCache`), and `OaepDigest` moved out of the SAML port, as the decryption keys did.
