# Design: signed authorization requests (JAR)

**Status:** built · **Date:** 2026-12-13 · **Issue:** clavia-auth/clavia#378 ·
**Specifications:** RFC 9101 (JWT-Secured Authorization Request), RFC 9126 (pushed authorization
requests), RFC 7591 §2 (`jwks`, `jwks_uri`), RFC 7517 (JWK), RFC 8725 (JWT best current
practices), OpenID Connect Core §6, FAPI 2.0 Message Signing §5.3 and Security Profile §5.4.1
(both Final, 2025)

## 1. Summary

A client cannot sign its authorization request today. `/oauth2/authorize` and `/oauth2/par`
refuse a `request` parameter (`request_not_supported`) and any `request_uri` but a pushed
request's, and discovery says `request_parameter_supported: false`.

PAR already keeps the parameters off the front channel, but nothing proves afterwards that the
client wrote them: the request is as good as whoever held the client's secret at that moment,
and nobody can show later what the client asked for. A **request object** (RFC 9101) is the
authorization request as a JWT the client signs with a key only it holds. The server verifies
it against the client's registered public keys and uses its claims, and only its claims, as the
request's parameters.

### Goals

- Clients register public keys: `jwks` (a JWK Set held by Clavia, §5.1) and `jwks_uri` (one
  Clavia fetches, §5.5), through the Management API and dynamic registration.
- A signed request object in a push to `/oauth2/par` (RFC 9126 §3, FAPI 2.0 Message Signing
  §5.3.1), and by value at `/oauth2/authorize` (RFC 9101 §5.1).
- A per-client `require_signed_request_object` (RFC 9101 §10.5), so a client's requests come
  signed or not at all, and a per-client `request_object_signing_alg`.
- Discovery says what is true: `request_parameter_supported: true`,
  `request_object_signing_alg_values_supported`, `require_signed_request_object: false`.

### Not in scope

- **Encrypted request objects** (RFC 9101 §6.1, JWE): next, in #380, with a design of its own
  (server encryption keys and their rotation). This design leaves the place for it (§5.2 step 2).
- **`request_uri` by reference to the client's own URL** (OIDC Core §6.2, RFC 9101 §5.2):
  `request_uri_parameter_supported` stays `false`. The by-reference form here is PAR, which
  makes Clavia fetch nothing on a request's say-so.
- **FAPI 2.0 as a whole.** Its Security Profile also requires client authentication by
  `private_key_jwt` or mTLS (§5.3.2.1), which Clavia does not offer. The client keys of §4 are
  what `private_key_jwt` needs, so it becomes a small follow-up (a new issue, not this one).
- **JARM** (signed authorization responses).

## 2. Decisions

| Topic | Decision | Why (the alternatives rejected) |
|---|---|---|
| Where | **At `/oauth2/par` and at `/oauth2/authorize` by value** | PAR is where FAPI wants it (Message Signing §5.3.1) and where nothing travels through the browser. By value at the authorization endpoint is RFC 9101 §5.1 and OIDC Core §6.1, which relying parties without PAR use. The same reader serves both, so the second costs one call |
| Which parameters count | **Only the object's** (RFC 9101 §6.3). The outer `client_id` must equal the object's `client_id` claim. Every other outer parameter is ignored, as the pushed-request path ignores them already | OIDC Core §6.1 used to merge the two sets, letting the unsigned half add what the signed half left out. RFC 9101 closed that, and Clavia already refuses a request whose plain parameters might say something other than its signed half (`Authorize`'s doc comment) |
| Issuer and audience | `iss` **required**, equal to the client id. `aud` **required**: the issuer, or an array containing it | RFC 9101 §4 says SHOULD. RFC 9126 §3 lets the server require `iss`. FAPI Message Signing §5.3.1 requires `aud`. Without `aud`, an object meant for another server would be accepted here |
| Lifetime | `nbf` and `exp` **required**. `exp` is at most 60 minutes after `nbf`, `nbf` at most 60 minutes in the past and 30 s in the future, and `exp` still ahead | FAPI Message Signing §5.3.1, applied to every client: an object without `exp` is good forever to whoever copies it. One rule, not a profile switch (§10, 2) |
| Explicit type | `typ` is `oauth-authz-req+jwt`, **or absent**. Any other value is refused | RFC 8725 §3.11 and RFC 9101 §10.8 recommend the type, and FAPI §5.3.1 requires accepting it. OIDC Core's request objects carry none, and most relying-party libraries still send none. The only JWTs a client signs with these keys are request objects (Clavia has no `private_key_jwt` yet), so nothing else can be passed off as one. Once `private_key_jwt` exists, a client assertion is told apart by its required claims (`sub`, no `response_type`) (§10, 4) |
| Algorithms | `ES256`, `Ed25519` and `EdDSA` (the Ed25519 key), `RS256`. **Never `none`, never a MAC, not PS256** | Asymmetric only (RFC 9101 §6.2, RFC 8725 §3.1). PS256 costs about a second of CPU per verification in `web-token/jwt-library`'s pure-PHP RSA-PSS (dpop.md §11). At the authorization endpoint anyone can send an object naming a client with an RSA key, so PS256 would hand out a second of CPU per request. ES256 and EdDSA meet FAPI (Security Profile §5.4.1) (§10, 1) |
| Algorithm per client | `request_object_signing_alg` (RFC 7591 / OIDC Registration): when set, every object must use it. When unset, any accepted algorithm that matches the key's type | The registered value pins the algorithm, so a key that verifies under several cannot be used under another (RFC 8725 §3.1) |
| Key selection | The header's `kid` names the key. Without a `kid`, the client must hold exactly one key that suits the algorithm | Trying keys in turn would multiply the work an attacker can cause, and makes `kid` meaningless |
| Signed or not | Unsigned requests stay accepted, unless the client is registered with **`require_signed_request_object`** (off by default). Then an unsigned request is `invalid_request` at `/oauth2/par` (RFC 9126 §2.3) and at `/oauth2/authorize` | RFC 9101 §10.5. Combined with `require_pushed_authorization_requests`, it gives FAPI's shape: everything pushed, and everything signed |
| Unsigned objects | `alg: none` is `invalid_request_object`, like any other algorithm not accepted | RFC 9101 §6.2 and §10.5. An unsigned object proves nothing, and accepting one would make `require_signed_request_object` a matter of spelling |
| Replay | **No `jti` cache.** `jti` is not required and not checked | Replaying an object proves nothing new. At PAR the replayer must authenticate as the client. At the authorization endpoint it is a request URL, as a plain request URL is today, and the code it yields is bound to the client's PKCE challenge and redirect URI. Lifetime bounds it. A cache would be one more Redis key per request for no property |
| Where a by-value object goes | An object accepted at `/oauth2/authorize` is **held as a pushed request** (`PushedAuthorizationRequestStore`), and the endpoint goes on as if it had come by `request_uri` | A request held for sign-in, consent or a step-up is resumed by replaying its parameters in the address bar (`AuthorizationRequest::resumption()`), unless it was pushed. Resuming a signed request as plain parameters would lose its signature, and a client requiring signed requests would be refused its own resumed request |
| Remembering it was signed | `PushedAuthorizationRequest` gains `bool $signed`, kept when the request is re-pushed | `require_signed_request_object` is checked again when the `request_uri` is used: the setting may have been switched on during the push's lifetime |
| An object that fails | **Shown to the person, never redirected** | Until the object verifies, its `redirect_uri` is somebody's claim, and the outer one is to be ignored (RFC 9101 §6.3). Redirecting either would make a forged object an open redirector. This is step 1's rule: an untrusted redirect URI is never redirected to |
| Client keys | `jwks` (held) or `jwks_uri` (fetched), **never both** (RFC 7591 §2). Public keys only: RSA of at least 2048 bits, EC P-256, OKP Ed25519. At most ten keys and 16 KiB. `kid` unique within the set. `use` absent or `sig` | Each key type matches an accepted algorithm, and nothing else is kept. A private member is refused, never stripped: a client that sends its private key has leaked it, and should be told |
| `jwks_uri` | Fetched through `OutboundUrlPolicy` (https, global addresses, checked at registration and at fetch), 64 KiB at most, cached for an hour, fetched again on a `kid` the cached set lacks, at most once a minute per client | `IdTokenVerifier`'s rule for an upstream provider's keys. The once-a-minute bound stops a stream of objects with made-up `kid`s from making Clavia fetch on every request |
| Dynamic registration | Accepts `jwks`, `request_object_signing_alg` and `require_signed_request_object` under both policies (protected and open). `jwks_uri` only under the protected one | Keys bring no privilege: they only let the client sign its own requests. dynamic-client-registration.md §1 left them out because nothing used them. A `jwks_uri` makes Clavia fetch a URL, so an initial access token must stand behind it (§10, 5) |

## 3. Settings

None. The lifetimes are FAPI's, the algorithms a fixed list, and every switch is per client.

## 4. Model

### Domain

- `Domain\Client\ClientJwk` (value object): one public key as registered: `kty` (`RSA`, `EC`
  with `crv: P-256`, `OKP` with `crv: Ed25519`), its public members, an optional `kid`, `use` and
  `alg`. `fromArray()` refuses a private member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k`, `oth`), an
  RSA modulus under 2048 bits, another curve or key type, and `use` other than `sig`.
  `suits(RequestObjectAlgorithm)`. Kept as the member array it came as, sorted.
- `Domain\Client\ClientJwks` (value object): one to ten `ClientJwk`, `kid`s unique, at most
  16 KiB as JSON. `keyFor(?string $kid, RequestObjectAlgorithm): ?ClientJwk`: the key the `kid`
  names if it suits the algorithm; without a `kid`, the only key that suits it, or none.
- `Domain\Client\ClientKeySource`: `ClientJwks` or a `jwks_uri` (`Url`, https), never both. It arrives with
  `jwks_uri` (slice 4): until then the client holds `?ClientJwks $jwks`.
  `Client` gains `?ClientKeySource $keys`, `?RequestObjectAlgorithm $requestObjectAlgorithm`
  and `bool $requiresSignedRequestObject`. The rule: requiring signed requests needs keys
  (`InvalidValue`, a `422` at `/require_signed_request_object`).
- `Domain\OAuth2\RequestObject\RequestObjectAlgorithm` (enum): `ES256`, `Ed25519`, `EdDSA`,
  `RS256`, each with the key type it takes. Discovery reads `cases()`.
- `Domain\OAuth2\RequestObject\RequestObjectClaims` (value object): what a verified object says.
  `check(ClientId $outer, string $issuer, DateTimeImmutable $now): ?RequestObjectRefusal` holds
  every non-cryptographic rule of §2 in one place (as `ProofRequirement` does for DPoP): `iss`,
  `aud`, `client_id`, `nbf`, `exp`, no `request` or `request_uri` claim (RFC 9101 §4).
  `parameters(): RequestParameters`: the claims as parameters, without the JWT's own (`iss`,
  `aud`, `exp`, `nbf`, `iat`, `jti`). A string claim is a parameter. An integer is one only for
  `max_age`, written as its decimal string. Any other number, an array, an object or a boolean
  is a refusal: every authorization parameter Clavia reads is a string, and `claims` is not
  supported (`claims_parameter_supported: false`).
- `RequestObjectRefusal` (enum): `malformed`, `unknown_key`, `bad_signature`, `algorithm`,
  `type`, `issuer`, `audience`, `client_id`, `lifetime`, `nested_request`, `parameter`. Logged,
  never sent.
- `PushedAuthorizationRequest` gains `bool $signed`.

### Application

- Port `RequestObjectVerifier`: `verify(string $jws, ClientJwks $keys, list<RequestObjectAlgorithm>
  $allowed): RequestObjectClaims | RequestObjectRefusal`. The JOSE work only: compact form, one
  signature, `typ` as §2 says, `alg` among `$allowed` and suited to the key `keyFor()` picks, the
  signature, and a JSON-object payload **with no duplicate member names** (RFC 7519 §4: PHP's
  decoder keeps the last of two, so a second `redirect_uri` could hide behind the first).
- Port `ClientKeySets` (§5.5): `forClient(Client, ?string $kid): ClientJwks | KeysUnavailable`.
  It returns the held set, or the fetched one.
- `OAuth2\RequestObject\ReadRequestObject`: the one door, used by `Authorize` and
  `PushAuthorizationRequest`. Given the outer parameters and the client, it returns the object's
  parameters, or throws `invalid_request_object`, `invalid_request` or `request_not_supported`
  as §5.2 orders them.
- `AuthorizationRequestRules::refuseRequestObjects()` becomes `refuseRequestUri()`: only an
  outside `request_uri` is still refused.

### Adapters

- `Signing\Jose\JoseRequestObjectVerifier`, on `web-token/jwt-library` (ES256, EdDSA, RS256: the
  algorithms the DPoP verifier already registers, `PolymorphicEdDsa` included), with a
  duplicate-member check on the payload's JSON before it is decoded.
- `Http\ClientJwksFetcher` behind `ClientKeySets`, on PSR-18 through `OutboundUrls`. Its cache
  in Redis (`client-jwks:<digest of the URI>`, an hour) with a separate once-a-minute marker per
  client (`AttemptCounter`).
- `PhpDbClientRepository` reads and writes the new columns.

### Migrations

`oauth2_clients` gains `jwks jsonb NULL`, `jwks_uri text NULL`,
`request_object_signing_alg varchar(16) NULL` and
`require_signed_request_object boolean NOT NULL DEFAULT false`, with two checks: not both `jwks`
and `jwks_uri`, and `require_signed_request_object` only with one of them.

## 5. Flows

### 5.1 Registering keys

`POST` and `PATCH /api/v1/clients[/{id}]` (`create:clients`, `update:clients`) take `jwks`
(`{keys: [...]}`), `jwks_uri`, `request_object_signing_alg` and
`require_signed_request_object`. A refused key is a `422` pointing at it (`/jwks/keys/2`) that
names the rule broken, never the key. A `jwks_uri` goes through `OutboundUrlPolicy` (`422` at
`/jwks_uri`). Setting one clears the other. `ClientChanged` lists the fields touched. `GET`
returns them: keys are public, so they are shown as registered.

The rules are the same at `POST /oauth2/register` and `PUT /oauth2/register/{client_id}`
(`RegistrationMetadata`, `invalid_client_metadata` naming the field). The answer echoes them
(RFC 7591 §3.2.1).

### 5.2 A request object, read

`ReadRequestObject`, for parameters carrying `request`:

1. `request` together with `request_uri` is `invalid_request`. The object is at most 32 KiB.
   An object in the JWE form (five parts) is `invalid_request_object` until #380. That is where
   decryption will go, before the client is looked up from the signed object it contains, so the
   rest of these steps stays as it is.
2. The client is the outer `client_id`, found as today (`AuthorizationRequestRules::client()`).
   At PAR it is the authenticated client, and an outer `client_id` naming another is
   `invalid_request` as today.
3. A client with no keys is `invalid_request_object`: there is nothing to verify with.
4. The keys (§5.5 for a `jwks_uri`: unreachable is `invalid_request_object`), the allowed
   algorithms (the client's `request_object_signing_alg`, or all of
   `RequestObjectAlgorithm::cases()`), then `RequestObjectVerifier::verify()`.
5. `RequestObjectClaims::check()` with the outer `client_id`, this issuer and now.
6. The object's parameters replace the request's, `client_id` included (equal by step 5).

Every refusal in steps 3 to 5 is one `invalid_request_object` with one description ("The request
object is invalid."). The reason is logged with the client id, never the object.

### 5.3 At `/oauth2/par`

After client authentication and the DPoP proof, and before the rules:

1. With `request`: §5.2. The pushed request is the object's parameters, `signed: true`. The
   DPoP rules apply as today, to the object's `dpop_jkt`.
2. Without: a client with `require_signed_request_object` is `invalid_request` (RFC 9126 §2.3).
   Otherwise the request goes on as today, `signed: false`.

Then the rules run on the resulting parameters, unchanged.

### 5.4 At `/oauth2/authorize`

Step 0 of the endpoint's order gains a second branch:

1. With `request_uri` (a pushed request), as today. A client with `require_signed_request_object`
   whose pushed request was not signed is refused on the page.
2. With `request` (by value): §5.2, refusals on the page (never redirected). Then the request is
   pushed internally (`PushedAuthorizationRequestStore`, `signed: true`, PAR's lifetime), and
   the endpoint continues exactly as for step 1, so every hold and resumption goes by reference.
3. With neither: a client with `require_signed_request_object` is refused. It is shown on the
   page, as `require_pushed_authorization_requests` is: the redirect URI came unsigned.

`require_pushed_authorization_requests` is checked as today, after this. A by-value object is not
a pushed request, so a client requiring PAR is still refused one. From step 1 on (client and
redirect URI), nothing changes: the object's parameters are the request.

### 5.5 Fetched keys

`ClientKeySets` for a client with `jwks_uri`:

1. The cached set, when there is one and it holds a key `keyFor()` can pick.
2. Otherwise, at most once a minute per client, a fetch through `OutboundUrlPolicy`: `200`, JSON,
   64 KiB, a valid `ClientJwks`. The set is cached for an hour, and the last good set is kept
   when a fetch fails.
3. Otherwise `KeysUnavailable`, logged by client and reason.

## 6. Interfaces

- **Discovery** (`ProviderMetadata`): `request_parameter_supported: true`,
  `request_object_signing_alg_values_supported: ["ES256", "Ed25519", "EdDSA", "RS256"]`
  (from the enum), and `require_signed_request_object: false` (RFC 9101 §10.5, server-wide,
  stated). `request_uri_parameter_supported` stays `false`.
- **`docs/openapi/authorization-server.yaml`**: `request` on `/oauth2/authorize` and
  `/oauth2/par`, `invalid_request_object` among their error codes, `jwks`, `jwks_uri`,
  `request_object_signing_alg` and `require_signed_request_object` on registration and in its
  answers. `DiscoveryAgreesWithDocumentTest` gains the algorithms.
- **`docs/openapi/management-api.yaml`**: the four client fields, with an example key set for
  Acme Reports. A description says a key's private half is refused, and that
  `require_signed_request_object` needs keys.
- **Guides**: a section on signed requests in the guide on registering clients (`docs/guides`):
  register a key, sign an object with the required claims, push it.
- **Dashboard**: an application's keys and both switches. An issue in clavia-dashboard, as for
  PAR (clavia-dashboard#134), once slice 1 is merged.
- **Errors**: `invalid_request_object` joins `ErrorCode` (RFC 9101 §7), counted by
  `OAuth2Responder`'s metric like every other code.

## 7. Security rules

- **An object's parameters are all that counts.** No outer parameter but `client_id` reaches the
  request, and that one must equal the signed one.
- **Nothing is redirected until the object verifies**, and only then to its own `redirect_uri`,
  checked as today.
- **No symmetric algorithm, no `none`, no algorithm a key was not made for.** The algorithm is
  checked against the allowed list and the selected key's type before any verification.
- **A client's key verifies only that client's objects.** Keys are selected from the client the
  outer `client_id` names, then `iss` and `client_id` must name it too.
- **A private key is never kept.** A JWK with a private member is refused at registration.
- **A `jwks_uri` is an outbound URL**: `OutboundUrlPolicy` at registration and at each fetch,
  bounded in size, time and rate.
- **No more work per forged request than one signature check that costs a millisecond.** There
  is no PS256, no trying keys in turn, at most one fetch per minute per client, and a size cap
  on the object.
- **A signed request stays signed.** It is held by reference, and `require_signed_request_object`
  is checked again when it is used.
- **Duplicate claims are refused**, never resolved.

## 8. Tests

- **Unit**: `ClientJwk` and `ClientJwks` (each refusal, 2048 bits, curves, private members,
  `kid`s, size). `RequestObjectClaims::check()` (each claim, each bound, `aud` as an array, the
  60-minute window, the 30 s skew). `parameters()` (types, `max_age`, the JWT's own claims
  dropped). `ReadRequestObject` with `FakeRequestObjectVerifier` and `FakeClientKeySets`.
- **Contract**: `RequestObjectVerifierContract` with objects signed by real keys in
  `test/Support` (ES256, Ed25519, RS256), and attacks: `alg: none`, HS256 with the RSA key as
  the secret, PS256, a `kid` naming another key, a key of another type, a swapped payload, a
  duplicate member, a bad `typ`. It runs against the adapter only, as the passkey verifier's
  does: a double could pass it only by being the adapter (CLAUDE.md, Known issues). Use cases
  take the fake.
- **Acceptance**: PAR with a signed object yields a code for the object's parameters, and the
  outer ones are ignored. The same by value at the authorization endpoint, through sign-in and
  consent, resumed by reference. `require_signed_request_object` refuses unsigned requests at
  both endpoints. Every refusal, shown and not redirected. The Management API and registration
  fields, against the documents. Discovery.
- **Integration**: `ClientJwksFetcher` against a fake HTTP client (cache, refetch on unknown
  `kid`, once a minute, size, policy). The migration's checks.
- **Conformance**: with `request_parameter_supported: true`, the Basic OP plan's
  `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` runs instead of
  being skipped. It sends `alg: none` and should end `REVIEW` (the refusal is a page).
  `conformance/baseline.json` changes in the slice that turns discovery on.
- **End to end**: one scenario that registers a key through the Management API, pushes a signed
  object and completes the sign-in.

## 9. Slices

1. **Client keys.** `ClientJwk`, `ClientJwks`, the `jwks` column and its checks,
   `request_object_signing_alg` and `require_signed_request_object` stored but not yet enforced
   (refused with `422` until slice 2: "not supported yet"), and the Management API fields.
   *Done when* an operator can register, read and replace a client's public keys, and every
   refusal of §4 is a `422` at its key.
2. **Signed requests at PAR.** The verifier port, its adapter and contract, `ReadRequestObject`,
   `RequestObjectClaims`, `invalid_request_object`, `signed` on pushed requests,
   `require_signed_request_object` at PAR and at the authorization endpoint, discovery, the
   authorization server's document, the conformance baseline and the guide. *Done when* a
   client with a held key pushes a signed object and gets a code for its parameters, and a
   client requiring signed requests cannot get one otherwise.
3. **By value at the authorization endpoint.** §5.4 step 2, the internal push, and the
   acceptance tests through sign-in, consent and step-up. *Done when* a signed `request` at
   `/oauth2/authorize` behaves as the same object pushed.
4. **`jwks_uri`.** `ClientKeySets`, the fetcher and its cache, the column, the Management API
   field. *Done when* a client whose keys are at a URL signs requests, and a rotation at that
   URL is picked up on the first unknown `kid`.
5. **Dynamic registration.** The four fields in `RegistrationMetadata` (`jwks_uri` under the
   protected policy only, refused as `invalid_client_metadata` under the open one), and the
   registration guide. *Done when* a self-registered client can register keys and push signed
   requests, and an open registration naming a `jwks_uri` is refused.

Slice 3 depends on slice 2, and slice 4 on slice 1. Slice 5 depends on slices 2 and 4: its client pushes signed
requests, and registers a `jwks_uri` under the protected policy. A
dashboard issue opens after slice 1, and a `private_key_jwt` issue after slice 4, since it uses
the same keys.

## 10. Questions settled

Settled by the maintainer on 2026-12-13, as recommended:

1. **PS256** stays out, as for DPoP. Revisit if `web-token/jwt-library` gains an OpenSSL-backed
   RSA-PSS, or by verifying PS256 through OpenSSL and an EMSA-PSS check of our own, pinned by a
   known-answer test.
2. **The lifetime rules apply to every client**, not only to those requiring signed requests. A
   signed object with no `exp` is a standing permission to start a sign-in, and relying-party
   libraries that sign objects set `exp` already.
3. **Encrypted request objects (JWE)** come next, in #380, with a design of their own. They need
   encryption keys published in the JWKS, with a lifecycle of their own. Over PAR the object
   already travels on an authenticated TLS channel.
4. **An object without `typ` is accepted**, for OIDC Core's relying parties. To reconsider when
   `private_key_jwt` arrives: refuse it then for a client that also authenticates with a client
   assertion.
5. **`jwks_uri` only under protected registration.** `jwks` is accepted under both policies.
   A `jwks_uri` makes Clavia fetch a URL, so an initial access token must stand behind it.

## 11. As built

What the slices settled differently from the sections above, so the code and this document agree.

- **Client keys (#381).** The client holds `?ClientJwks $jwks` until `jwks_uri` (slice 4) brings
  `ClientKeySource`. An RSA key's exponent is at most four bytes and odd, and its modulus at most 8192
  bits: bounds on the work one verification costs.
- **`request_parameter_supported` comes with slice 3 (#383), not slice 2.** It is OpenID Connect's
  `request` at the authorization endpoint, which slice 2 still refuses: advertising it then would name
  what does not exist. Slice 2 advertises `request_object_signing_alg_values_supported` and
  `require_signed_request_object`; the conformance baseline changes with slice 3, when the Basic OP
  plan's unsigned request object module runs.
- **`sub` is one of the JWT's own claims**, never a parameter, beside `iss`, `aud`, `exp`, `nbf`, `iat`
  and `jti`.
- **A pushed request's `signed` flag is read back when the request is pushed again** (`Authorize::resume()`),
  rather than carried through every step that may hold it.
- **`require_signed_request_object` without keys** is a `422` at `/require_signed_request_object`
  (`SignedRequestObjectsRefused`), on creation, on update, and when the keys of a client requiring it
  are removed; the domain and a database check refuse it too.
- **By value (#383).** A request object at the authorization endpoint, read and held as a pushed request
  (`Authorize::readByValue()`), keeps the endpoint's single path: everything after step 0 sees a pushed
  request, which a client with `require_pushed_authorization_requests` is still refused. `request` can no
  longer reach the old refusal, so `request_not_supported` is gone from the code, and
  `refuseRequestObjects()` became `refuseRequestUri()`.
- **Conformance (#383).** §8 expected the unsigned request object module to run and end for review. The suite
  skips it, and `oidcc-ensure-request-object-with-redirect-uri` with it (for review until then): both send only
  `alg: none`, and skip a server whose `request_object_signing_alg_values_supported` does not list it. The
  baseline holds both as skipped.
- **Published keys (#384).** `Client` holds `?JwksUri $jwksUri` beside `?ClientJwks $jwks`, with the rule
  that never both (domain and a database check), rather than a `ClientKeySource`: two nullable fields and
  one rule read as plainly, and nothing asks for the source as a whole. `ClientKeySets` has two questions,
  `current()` and `refreshed()`: `ReadRequestObject` verifies with the current set and, only for a client
  with a `jwks_uri` and an object naming a key that set lacks, once more with a refreshed one, so the
  application never parses a JWS header. The fetch bound is per URL rather than per client (a URL several
  clients share is not read more often for it), one fetch per minute window on the server's clock, a
  failed fetch included; the last good set is kept a week.
- **Dynamic registration (#385).** `RegistrationMetadata` holds the keys to the Management API's rules itself
  (it reads the body as JSON, not through the Management API's contract), the algorithm against the keys
  included. The RFC 7592 update now passes the operator's colour and sign-in start address through, which it
  had dropped.
