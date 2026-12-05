# Design: DPoP, sender-constrained tokens

**Status:** built · **Date:** 2026-11-23 · **Issue:** clavia-auth/clavia#11 ·
**Amended:** 2026-12-06, RFC 9864's `Ed25519` beside `EdDSA` (#279, §12; proposed) ·
**Specifications:** RFC 9449 (OAuth 2.0 Demonstrating Proof of Possession), RFC 7638 (JWK
thumbprint), RFC 7800 (`cnf`), RFC 9068 (JWT access tokens), RFC 7662 (introspection),
RFC 9126 (pushed authorization requests), OAuth 2.1 §1.4.3 (sender-constrained tokens),
RFC 9864 (fully-specified algorithms for JOSE and COSE), RFC 8037 (OKP keys, `EdDSA` in JOSE)

## 1. Summary

Every access token Clavia issues today is a bearer token: whoever holds it can use it. A token
copied from a log, a proxy, a browser's storage or a compromised resource server works for the
thief exactly as for its owner, until it expires. A refresh token of a public client is worse:
it lives for days.

DPoP (RFC 9449) binds a token to a key the client holds. The client sends, with each request, a
short signed JWT — a *proof* — made with its private key for that one request (method, URL,
time, and the token's hash). The server records the key's thumbprint in the token (`cnf.jkt`)
and refuses the token without a fresh proof from the same key. A stolen token is then useless
without the private key, which a well-built client keeps non-extractable (WebCrypto, a platform
keystore).

### Goals

- Bind access tokens to a DPoP key at the token endpoint, for every grant, and refresh tokens of
  public clients (§5).
- Bind authorization codes to the key the client will use (`dpop_jkt`, §10), including through
  PAR (§10.1).
- Check proofs as §4.3 says, with replay protection (§11.1) and server-provided nonces (§8).
- Accept DPoP-bound tokens at this server's own protected resources — userinfo and the
  Management API — and refuse them presented as bearer tokens (§7.2).
- `cnf.jkt` in JWT access tokens and introspection (§6), `dpop_signing_alg_values_supported` in
  discovery (§5.1), and a per-client "DPoP required" (`dpop_bound_access_tokens`, §5.2).

### Not in scope

- mTLS-bound tokens (RFC 8705): a different binding, for a deployment with client certificates.
- Resource-server-provided nonces at this server's own resources (§9): question 2.
- DPoP for the dashboard: it is a confidential backend client whose tokens never reach a browser;
  it can adopt DPoP later through the per-client setting.

## 2. Decisions

| Topic | Decision | Why (the alternatives rejected) |
|---|---|---|
| Opt-in or required | **Opt-in per request, required per client** (`dpop_bound_access_tokens`, off by default) | A client that sends a proof gets a bound token; one that does not gets a bearer token, as today. RFC 9449 §5.2 defines the client metadata. Requiring DPoP server-wide would break every existing client on upgrade |
| Algorithms | `ES256`, `EdDSA` (Ed25519), `RS256`, `PS256` (PS256 withdrawn, §11; `Ed25519` added and `EdDSA` deprecated, §12) | What WebCrypto, platform keystores and the common libraries make. No `none`, no MAC (§4.2: asymmetric only). The list is what discovery advertises and the verifier accepts, from one place |
| Who checks a proof | The **signature, `typ`, `alg` and `jwk`** in a secondary adapter (`DpopProofVerifier`, on `web-token/jwt-library`); **everything about the request** — method, URL, time, replay, nonce, token hash, key binding — in the application | The adapter only knows JOSE. Which request a proof is for is a protocol decision (rule 5 of the hexagon) |
| `htu` | Compared with the URL **this server says** the endpoint is at — the issuer, or the Management API's host, plus the route's path — never with the request's `Host` | CLAUDE.md: the host never comes from a header. §4.3 compares scheme, authority and path, without query or fragment, after RFC 3986 normalisation |
| Proof age | `iat` within `CLAVIA_DPOP_PROOF_LIFETIME` in the past (60 s) and 5 s in the future | §11.1 leaves the window to the server; a proof is made for one request and sent at once |
| Replay | A `jti` is accepted once per key, in Redis, for the proof lifetime and the skew (`DpopReplayCache`, `SET NX`) | §11.1. A proof outside the window is refused by its age, so the cache never needs to be longer |
| Server nonces | **At the token endpoint and PAR, always**: a proof without the current nonce is answered `use_dpop_nonce` with a `DPoP-Nonce` header (§8) | A nonce limits a proof to a time the server chose, which defeats pre-generated proofs (§11.2): an attacker with brief access to the client (XSS) could otherwise sign proofs for later. Every client library that supports DPoP retries on `use_dpop_nonce`. One round trip per client every nonce window |
| Nonce form | A random value per window (`CLAVIA_DPOP_NONCE_LIFETIME`, 5 min) in Redis; the current and the previous one are accepted | No key to derive or rotate, and a nonce issued just before the window turns still works |
| Binding of access tokens | The access token records the key's RFC 7638 thumbprint (`dpop_jkt`), as JWT `cnf.jkt` and in introspection; `token_type` is `DPoP` | §6.1, §6.2, §5 |
| Binding of refresh tokens | **Public clients**: the family records the thumbprint; a refresh needs a proof from the same key. **Confidential clients**: not bound; a refresh may present any key, and the new access token is bound to it | §5: a public client's refresh token MUST be bound; a confidential one is bound to the client's authentication |
| Binding of codes | `dpop_jkt` at `/oauth2/authorize` (and in a pushed request) binds the code; redeeming it needs a proof from that key. A DPoP header at `/oauth2/par` binds the pushed request to its key | §10, §10.1: stops a stolen code from being redeemed with the thief's key |
| Downgrade | A bound token presented as `Bearer` is `invalid_token` | §7.2: otherwise binding is optional for the thief |
| Revocation | No proof needed | RFC 9449 does not apply DPoP to revocation; giving a token back should stay easy |

## 3. Settings

| Setting | Default | Range | Why |
|---|---|---|---|
| `CLAVIA_DPOP_PROOF_LIFETIME` | 60 | 5–300 s | How old a proof's `iat` may be (§11.1), and how long its `jti` is remembered |
| `CLAVIA_DPOP_NONCE_LIFETIME` | 300 | 30–3600 s | How long a server nonce is current; the previous one stays valid as long again |

No switch: DPoP is per request and per client.

## 4. Model

### Domain

- `Domain\OAuth2\Dpop\JwkThumbprint` (value object): the RFC 7638 SHA-256 thumbprint, base64url,
  43 characters. `equals()`.
- `Domain\OAuth2\Dpop\DpopProof` (value object): what a verified proof says — `thumbprint`,
  `method`, `url`, `issuedAt`, `jti`, `?accessTokenHash`, `?nonce`.
- `Domain\OAuth2\Dpop\ProofRequirement`: the request a proof must be for (method, URL, the access
  token when there is one, the nonce when one is required), with
  `check(DpopProof, DateTimeImmutable $now, int $lifetime): ?DpopRefusal` — every §4.3 rule that
  is not cryptography, in one place.
- `AccessToken` gains `?JwkThumbprint $dpopJkt`; `RefreshToken` (the family) and
  `AuthorizationCode` gain the same. `AccessToken::tokenType()` is `DPoP` when bound.
- `Client` gains `bool $requiresDpop` (`dpop_bound_access_tokens`).
- `AccessTokenClaims` adds `cnf: {jkt}` for a bound token.

### Application

- Port `DpopProofVerifier`: `verify(string $proof, list<SigningAlgorithm> $allowed): ?DpopProof` —
  `typ` `dpop+jwt`, an allowed `alg`, a public `jwk` and no private member, a valid signature by
  that `jwk`, the required claims present. Null for anything else.
- Port `DpopReplayCache`: `claim(JwkThumbprint, string $jti, int $ttl): bool`.
- Port `DpopNonces`: `current(): string`, `isCurrent(string): bool`.
- `OAuth2\Dpop\ReadDpopProof`: the one door. Given the `DPoP` header(s), the request and what is
  required, it verifies, checks, claims the `jti`, and returns the proof's thumbprint, or the
  refusal (`invalid_dpop_proof` or `use_dpop_nonce`).
- `TokenRequest` gains `?string $dpopProof` and the endpoint's URL; `IssueToken` reads the proof
  once and hands the thumbprint to the grant, which binds what it issues.
- `Authorize` and `PushAuthorizationRequest` read `dpop_jkt` (and PAR's DPoP header) and carry it
  on the code.
- `AuthenticateManagementCaller` and `UserInfo` take the credentials as scheme, token and proof.

### Adapters

- `Signing\Jose\JoseDpopProofVerifier`: the JWS parsed with `web-token/jwt-library`, verified with
  the embedded `jwk`, its algorithm checked against both the header and the key type.
- `Redis\RedisDpopReplayCache` (`dpop-jti:<digest of jkt and jti>`), `Redis\RedisDpopNonces`.
- `Http\Shared\AccessTokenCredentials` replaces `BearerCredentials`: `Bearer` or `DPoP`, one
  `Authorization` header, at most one `DPoP` header (§4.3: more than one is refused).

### Migrations

- `oauth2_access_tokens`, `oauth2_refresh_tokens`, `oauth2_authorization_codes`:
  `dpop_jkt varchar(43) NULL`.
- `oauth2_clients`: `require_dpop boolean NOT NULL DEFAULT false`.

## 5. Flows

### 5.1 A proof, checked (§4.3)

For a request with a `DPoP` header:

1. Exactly one `DPoP` header, else `invalid_dpop_proof`.
2. The adapter verifies it as a JWS (see `DpopProofVerifier`); anything wrong is `invalid_dpop_proof`.
3. `htm` is the request's method; `htu` is the endpoint's URL as this server knows it.
4. `iat` is within the proof lifetime, and at most 5 s ahead.
5. Where a nonce is required: `nonce` is current, or the answer is `use_dpop_nonce` with a
   fresh `DPoP-Nonce`.
6. Where an access token is presented: `ath` is the base64url SHA-256 of it, and the token's
   `cnf.jkt` is the proof's thumbprint.
7. The `jti` is claimed for that key; a second use is `invalid_dpop_proof`.

Every refusal is logged with its reason; the answer names none (`invalid_dpop_proof`, one
description).

### 5.2 The token endpoint (§5)

1. Client authentication and the grant's checks, as today.
2. A `DPoP` header is read (5.1, nonce required). A client with `dpop_bound_access_tokens`
   sending none is `invalid_dpop_proof`.
3. **Authorization code**: a code bound to a key (`dpop_jkt`) needs a proof from that key;
   otherwise `invalid_grant`, and the code is spent, as for a wrong verifier.
4. **Refresh**: a bound family (public client) needs a proof from its key, else `invalid_grant`,
   and the token is not spent (a wrong proof is not a replay).
5. Whatever is issued with a proof is bound: the access token (`token_type: DPoP`), the refresh
   family of a public client, from the first token on.
6. **Device code**, **client credentials**: the same binding of the access token.
7. Every answer of the token endpoint carries the current `DPoP-Nonce` (§8), so a client can
   use it on its next request without a failed round trip.

### 5.3 The authorization endpoint and PAR (§10)

- `dpop_jkt` is validated (43 base64url characters) with the other parameters, and carried on
  the code. Unknown to a client that does not use DPoP: it is optional.
- `/oauth2/par` with a `DPoP` header (nonce required, `htu` the PAR endpoint): the proof's
  thumbprint becomes the pushed request's `dpop_jkt`; a `dpop_jkt` parameter that disagrees is
  `invalid_dpop_proof`.

### 5.4 This server's protected resources (§7)

`/oidc/userinfo` and `/api/v1/*`:

- `Authorization: DPoP <token>` with a proof (`ath`, `htm`, `htu`; no nonce, question 2): the
  token must be bound to the proof's key.
- `Authorization: Bearer <token>` for a bound token: `invalid_token` (§7.2).
- A refusal of a DPoP request is `401` with `WWW-Authenticate: DPoP error="…",
  algs="ES256 EdDSA RS256 PS256"` (§7.1); a bearer one keeps its `Bearer` challenge.
- The Management API's step-up check (#63) is unchanged: it looks at the token.

### 5.5 Introspection (§6.2)

An active bound token answers `token_type: DPoP` and `cnf: {jkt}`. Introspection itself needs no
proof: the caller is the resource server, authenticated by its secret.

## 6. Interfaces

- **Discovery**: `dpop_signing_alg_values_supported` (`ProviderMetadata`, `OidcTest`).
- **Token endpoint and PAR**: the `DPoP` request header; `DPoP-Nonce` on every answer;
  `invalid_dpop_proof` and `use_dpop_nonce` (400).
- **Authorization endpoint**: the `dpop_jkt` parameter.
- **Userinfo, Management API**: the `DPoP` scheme and header; the `DPoP` challenge.
- **Management API document**: clients gain `dpop_bound_access_tokens` (read, create, update);
  the `401` description names the `DPoP` scheme. `ManagementApiMiddleware` reads
  `AccessTokenCredentials`.
- **JWT access tokens**: `cnf.jkt`. **Introspection**: `cnf.jkt`, `token_type`.
- **Dashboard** (clavia-dashboard): the client setting. A separate issue.

## 7. Security rules

- **A bound token never works without a fresh proof from its key**, at every surface of this
  server that accepts tokens, and never as a bearer token.
- **The URL a proof names is the one this server knows**, never one read from the request's
  `Host` or a forwarded header.
- **A proof is used once** (`jti` per key) and is short-lived; at the token endpoint it carries a
  nonce this server chose, so it cannot have been made in advance.
- **No private key in a proof**: a `jwk` carrying a private member is refused, not trusted.
- **Asymmetric algorithms only**, the key's type matching the algorithm: a proof claiming `HS256`
  with the public key as a secret finds nothing to verify with.
- **A wrong proof spends what a wrong guess spends**: a code (as a wrong verifier does), never a
  refresh token (a wrong proof is not a replay).
- **The refusal says nothing useful**: one `invalid_dpop_proof`, the reason in the log.

## 8. Tests

- **Unit**: `JwkThumbprint` against RFC 7638 §3.1's example; `ProofRequirement` over every §4.3
  rule (method, URL normalisation, age, future, nonce, `ath`, key mismatch); the proof verifier's
  contract (`DpopProofVerifierContract`) with proofs signed by real ES256, EdDSA, RS256 and PS256
  keys, and refusals for `none`, `HS256`, a private `jwk`, a wrong `typ`, a wrong signature.
- **Contracts**: the replay cache and the nonces, against Redis and their doubles; the token,
  code and refresh repositories keep `dpop_jkt`.
- **Acceptance** (`DpopTest`), with a test client that makes proofs:
  - a token request with a proof gets `token_type: DPoP`, and `cnf.jkt` in the JWT and in
    introspection; one without gets a bearer token;
  - `use_dpop_nonce` first, then success with the nonce; `DPoP-Nonce` on every answer;
  - a replayed proof, an old one, one for another URL or method: `invalid_dpop_proof`;
  - a code bound with `dpop_jkt` refuses another key, and is spent;
  - a public client's refresh needs its key; a confidential client's does not;
  - userinfo and the Management API take `DPoP`, refuse a bound token as `Bearer`, and answer the
    `DPoP` challenge;
  - a client with `dpop_bound_access_tokens` is refused a bearer token;
  - PAR binds the pushed request to the proof's key.

## 9. Slices

1. **Proofs at the token endpoint.** The verifier port and adapter, `ProofRequirement`, the replay
   cache, server nonces, `ReadDpopProof`; binding access tokens for every grant (migration),
   `token_type: DPoP`, `cnf.jkt` in JWT access tokens and introspection, `DPoP-Nonce`, discovery.
   *Done when* a client sending proofs gets bound access tokens that introspect with `cnf.jkt`,
   and every §4.3 refusal is covered.
2. **Codes and refresh tokens.** `dpop_jkt` at the authorization endpoint and PAR, PAR's DPoP
   header; codes bound; public clients' refresh families bound. *Done when* a stolen code or
   public refresh token is useless with another key.
3. **This server's resources.** `AccessTokenCredentials`; userinfo and the Management API accept
   DPoP, refuse a bound token as bearer, and challenge with `DPoP`. *Done when* a bound token works
   only with its proof at both.
4. **Required per client.** `dpop_bound_access_tokens` on clients (migration, Management API,
   OpenAPI). *Done when* such a client is refused a token without a proof.
5. **Dashboard** (clavia-dashboard): the client setting. *Done when* an operator can require DPoP
   of an application.

## 10. Open questions

1. **Server nonces at the token endpoint always** (§2)? *Recommendation:* yes. It costs one round
   trip per nonce window, every DPoP library handles it, and it is the only defence against
   proofs made in advance by an attacker who briefly ran code in the client.
2. **Nonces at this server's own resources** (§9)? *Recommendation:* not now. The proof's age and
   the `jti` cache bound replay there; a nonce would add a round trip to every Management API
   client, the dashboard included. It can be added per resource later without changing tokens.
3. **The algorithm list** (§2)? *Recommendation:* `ES256`, `EdDSA`, `RS256`, `PS256`. ES256 is what
   browsers make by default; the others cover platform keystores and older libraries.

## 11. As built

What the slices settled differently from the sections above, so the code and this document agree.

- **No PS256** (§2, question 3). `web-token/jwt-library` implements RSA-PSS in pure PHP, at about a
  second of CPU per verification, and a proof's signature is checked before anything else: anyone
  could make the token endpoint burn a second per request with forged PS256 proofs. ES256, EdDSA
  and RS256 go through OpenSSL or libsodium and cost a millisecond. RS256 covers RSA keys.
- **`DPoP-Nonce` on every answer to a request that carried a proof** (§5.2 step 7), and with
  `use_dpop_nonce`: a client without DPoP has no use for it.

## 12. Amendment: `Ed25519` beside `EdDSA` (#279)

**Status:** proposed · **Date:** 2026-12-06 · **Issue:** clavia-auth/clavia#279

### 12.1 Summary

RFC 9864 (October 2025) asks that a JOSE algorithm name say everything about the algorithm,
because protocols negotiate by name alone (§1, naming RFC 8414 metadata among them). It defines
`Ed25519` and `Ed448` (§2.2, registered in §4.1.1) and marks the polymorphic `EdDSA` of RFC 8037
§3.1 **Deprecated** (§4.1.2): "there is a preferred mechanism", which "SHOULD be utilized in new
deployments" (§4.4). Deprecated is not Prohibited (§4.4): nothing is wrong with `EdDSA` over
Ed25519, it only names its curve badly.

Clavia accepts `ES256`, `EdDSA` and `RS256` for a DPoP proof (§2, §11), advertises them in
`dpop_signing_alg_values_supported` (RFC 9449 §5.1) and in the `algs` of its `DPoP` challenge
(§7.1), and both SDKs follow. A client that names its key `Ed25519`, as RFC 9864 now asks, is
refused everywhere. `web-token/jwt-library` 4.3 adds an `Ed25519` class and deprecates its `EdDSA`
class (removal "a candidate for 5.0.0"); `clavia-auth/clavia-php` moved to 4.3 and keeps the
deprecated class with Psalm's warning silenced for it alone (clavia-auth/clavia-php#40). Clavia
itself is still on 4.2.7, which has no `Ed25519`.

**Goals:** accept and advertise `Ed25519` for DPoP proofs, on the server and in both SDKs; keep
`EdDSA` working for clients made before RFC 9864, for a stated time; and leave no deprecated
library class in `src/` of either PHP repository.

**Not in scope:**

- **`Ed448`** (§12.2).
- **Tokens Clavia signs**: RS256 only (`SigningAlgorithm`); nothing to rename.
- **External identity providers' ID tokens** (`IdTokenVerifier`): RS256, PS256 and ES256, no
  `EdDSA` to rename.
- **Passkeys**: WebAuthn names keys by COSE identifiers, and RFC 9864 §4.2.2 deprecates COSE's
  polymorphic `EdDSA` (-8) too. Authenticators and browsers still send -8, and the passkey design
  follows WebAuthn, not this amendment (question 3).

### 12.2 Decisions

| Topic | Decision | Why (the alternatives rejected) |
|---|---|---|
| Names accepted | **`ES256`, `Ed25519`, `EdDSA`, `RS256`**. `Ed25519` and `EdDSA` both mean PureEdDSA over Ed25519 (RFC 8032 §5.1), with an `OKP` key on curve `Ed25519` (RFC 8037 §2); `EdDSA` with any other curve is refused, as today | `Ed25519` alone would refuse every client made before RFC 9864, with no gain: the signature is the same bytes. `EdDSA` alone refuses the clients RFC 9864 asks to change. Both, for a transition, is what §4.4's "SHOULD … in new deployments" allows |
| Names advertised | **All four**, in discovery and in the `algs` of every `DPoP` challenge, in this order: `ES256`, `Ed25519`, `EdDSA`, `RS256` (the enum's order) | RFC 9449 §5.1: the metadata lists what the server *supports*. A client that picks its algorithm from the list, and only knows `EdDSA`, must still find it there while it is accepted. `Ed25519` first, so a client taking the first Edwards name it knows takes the new one |
| For how long | **`EdDSA` is deprecated from the release that adds `Ed25519`** (the changelog's *Deprecated*, the guide, the OpenAPI description), **and removed in 1.0.0**, from the verifier, discovery and the challenge at once (question 1) | A stable release should not promise a deprecated identifier. Before 1.0 a removal costs a changelog line; after it, a major version. Tying the end to the library's 5.0 is rejected: it is not ours to schedule, and §12.4's alias does not depend on it |
| Seeing who still uses `EdDSA` | Every proof accepted is counted by its algorithm: a new metric, `clavia_dpop_proofs_total{algorithm}` (question 2) | Before upgrading to 1.0 an operator can tell whether a client still sends `EdDSA`. The algorithm is a kind, a safe label value (`LabelValue`); no client or key is named |
| The key's own `alg` | **Kept as the library holds it**: a `jwk` naming an `alg` must name the header's, so `Ed25519` in the header with `"alg": "EdDSA"` in the key is refused, and the reverse; a key without `alg` serves both | RFC 9864 §5: the keys are the same "other than the `alg` value, if included"; §7 recommends `alg` be present to ensure a key is used as intended, and RFC 7517 §4.4 makes it the algorithm the key is for. `KeyChecker::checkKeyAlgorithm()` already enforces it, in 4.2 and 4.3 |
| Binding across the rename | **Unchanged**: the thumbprint of an OKP key is over `crv`, `kty` and `x` (RFC 8037 §2, RFC 7638 §3.2), not `alg`, so a code bound by `dpop_jkt`, a public client's refresh family and a bound access token accept a proof from the same key under either name | A client that upgrades its library mid-session keeps its tokens. Nothing in a token records the algorithm |
| `EdDSA` in the verifier | **An alias of the adapter's own**, `Signing\Jose\PolymorphicEdDsa`: a `SignatureAlgorithm` named `EdDSA` that verifies with the library's `Ed25519` and refuses to sign. The deprecated class is not used | Psalm level 1 fails on a deprecated class, and silencing it (as clavia-php#40 did) is an exception the build should not carry. The alias is a dozen lines, verification only, and survives the library's 5.0, so the end of `EdDSA` stays §12.2's decision, not the library's |
| `Ed448` | **Not accepted** | No browser's WebCrypto, platform keystore or common DPoP library makes it today; ext-sodium does not know it (the library runs it on OpenSSL). One enum case adds it the day a client needs it, at OpenSSL's cost, unlike PS256's (§11) |
| `@clavia-auth/core` | **The API side already accepts `Ed25519` and `EdDSA`** (`src/api/issuer.ts`'s `ALGORITHMS`, given to `jose`); it gains the tests that prove it against Clavia, and follows the 1.0 removal for DPoP proofs. **The application side keeps ES256** (§2 of `sdks.md`, *DPoP (application)*) | Nothing to rename where `jose` already knows both names. The application's own key is ES256 and never Edwards, so its proofs are untouched |
| `clavia-auth/clavia-php` | **Accepts `Ed25519` beside `EdDSA`** for proofs (`Internal\DpopProof`) and tokens (`Internal\Jws`), **drops the deprecated class** for the same verifying alias, and removes the Psalm suppression | The SDK checks proofs as Clavia does (`sdks.md` §2, *DPoP (API)*), so it accepts what Clavia binds. One alias, the same reasoning as the server's |

### 12.3 Settings

None. The list is fixed in code, as it was (§2).

### 12.4 Model

- **`Domain\OAuth2\Dpop\DpopAlgorithm`** gains `case Ed25519 = 'Ed25519'`, between `ES256` and
  `EdDSA`; `supported()` follows the order. `EdDSA`'s doc comment says it is deprecated
  (RFC 9864 §4.1.2) and goes in 1.0.0. `DpopProof` already carries the algorithm.
- **`Signing\Jose\JoseDpopProofVerifier`**: `fits()` asks an `OKP` key on `Ed25519` for both
  names; `algorithm()` gives the library's `Ed25519` for `Ed25519` and `PolymorphicEdDsa` for
  `EdDSA`. Nothing else changes: the header's `alg` still picks the one algorithm the
  `AlgorithmManager` holds, so a proof cannot name one and be verified as the other.
- **`Signing\Jose\PolymorphicEdDsa`** (new, adapter-private): `name()` `EdDSA`,
  `allowedKeyTypes()` `OKP`, `verify()` delegating to `Ed25519`, `sign()` a `LogicException`.
- **`Application\Metrics\Metric::DpopProofs`**: a counter labelled `algorithm`, counted by
  `ReadDpopProof` once a proof is accepted (after its `jti` is claimed), at the token endpoint, PAR
  and this server's resources alike.
- **`composer.json`**: `web-token/jwt-library` `^4.3`, updated alone (`php-db/*` stays pinned).
  4.3 also deprecates `JWSVerifier::verifyWithKeySet()` (for `verify()`), the static
  `JWKFactory::create*Key()` and `JWSBuilder::create()`; their uses move with it
  (`IdTokenVerifier`, `test/Support/OidcFixtures`, `test/Support/DpopClient`,
  `test/e2e/Context/SignInContext`).
- No migration, no event, no port.

### 12.5 Flows

§5.1 is unchanged but for step 2: the adapter accepts a header `alg` of `Ed25519` or `EdDSA` only
with an `OKP` key on `Ed25519` whose own `alg`, if any, is the header's. Every refusal stays one
`invalid_dpop_proof`, the reason in the log. A token bound under one name is used under the other
with the same key, at every step of §5.2 to §5.4.

### 12.6 Interfaces

- **Discovery**: `dpop_signing_alg_values_supported` is `["ES256", "Ed25519", "EdDSA", "RS256"]`,
  read from `DpopAlgorithm` as now.
- **Challenges**: `WWW-Authenticate: DPoP … algs="ES256 Ed25519 EdDSA RS256"` (`BearerChallenger`,
  from the same enum).
- **`docs/openapi/authorization-server.yaml`**: the enum and the example of
  `dpop_signing_alg_values_supported`, and the `DPoP` header's description, which says `EdDSA` is
  deprecated and goes in 1.0.0 (`DiscoveryAgreesWithDocumentTest` keeps them equal).
- **`docs/guides/dpop.md`**: keys may be `ES256`, `Ed25519` or `RS256`; `EdDSA` still accepted
  until 1.0.0; the challenge example.
- **Metrics**: `clavia_dpop_proofs_total{algorithm}`.
- **`CHANGELOG.md`**: *Added* `Ed25519`; *Deprecated* `EdDSA`, removed in 1.0.0.
- **`CLAUDE.md`**: the DPoP flow's list of algorithms.
- **Dashboard**: nothing.

### 12.7 Security rules

- **An Edwards proof is verified with an Ed25519 key, whatever it is called**: no name reaches
  another curve, and `EdDSA` never means Ed448 here.
- **A proof is verified by the algorithm its header names, and that one only**: the
  `AlgorithmManager` holds one algorithm per verification, as before.
- **A key's declared `alg` is honoured**, never ignored to let a proof through (RFC 9864 §7).
- **No deprecated library class in `src/`**, and no suppression to hide one.
- **The binding does not depend on the name**: a thumbprint, never an algorithm, is what a token
  records.

### 12.8 Tests

- **Unit**: `JoseDpopProofVerifierTest` signs real proofs under `Ed25519` and under `EdDSA` with
  the same key, and refuses: `EdDSA` or `Ed25519` with a P-256 or an `X25519` key; a header `alg`
  that differs from the key's `alg` (both ways); an `EdDSA` proof over an `Ed448` key.
  `PolymorphicEdDsa` refuses to sign. The test client (`DpopClient`) signs `EdDSA` proofs with a
  test signer of its own, not the deprecated class.
- **Acceptance**: `DpopTest` reads the new discovery list; a token bound by an `Ed25519` proof is
  refreshed (a public client) and used at userinfo with an `EdDSA` proof from the same key, and the
  reverse; `DpopResourcesTest`'s `algs`; the metric counts each algorithm (`MetricsTest`).
- **SDKs, end to end** against `test/e2e`'s stack: the slices below.

### 12.9 Slices

1. **The server on `web-token/jwt-library` 4.3** (clavia). `^4.3`; `verify()` for
   `verifyWithKeySet()`; the instance `JWKFactory` and a builder without `create()` in the tests;
   `PolymorphicEdDsa` in place of the deprecated `EdDSA`. No behaviour changes. *Done when*
   `composer check` is green on 4.3 with no Psalm suppression, and discovery still says
   `["ES256", "EdDSA", "RS256"]`.
2. **`Ed25519` on the server** (clavia). The enum case, the verifier, the metric, the OpenAPI
   document, the guide, `CLAUDE.md`, the changelog (*Added*, *Deprecated*). *Done when* a client
   making `Ed25519` proofs gets bound tokens, the same key's `EdDSA` proofs still use them,
   discovery and the challenge list `ES256 Ed25519 EdDSA RS256`, and every refusal of §12.8 is
   covered.
3. **`@clavia-auth/core`** (clavia-js-core). Unit tests of the API's proof check under both names
   (a key whose `alg` disagrees with the header's refused, checked by the SDK where `jose` does
   not); the testing helper (`src/testing/dpop.ts`) makes `Ed25519` proofs; the README and the
   changelog. *Done when* its end-to-end suite, against the stack built from slice 2, has a token
   bound by an `Ed25519` proof at Clavia accepted by the example API with `Ed25519` proofs, and
   with `EdDSA` proofs from the same key.
4. **`clavia-auth/clavia-php`** (clavia-php). `Ed25519` in `DpopProof::ALGORITHMS` and
   `Jws::ALGORITHMS`; the verifying alias for `EdDSA`; the `DeprecatedClass` suppression gone from
   `psalm.xml`; the README and the changelog. *Done when* Psalm passes with no suppression, and its
   end-to-end test, against the same stack, passes slice 3's scenario through `Clavia\Sdk\Api`.
5. **`EdDSA` removed, in 1.0.0** (clavia, then each SDK in its release for 1.0). The enum case,
   the alias, the documents; the SDKs' DPoP lists. *Done when* discovery and the challenge list
   `ES256 Ed25519 RS256` and an `EdDSA` proof is `invalid_dpop_proof`. Cut only if question 1 is
   answered so.

### 12.10 Open questions

1. **`EdDSA` until 1.0.0** (§12.2)? *Recommendation:* yes. The alternative, accepting it for good,
   costs one class and keeps every old client working, but it leaves a deprecated name in the
   stable contract; the metric tells an operator before 1.0 whether anyone would be refused.
2. **The metric** (§12.2)? *Recommendation:* yes. Without it the removal is a guess; it is one
   counter with a label of four values.
3. **Passkeys' COSE `-8`** (RFC 9864 §4.2.2)? *Recommendation:* nothing now, and an issue to watch
   WebAuthn: authenticators still send -8, and accepting COSE's `Ed25519` too is a WebAuthn change
   first, not ours.

