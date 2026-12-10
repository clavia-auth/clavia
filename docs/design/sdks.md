# Design: SDKs for JavaScript and PHP applications

**Status:** built · **Date:** 2026-11-28 (revised: the JavaScript repositories; step-up and machine tokens) · **Issue:** clavia-auth/clavia#224 ·
**Amended:** 2026-12-06, DPoP's `Ed25519` beside `EdDSA` (#279, `dpop.md` §12; proposed);
2026-12-10, `idToken()` (#333; proposed) ·
**Specifications:** OpenID Connect Core 1.0 (§3.1, §5.3, §12.2), OpenID Connect Discovery 1.0,
OpenID Connect RP-Initiated Logout 1.0, OpenID Connect Back-Channel Logout 1.0 (§2.4–§2.8),
RFC 6749 §10.4, RFC 7636, RFC 9126 (PAR), RFC 9207 (`iss` in the authorization response),
RFC 9449 (DPoP), RFC 9068 (JWT access tokens), RFC 7662 (introspection), RFC 7009
(revocation), RFC 6750 §3, RFC 9470 (step-up), RFC 9728 (protected resource metadata),
RFC 9457 (problem details), OAuth 2.0 for Browser-Based Applications (the backend for frontend),
RFC 9700 (OAuth security best current practice)

## 1. Summary

An application that signs people in with Clavia writes its own OpenID Connect client today: the
code flow with PKCE, a session, refresh, sign-out, back-channel logout. An API writes its own
token checks. A backend calling the Management API writes its own client from the OpenAPI
document. Each of them can get a rule wrong, and one of this server's rules makes the obvious
client wrong: **a refresh token is spent on every use, with no grace period** (CLAUDE.md,
*Refresh tokens*). A Next.js application renders its server components in parallel; two of them
refreshing the same token at once is a replay, and the whole family is revoked. The person is
signed out at random, under load, in production only.

The dashboard already solved this for itself (clavia-dashboard, `src/core/auth`): a backend for
frontend on `oauth4webapi`, the session on the server behind an opaque handle, refresh under a
lock held across processes, back-channel logout, step-up. This design turns that into SDKs: a
framework-free JavaScript core, published on its own, with a Next.js package and an Effect package
on top of it, and the PHP side the same way.

Auth0's open-source libraries are the bar for ergonomics: configure from a few settings, mount
the routes in one line, ask `getSession()` and `getAccessToken()` anywhere on the server. They
are not the model for every trade-off. Where Auth0 chose convenience over a rule this server
holds (a stateless cookie session that can refresh, an access token handed to the browser, a
sign-out on `GET`), the SDK keeps the rule, and says why in §2.

### Goals

- **`@clavia-auth/core`** (repository `clavia-js-core`): the framework-free core every JavaScript
  SDK stands on, on the Fetch API's `Request` and `Response`, WebCrypto and Promises. Three entry
  points:
  - `@clavia-auth/core`: sign-in as a backend for frontend (§5.1–§5.5) behind ports for the store,
    the lock and the clock, refresh serialised, back-channel logout, RP-initiated logout, step-up,
    PAR, opt-in DPoP;
  - `@clavia-auth/core/api`: access-token checks for any server speaking `Request` (Hono, Bun, a
    Next.js route handler): JWT access tokens (RFC 9068), opaque ones by introspection (RFC 7662),
    the DPoP binding (RFC 9449 §7), RFC 6750 and RFC 9470 challenges, RFC 9728 metadata;
  - `@clavia-auth/core/management`: a typed Management API client generated from
    `docs/openapi/management-api.yaml`, with its own client-credentials token.
- **`@clavia-auth/next`** (repository `clavia-js-next`): the core adapted to a Next.js App Router
  application. Routes in one line, `session()`, `accessToken()` and `idToken()` on the server,
  cookies, the proxy.
- **`@clavia-auth/effect`** (repository `clavia-js-effect`): the core with an Effect-native surface,
  for applications built with [Effect](https://effect.website): a `ClaviaClient` service provided by
  a `Layer` from `Config`, the core's errors as `Data.TaggedError`s, `Schema` for claims, and an
  `HttpApi` middleware checking access tokens.
- **`clavia-auth/clavia-php`** (PHP): the same three on PSR-7, PSR-15, PSR-17 and PSR-18, framework-free:
  `Clavia\Sdk\Application` (sign-in), `Clavia\Sdk\Api` (token checks), `Clavia\Sdk\Management`.
- **Standards only.** Each SDK configures itself from the issuer's discovery document and uses
  nothing only Clavia has, so it is certified with the OpenID Foundation's relying-party tests
  and works with any provider that holds the same rules.
- **No change to the server.** Everything the SDKs need is built; a need found while building
  one is a ticket in this repository, not a workaround in the SDK.

### Not in scope

- **Other framework packages** (Laravel, Symfony, Express, Remix). The PHP SDK is PSR-only, and
  the JavaScript core is framework-free: a framework package is a thin layer on either, as
  `@clavia-auth/next` and `@clavia-auth/effect` are, added later without changing the core.
- **Browser and mobile SDKs** (a single-page application holding tokens, React Native, Swift,
  Kotlin). A browser application uses a backend for frontend, which is what `@clavia-auth/next` is;
  native applications are another design.
- **Several APIs per session.** A Clavia access token names one API (`audience`), and a refresh
  ignores `audience`. A session asks for one API at sign-in; a second API is a later design
  (RFC 8693 token exchange, or a second authorization).
- **What Clavia does not offer**: `private_key_jwt`, CIBA, token exchange, the implicit and
  hybrid flows, account linking from the application. The SDKs grow when the server does.
- **Stateless cookie sessions with refresh** (§2, question 1).

## 2. Decisions

| Topic | Decision | Why (the alternatives rejected) |
|---|---|---|
| Protocol layer (JavaScript) | **`oauth4webapi` and `jose`**, as the dashboard uses them; no protocol code of our own | Both are maintained, certified relying-party code on WebCrypto, with PAR, DPoP and RFC 9207 already. Auth0 writes its own layer (`@auth0/auth0-auth-js`) over the same libraries; one more layer to maintain buys nothing with one framework to serve |
| Protocol layer (PHP) | **Our own, small**, on `web-token/jwt-library` (verification and JWKs only, as the server uses it) and PSR-18, limited to the flows of §5 | There is no maintained PHP relying-party library that does PAR, DPoP, RFC 9207 and back-channel logout: `league/oauth2-client` is OAuth 2.0 only and leaves the ID token to the application; the OpenID Connect ones are unmaintained or incomplete. The server already shows the rules can be written from the RFCs and tested |
| Packages (JavaScript) | **Three repositories, one package each**: `clavia-js-core` (`@clavia-auth/core`, with the `/api` and `/management` entry points), `clavia-js-next` (`@clavia-auth/next`), `clavia-js-effect` (`@clavia-auth/effect`). The scope is the organisation's | A framework package depends on a framework and moves at its pace; the core must not. One repository each gives each its own CI, its own versions and its own issues, so a Next.js release never waits on Effect and the reverse. Token checks and the Management client stay in the core as entry points: they share its discovery, its JWKS cache and its errors, and one more repository each would buy a release train for a few files |
| Framework-free core (JavaScript) | **Published** (`@clavia-auth/core`), on Promises, the Fetch API and WebCrypto; not written in Effect | Two frameworks stand on it from the first release, and an application with neither (Hono, Express, a worker) can use it directly. Written in Effect, it would make every Next.js user carry Effect for a surface of Promises; the Effect package gives Effect users their own surface instead |
| Packages (PHP) | **One repository**, `clavia-auth/clavia-php`: one Composer package named after it, `clavia-auth/clavia-php`, three namespaces | PHP has no framework split to pay for here (the SDK is PSR-only), and one package is one version to state |
| The Effect package | **An adapter on the core, nothing more**: no protocol logic, `effect` (4, which carries the HTTP platform) as its only Effect peer dependency | It exists so an Effect application keeps typed errors, layers, interruption and `Schema` end to end, which wrapping Promises in `Effect.tryPromise` loses. Every rule stays in the core, tested once |
| Where the session lives | **On the server, in a store** (Redis, or the application's own through a port); the browser holds a 256-bit handle in one cookie, the store keys it by its SHA-256, the record is sealed (AES-256-GCM, the digest as associated data) | Refresh needs one lock per session across processes (next row), and a cookie cannot be locked: two requests carrying the same cookie both refresh. A handle never changes when the tokens do, so a server component, which cannot set a cookie, can still refresh. Auth0's default (the whole session in an encrypted cookie) works only because Auth0 offers a reuse interval; question 1 |
| Refresh | **Serialised per session**: under the store's lock, read the session again, refresh only if it is still due, save, release. A refresh refused (`invalid_grant`) ends the session. Refreshed a minute ahead of `exp` | The server spends a refresh token on every use and revokes the family on replay (RFC 6749 §10.4, RFC 9700 §4.14.2). Re-reading under the lock means the requests that waited take the new tokens instead of spending the old one |
| Tokens and the browser | **Never.** No route hands a token to the browser; `session()` returns the person and the scopes, never a token; `accessToken()` and `idToken()` are server-only (`@clavia-auth/next` imports `server-only`) | The point of a backend for frontend (Browser-Based Apps §6.1). Auth0's `/auth/access-token` route and its client-side `getAccessToken()` put the token where an XSS reads it |
| The ID token (#333) | **`idToken()`, beside `accessToken()`**, in every SDK: the session's compact ID token, or `null` without a session. It reads the session as `session()` does and refreshes nothing. The `TokenSet` keeps the last ID token the issuer returned and checked (§5.2) | An application needs the token itself, not its claims: to show an operator their own session (clavia-auth/clavia-dashboard#112), to pass `id_token_hint` to another endpoint, or later for token exchange. Without a method it reaches into the sealed record. Decoded claims on `session()` (`idTokenClaims`) were rejected: enough for display, useless to a client that must pass the token on, and more of the token in a value applications tend to serialise. Refreshing first was rejected: an expired ID token is still the record of the sign-in (OIDC Core §2 asserts an authentication that happened; `exp` bounds its acceptance as a fresh proof, and Clavia ignores it in an `id_token_hint`), and Clavia issues none at a refresh anyway |
| Client components | **No client package.** A server component reads the session and passes the person down as props | A `useUser()` hook needs a profile route the browser polls: one more endpoint, one more cache to keep fresh, for what a server component already has |
| Authorization request | **PAR whenever discovery names the endpoint**, then the authorization URL carries `client_id` and `request_uri` alone. PKCE S256, `state`, `nonce` always; RFC 9207's `iss` checked when `authorization_response_iss_parameter_supported` | The request's parameters never reach the address bar, and a client registered with `require_pushed_authorization_requests` works with no setting |
| Client authentication | `client_secret_basic` (the default) or `client_secret_post`, as registered. No public client | A server keeps a secret. What Clavia supports (`ClientAuthMethod`) |
| Who the person is | **Userinfo, once, at sign-in**, checked against the ID token's `sub` (OIDC Core §5.3.2) | Clavia's ID token carries only protocol claims; what a scope releases is served by userinfo alone (CLAUDE.md, *OpenID Connect*). Asking userinfo works with every provider |
| Return path | A **local path** only (`/` then not `/` or `\`, no control character), validated when the sign-in starts, held in the sign-in attempt, never in a URL after that | The server's own rule (`LocalPath`): rejected, never repaired. An open redirect after sign-in is the classic phishing aid |
| Sign-in attempt | In the store, claimed once (`take()`), for ten minutes, paired with a `__Host-clavia_tx` cookie compared in constant time | Login CSRF (RFC 9700 §4.7): a callback that reaches another browser is refused before any code is redeemed. A claimed attempt cannot be replayed |
| Cookies | `__Host-` prefix (`Secure`, `Path=/`, no `Domain`), `HttpOnly`, `SameSite=Lax`. Over `http://localhost` in development, the same without the prefix and `Secure`; plain http anywhere else is refused at start | `__Host-` makes the cookie impossible to set from a sibling subdomain (session fixation) |
| Sign-out | **`POST` only**, from the application's own form, with an `Origin` check; then RP-initiated logout with `id_token_hint` and the refresh token revoked (RFC 7009), best effort | A `GET` sign-out can be fired by any image tag. The server's own pages sign out by `POST` for the same reason. Auth0's `/auth/logout` is a `GET` |
| Back-channel logout | A route verifying the logout token (§7) and ending every session of its `sid`, or of its `sub` when there is no `sid` | The server sends one whenever a session ends there: an operator, a deactivation, a SCIM deprovisioning. Without it a deprovisioned person stays signed in to the application |
| Step-up | `accessToken()` and the API helpers raise **`StepUpRequired`** with the `acr_values` an API's `insufficient_user_authentication` challenge names (RFC 9470 §3); the sign-in route takes `acr_values` | What the dashboard does against the Management API's `mfa_policy`. The person adds a factor at Clavia instead of signing in again |
| Step-up and machine tokens (clavia-auth/clavia-php#15) | A route's `acr` and `max_age` requirements concern **a person's sign-in**: a token that acts for no person is judged by its audience and scopes alone. A token acts for no person only on **positive evidence**, its `sub` equal to its `client_id` (RFC 9068 §2.2). A token with no `sub` is held to the requirements, and refused when it falls short | Clavia's own Management API does the same: under `mfa_policy: required`, a machine token is not concerned (`mfa-policies.md`). RFC 9470's challenge asks for a stronger *user* authentication. A client acting as itself has no user to step up, so refusing it is a dead end, and a challenge that sends it looking for a flow it cannot run. Refusing every such token (the first releases' behaviour) breaks a route that people and services both call. Leaving it to each API (an option) adds a setting with no safe default to explain. Exempting a token merely for having no `sub` is rejected: RFC 7662 makes `sub` optional, so a server that left it out for a person would let them past a step-up |
| DPoP (application) | **Opt-in** (`dpop: true`): one ES256 key per session (never an Edwards key, so RFC 9864's renaming of `EdDSA` does not reach it), made at sign-in, sealed in the session record; server nonces (`use_dpop_nonce`) handled | Clavia binds a confidential client's access tokens, not its refresh family (RFC 9449 §5), so the key must outlive any one process: it lives with the session. Off by default because a client registered with `dpop_bound_access_tokens` is the one that needs it, and the server says so (`invalid_dpop_proof`) |
| Token checks (API) | **The key from the JWKS by `kid`, the algorithm the key's, never the header's**; `typ` `at+jwt` required; `iss` exact; `aud` **before any scope**; `exp` with a 30-second leeway. Opaque tokens by introspection, not cached unless asked (`cacheFor`, at most 60 s) | The server's own verifier rules (`JoseSignatureVerifier`, *Security invariants*). Caching introspection delays revocation, so it is the API's explicit choice |
| DPoP (API) | Verified as Clavia verifies its own resources (RFC 9449 §7, `CheckSenderConstraint`): `htu` from the **configured public URL**, never `Host`; `ath`; the key's thumbprint against `cnf.jkt`; `jti` once per key through a replay-cache port. A bound token as `Bearer` is refused. **The algorithms are Clavia's** (`dpop.md` §12): `Ed25519` and the deprecated `EdDSA` both, an Ed25519 key either way, a key's own `alg` agreeing with the header's; `EdDSA` goes with Clavia's 1.0.0. The PHP SDK verifies `EdDSA` through a verifying alias of its own, never the library's deprecated class | The `Host` header is the caller's; a proof checked against it proves nothing. An API must accept every proof Clavia binds a token to, or a client that renames its algorithm (RFC 9864 §4.1.2) loses access at the API and not at Clavia |
| Management API client | **Generated from the document of a Clavia release**: TypeScript by `openapi-typescript` and `openapi-fetch` (the dashboard's own), PHP by a small generator in the repository (one method per `operationId`, Psalm array shapes); CI fails when the generated code differs from the document | The document is the contract (CLAUDE.md, *Management API*). Hand-written resources drift; a generic generator (OpenAPI Generator) brings a JVM and code nobody would write |
| Management token | Client credentials for the Management API's `audience`, cached until a minute before `exp`, one request in flight per process; a `401` takes a new token once | A machine token has no refresh token. A second fetch at once is waste, not a replay, so a process-local guard is enough |
| Errors | Typed: `SignInRefused` with a reason (`unknown_attempt`, `access_denied`, `provider_error`, `unreachable`), `StepUpRequired`, `TokenRefused` (with the challenge to send), `ManagementError` (the RFC 9457 document: `status`, `type`, `title`, `errors[]`); a closed set, each with a `_tag`, exported as one union (`ClaviaError`). A provider's `error_description` never reaches a page | The server's rule for external sign-in: a provider's words never reach the page. The application decides what to show; the SDK's default page says nothing more than "sign-in failed". A closed, tagged set lets `@clavia-auth/effect` map each one to a `Data.TaggedError` and a `switch` be exhaustive |
| Configuration | Explicit options, each with an environment default the server never reads: `CLAVIA_ISSUER`, `CLAVIA_CLIENT_ID`, `CLAVIA_CLIENT_SECRET`, `CLAVIA_APP_URL`, `CLAVIA_SESSION_KEY` (32 bytes, base64url) | The dashboard's names. The adapters read them and pass them as options: the core reads no environment (§4). The issuer is the single source of every endpoint (Discovery §4); nothing else is configured by URL |
| Runtimes | `@clavia-auth/core`: any runtime with `fetch` and WebCrypto (Node.js 22 and later, Bun, Deno, workers); its Redis store needs Node.js. `@clavia-auth/next`: Next.js 16 and later (`proxy.ts`) on Node.js. `@clavia-auth/effect`: Effect 4 (its `HttpApi` modules are marked unstable by Effect, so an Effect minor may call for an adapter release). PHP 8.4 and later | Next.js 16's proxy runs on Node.js, and a Redis store needs it; WebCrypto everywhere keeps the edge open later. PHP 8.3's security support ends in 2027, a year into the SDK's life; 8.4 (security support through 2028) brings property hooks, asymmetric visibility and PHPUnit 13 |
| Versions | Semantic versions of their own, per package; `@clavia-auth/next` and `@clavia-auth/effect` state the range of `@clavia-auth/core` they support (a peer dependency); each release states the oldest Clavia release it is tested against, and CI runs both that release and `edge` | An SDK and the server ship apart; the matrix says when an SDK starts needing a newer server |

## 3. Settings

No `CLAVIA_*` setting on the server. The SDKs' options:

| Option (environment default) | Default | Range or rule |
|---|---|---|
| `issuer` (`CLAVIA_ISSUER`) | required | https; `http://localhost` and `127.0.0.1` in development only |
| `clientId`, `clientSecret` (`CLAVIA_CLIENT_ID`, `CLAVIA_CLIENT_SECRET`) | required | |
| `appUrl` (`CLAVIA_APP_URL`) | required | the application's public origin; https but in development |
| `sessionKey` (`CLAVIA_SESSION_KEY`) | required | 32 bytes, base64url; a list to rotate (the first seals, all open) |
| `scopes` | `openid profile email` | `openid` always added |
| `audience` | none | the one API the session's access token is for |
| `session.absoluteLifetime` | 7 days | 5 minutes to 90 days |
| `session.idleLifetime` | 1 day | 1 minute to `absoluteLifetime` |
| `routes.base` | `/auth` | a local path |
| `dpop` | false | |
| `api.introspection.cacheFor` | 0 s | 0 to 60 s |
| `api.leeway` | 30 s | 0 to 120 s |

A session never outlives its refresh family: the server's `CLAVIA_REFRESH_TOKEN_ABSOLUTE_LIFETIME`
ends it first when it is shorter.

## 4. Model

The same shape in both languages: a core that holds the rules and speaks through ports, and
adapters. In JavaScript the core is its own package (`@clavia-auth/core`) and the adapters are
packages on it; in PHP they are namespaces of one package. Names below are TypeScript; PHP uses the
same names as classes and interfaces.

**Values.** `TokenSet` (access token, its expiry, refresh token or null, ID token, scopes, DPoP
key or null; the ID token is the sign-in's, or the last one a refresh returned and §5.2 checked),
`Person` (`sub`, `name`, `email`, `email_verified`, `picture`), `Session` (person, `sid`, tokens, `createdAt`, `expiresAt`, `lastSeenAt`, the application's own `data`, at most
4 KiB of JSON), `SignInAttempt` (`state`, `nonce`, verifier, `returnTo`, `acrValues`, DPoP key),
`ReturnTo` (the local path), `AccessToken` (for an API: `sub` or null for a machine, `client_id`,
`machine` (true when its `sub` is its `client_id`: §2, _Step-up and machine tokens_),
scopes, `auth_time`, `acr`, `cnf.jkt`, every other claim as read).

**Ports.**

```ts
// `key` is the SHA-256 of the handle the browser holds: the store never sees a handle.
interface SessionStore {
  create(key: HandleDigest, session: Sealed, ttl: number, index: { sid: string | null; sub: string }): Promise<void>;
  read(key: HandleDigest): Promise<Sealed | null>;
  /** Keeps the index; a session that no longer exists stays gone. */
  save(key: HandleDigest, session: Sealed, ttl: number): Promise<void>;
  destroy(key: HandleDigest): Promise<Sealed | null>;
  destroyBySid(sid: string): Promise<number>;
  destroyBySubject(sub: string): Promise<number>;
  /** Run `work` while no other process holds this session's lock. */
  exclusively<T>(key: HandleDigest, work: () => Promise<T>): Promise<T>;
}
interface AttemptStore { put(a: Sealed, state: string, ttl: number): Promise<void>; take(state: string): Promise<Sealed | null> }
interface ReplayCache { /** True the first time; false for a value already seen within `ttl`. */ claim(key: string, ttl: number): Promise<boolean> }
interface Clock { now(): number }
```

The store sees sealed records and handle digests only: a leaked store opens no session and
names nobody but by `sub`. The core makes the handle, then seals the record under its digest
before the store is called, so the store never chooses or sees one; and a `save()` after a
sign-out or a back-channel logout does not bring the session back. Adapters: Redis (`ioredis`; ext-redis in PHP: `SET NX PX` with a
token, released by a script that checks it, a 10-second lease), and in memory for tests and a
single development process (refused in production: the JavaScript adapters say so from
`NODE_ENV`, since the core reads no environment; the PHP SDK from its `environment`). Each store ships with its **contract** (`SessionStoreContract`), published with
the package, so an application's own store (a database, Memcached) runs the same tests.

**Core.** `Authentication` (begin and complete a sign-in, `session()`, `accessToken()`, sign
out, back-channel logout), `Provider` (the protocol, on `oauth4webapi` or the PHP core: discovery
cached for its `max-age`, at most a day; JWKS fetched again on an unknown `kid`, at most once a
minute), `TokenVerifier` (§2's API rules, `@clavia-auth/core/api`), `ManagementClient`
(`@clavia-auth/core/management`).

Nothing in the core reads a cookie or the environment: it takes and returns the Fetch API's
`Request` and `Response`, or plain values. The Next.js package, the Effect package and the PSR-15
layer translate, as the server's primary adapters do. Its ports are the extension points: the
Effect package provides a lock built on a `Semaphore` over the store's, and an application its own
store.

## 5. Flows

### 5.1 Sign-in

1. `GET {base}/sign-in?return_to=…&acr_values=…&login_hint=…`. `return_to` that is not a local
   path is refused (`400`); `acr_values` is kept only if every value is in discovery's
   `acr_values_supported`; `login_hint` (OpenID Connect Core §3.1.2.1) is passed on when it is an
   address of at most 254 characters, and dropped otherwise — an application that knows which
   address the person will use says so, and the sign-in page opens with it filled in. It is a hint
   and nothing else: the issuer decides what to do with it, it identifies nobody, and no SDK
   refuses a sign-in over one. An application may also fix it per sign-in rather than per request
   (`loginHint` where the adapter starts a sign-in), which comes to the same parameter.
2. Discovery is read (cached). An `http` endpoint, or an `issuer` that differs from the one
   configured, is `SignInRefused('provider_error')` (Discovery §4.3).
3. A state, a nonce and a verifier are made; with DPoP, a key. The attempt is put in the store
   for ten minutes, and `__Host-clavia_tx` is set to the state.
4. With PAR, the request is pushed (with a DPoP proof when on); the browser is sent `303` to the
   authorization endpoint with `client_id` and `request_uri`. Without, `303` with the parameters.
5. `GET {base}/callback`. The `state` is compared with the cookie in constant time, then the
   attempt is taken; either failing is `unknown_attempt`, nothing redeemed. The cookie is
   deleted whatever happens.
6. `iss` is checked (RFC 9207) when the provider advertises it; `error=access_denied` is
   `access_denied`; any other error `provider_error` (logged by code, never description).
7. The code is redeemed with the verifier (and a proof). The ID token is checked: signature by
   the JWKS, `iss`, `aud` containing the client, `azp` when several audiences, `exp`, `iat`,
   `nonce` equal to the attempt's (OIDC Core §3.1.3.7).
8. Userinfo is asked with the access token; its `sub` must equal the ID token's.
9. The application's `onSignedIn(person, claims)` may return its `data`, or refuse.
10. The session is created: a new handle (never one the browser brought), sealed, indexed by
    `sid` and `sub`; `__Host-clavia_session` set; `303` to `returnTo`.

### 5.2 Using the session

`session()` reads the handle, opens the record (a record that does not open is no session), ends
it past `expiresAt` or idle past `idleLifetime`, writes `lastSeenAt` back at most once a minute,
and returns the person, the scopes and `data`. `accessToken()` does the same and, within a minute
of the access token's expiry, refreshes under `exclusively()`: read again; still due? refresh;
`invalid_grant` ends the session (`null`, so the application sends the person to sign in);
any other failure throws (`provider_error` or `unreachable`) and keeps the session, since the
refresh token was not spent. The handle never changes.

A refresh may return an ID token (OpenID Connect Core §12.2; Clavia returns none, another provider
may). It is checked as at sign-in (§5.1 step 7: the JWKS key, the key's algorithm, `iss` exact,
`aud` containing the client, `azp` when several audiences, `exp`, `iat`) but for `nonce`, which a
refresh does not carry, and then against the ID token it replaces, as §12.2 requires: the same
`iss`, `sub`, `aud` and `azp`, and the same `auth_time` when the old one had one. A new ID token
that passes replaces the old in the `TokenSet`, saved with the tokens it came with; a response
without one keeps the old. One that fails ends the session, as `invalid_grant` does (`null`), and is
logged as `provider_error` by the check that failed: the refresh token was spent, so the session
cannot go on with the old tokens, and an issuer that names another person at a refresh is not one
to go on with at all. The new refresh token is revoked, best effort, as at sign-out.

`idToken()` reads the session as `session()` does (it may end it, and write `lastSeenAt` back) and
returns the `TokenSet`'s ID token, or `null` without a session. It takes no lock and refreshes
nothing: the ID token it returns may have expired, and still records the sign-in.

### 5.3 Sign-out

`POST {base}/sign-out`. An `Origin` that is not `appUrl`'s is `403`. The session is destroyed
first; its refresh token revoked, best effort; then `303` to the end-session endpoint with
`id_token_hint`, `post_logout_redirect_uri` (`appUrl` + `signedOutPath`, which must be registered)
and a `state`. No session: `303` to `signedOutPath`.

### 5.4 Back-channel logout

`POST {base}/backchannel-logout`, `application/x-www-form-urlencoded`, `logout_token` once. The
token is checked (§7); refused, `400` `invalid_request`. Then every session of its `sid` ends
(or of its `sub` without one), and `200`, `Cache-Control: no-store` (Back-Channel Logout §2.8).

### 5.5 Step-up

An API (the Management API, or one using `@clavia-auth/core/api`) answers `401` with
`error="insufficient_user_authentication"` and `acr_values`. The helper the application calls
throws `StepUpRequired(acrValues, maxAge?)`; the application sends the browser to
`{base}/sign-in?acr_values=…&return_to=…`. Clavia raises the session with a factor and the new
tokens replace the old in a new session.

### 5.6 An API checking a token

1. Credentials from the `Authorization` header only (RFC 6750 §2.1; the query and the body are
   never read): `Bearer`, or `DPoP` with exactly one `DPoP` header. Anything else is a bare
   challenge.
2. A JWT is verified locally (§2); anything else, or every token when the API is configured
   so, goes to introspection: `active`, then the same `iss` and `aud` checks on what it returns.
3. `aud` is the configured audience, before any scope. Then the scopes the route requires
   (`403` `insufficient_scope`, naming them), then `acr` or `auth_time` when it requires a
   level or a recent sign-in (`401` `insufficient_user_authentication`, RFC 9470 §3). A token
   whose `sub` is its `client_id` acts for no person and is not held to the level or the
   sign-in's age (§2, _Step-up and machine tokens_). A token with no `sub` is.
4. A token bound to a key (`cnf.jkt`) needs `DPoP` and a proof (§2); one without sent as `DPoP`
   is refused too.
5. Every refusal is a `TokenRefused` that renders itself: status, `WWW-Authenticate` (`Bearer`
   or `DPoP` with `algs`, `error`, `scope`, `acr_values`, `resource_metadata`), `no-store`.

### 5.7 The Management API

`createManagementClient({ issuer, baseUrl, audience, clientId, clientSecret })` takes the
Management API's URL (`https://management.{domain}/api/v1`) and audience as given, never worked
out from the issuer (an operator can rename the audience, `CLAVIA_MANAGEMENT_API_IDENTIFIER`;
the default is `https://management.{domain}/api/v1/`, with its slash), gets a token by client
credentials, and calls the operations by their `operationId`: `client.users.create({...})` in
TypeScript, `$client->users()->create([...])` in PHP. A problem document is a `ManagementError`;
a `429` carries its `Retry-After`; nothing is retried but a `401` on an expired token, once.

## 6. Interfaces

**`@clavia-auth/core`**, for an application with no framework package

```ts
const clavia = createClavia({ store: redisStore(redis), audience: "https://reports.example.com" });
const response = await clavia.handle(request);     // the four routes, Fetch API Request to Response
const session = await clavia.session(request);     // { person, scopes, data } | null
const token = await clavia.accessToken(request);   // string | null; throws StepUpRequired
const idToken = await clavia.idToken(request);     // string | null; refreshes nothing
```

**`@clavia-auth/next`**

```ts
// lib/clavia.ts
export const clavia = createClavia({ store: redisStore(redis), audience: "https://reports.example.com" });

// app/auth/[action]/route.ts: sign-in, callback, sign-out, backchannel-logout
export const { GET, POST } = clavia.routes();

// proxy.ts (optional): a browser without a session cookie is sent to sign in; a shortcut only
export const proxy = clavia.proxy({ public: [/^\/$/, /^\/pricing/] });

// a server component, a route handler, a server action
const session = await clavia.session();            // { person, scopes, data } | null
const session = await clavia.requireSession();     // redirects to sign in
const token = await clavia.accessToken();          // string | null; throws StepUpRequired
const idToken = await clavia.idToken();            // string | null; server-only like accessToken()
const response = await clavia.fetch(url, init);    // the token attached, DPoP when on
```

**`@clavia-auth/core/api`**

```ts
const verifier = createVerifier({ issuer, audience, url: "https://reports.example.com" });
const token = await verifier.verify(request, { scopes: ["read:reports"], acr: "mfa" });
// on TokenRefused: return error.response()
export const GET = verifier.metadataRoute(); // /.well-known/oauth-protected-resource (RFC 9728)
```

**`@clavia-auth/effect`**

```ts
const ClaviaLive = ClaviaClient.layer({ sessions, attempts, replayCache });   // issuer and client from Config

const report = Effect.gen(function* () {
  const clavia = yield* ClaviaClient;
  const token = yield* clavia.accessToken;          // fails with StepUpRequired | SignInRefused, typed
  return yield* fetchReport(token);
});

const hint = Effect.flatMap(ClaviaClient, (clavia) => clavia.idToken); // string | null, never fails

// an HttpApi: one middleware per set of requirements (a request is checked once: a DPoP proof is used once),
// the AccessToken in context, refusals sent as the core renders them
class ReadReports extends ClaviaAuthentication.Service<ReadReports>()("ReadReports") {} // its scopes given in its layer
```

**`clavia-auth/clavia-php`** (PHP)

- `Clavia\Sdk\Application\Authentication`: `beginSignIn()`, `completeSignIn()`, `session()`,
  `accessToken()`, `idToken()` (`?string`), `signOut()`, `backChannelLogout()`, each taking a
  `ServerRequestInterface` and returning a `ResponseInterface` or a value; and `send()`, `clavia.fetch()`'s counterpart,
  taking it and the API call (a PSR-7 `RequestInterface`), sent through the SDK's PSR-18 client
  with the token attached, `DPoP` when on.
- `Clavia\Sdk\Application\Routes`, a PSR-15 handler for the four paths; `RequireSession`, a
  PSR-15 middleware adding the session as a request attribute.
- `Clavia\Sdk\Api\RequireAccessToken`, a PSR-15 middleware (audience, scopes, level), adding
  `Clavia\Sdk\Api\AccessToken`; `ProtectedResourceMetadata`, a handler.
- `Clavia\Sdk\Management\ManagementClient`, generated; `ClientCredentials`, its token, cached in
  a PSR-16 cache when one is given.

**The server.** Nothing changes. The end-to-end stack is what the SDKs are tested against:
each repository runs it from `ghcr.io/clavia-auth/clavia:<release>` and `:edge`
(`CLAVIA_E2E_IMAGE`), and registers its example applications through the Management API as the
scenarios do. The last slice links the SDKs from `README.md` and the published guides.

**The dashboard** moves onto `@clavia-auth/next` and `@clavia-auth/core/management` (slice 6) and deletes its
own `core/auth`: the first user of the SDK is the one it was taken from.

## 7. Security rules

- **A refresh token is presented at most once.** Refresh happens only under the session's lock,
  after reading the session again. *Test*: twenty parallel `accessToken()` calls across two
  processes against the stack make one refresh, and the session survives.
- **No token reaches the browser**: no route returns one, `session()` holds none, the record is
  sealed, and neither `accessToken()` nor `idToken()` can be imported into a client component.
- **An ID token is not a credential for an API.** It proves the sign-in to this client (its `aud`
  is the client), and an API that accepted it would take a token made for somebody else. Each
  SDK's documentation of `idToken()` says so; `fetch()` and `send()` attach the access token only,
  and the API checks of §5.6 refuse it (`typ` `at+jwt`, `aud` the API's).
- **A refresh never changes who is signed in**: an ID token a refresh returns is held to OIDC Core
  §12.2 against the one it replaces, and a failure ends the session (§5.2).
- **A callback is honoured only by the browser that started it, once**: the state cookie, the
  attempt taken from the store, PKCE S256, the nonce, RFC 9207's `iss`.
- **An ID token is never trusted beyond its checks** (OIDC Core §3.1.3.7): the JWKS key by `kid`,
  the key's algorithm (never `none`, never the header's choice), `iss` exact, `aud`, `azp`, `nonce`,
  `exp`. Userinfo's `sub` equals the ID token's. A header with no `kid` is verified by the set's
  only signing key for the header's `alg`, and refused when several keys or none are for it (OIDC
  Core §10.1: a `kid` is required only where several keys could be meant). A key is for the
  algorithm its own `alg` names, or the only one its type allows (an RSA key without `alg` is
  `RS256`'s), so the header picks among keys, never an algorithm a key was not made for. The same
  holds for a logout token, checked as an ID token (Back-Channel Logout §2.6). An access token
  always names its `kid`: Clavia sets one on every token it signs, so its absence there is a forgery
  or a mistake.
- **A logout token is accepted only as Back-Channel Logout §2.6 says**: `typ` `logout+jwt` when
  present, signed by the issuer's JWKS, `iss`, `aud` the client, `iat` within five minutes, the
  `http://schemas.openid.net/event/backchannel-logout` event, a `sid` or a `sub`, no `nonce`, and
  its `jti` claimed once (`ReplayCache`).
- **After sign-in, the browser goes only to a local path**, validated when the sign-in starts.
- **A session is fixed by nobody**: a new handle at every sign-in, `__Host-` cookies, sign-out
  by `POST` with an `Origin` check.
- **A leaked store opens nothing**: handles kept as digests, records sealed with the handle's
  digest as associated data (a record moved to another key does not open).
- **An access token's audience is checked before its scope**, its type is `at+jwt`, its
  algorithm the key's; a DPoP proof's `htu` is the configured URL, never `Host`; a bound token
  is never accepted as a bearer token.
- **A provider's error text never reaches a page**, and nothing logs a token, a code, a secret
  or a proof: errors are logged by kind and code.
- **Secrets stay on the server**: `@clavia-auth/next` imports `server-only`, and the core refuses
  to run in a browser; the PHP SDK has no browser side.
- **Every outbound call goes to the issuer's endpoints**, over https, following no redirect.

## 8. Tests

- **Unit**, in each repository: the core against in-memory ports and a fake provider (the
  adapters against the core's fakes, which `@clavia-auth/core` publishes for them); every
  refusal of §5 and §7 with its reason; the ID-token, logout-token, access-token and DPoP checks
  against tokens signed by keys the test holds, attacks included (`alg: none`, a header naming
  another algorithm, a foreign `kid`, no `kid` with one key for the algorithm (accepted for an ID or
  logout token, beside keys for others) and with several (refused), a wrong `typ`, an `htu` from `Host`). A route requiring a
  level, against a person's token without it (refused), a machine token whose `sub` is its
  `client_id` (accepted), and a token with no `sub` (refused), as a JWT and by introspection.
  `idToken()` with a session, without one, past the ID token's `exp` (still returned, no refresh),
  and after a refresh that returned a new ID token (kept), none (the old kept) and one naming another
  `sub`, `iss`, `aud` or `auth_time`, or badly signed (the session ended, the refresh token revoked).
- **Contracts**: `SessionStoreContract`, `AttemptStoreContract`, `ReplayCacheContract`, run by the
  in-memory adapters and by the Redis ones against a real Redis; published for applications' own
  stores.
- **End to end** against Clavia's stack (the release the SDK states, and `edge`): an example
  Next.js application driven by Playwright, and an example PHP application (PSR-15 on PHP's
  built-in server) driven over HTTP through Clavia's own pages, with a cookie jar, as the Behat
  suite does (the maintainer's decision on clavia-auth/clavia-php#2): sign in, refresh past an
  access token's lifetime, the parallel-refresh test above, sign out, back-channel logout when an
  operator ends the session, step-up against an API whose `mfa_policy` is `required`, DPoP. An example API with each `@clavia-auth/core/api` and
  `Clavia\Sdk\Api`, and an example Effect application with `@clavia-auth/effect`.
- **Conformance**: the OpenID Foundation's relying-party plans (Basic RP, Config RP, and the
  Back-Channel RP logout profile) run nightly in each repository against the suite, as
  `conformance/` does for the server, with a baseline.
- **Generated code**: CI regenerates the Management clients from the stated release's document
  and fails on any difference.

## 9. Slices

Each slice is a pull request in the repository named.

1. **The core's toolchain and `@clavia-auth/core/management`** (clavia-js-core). The package, its
   CI and release workflow, the generated client, the client-credentials token, `ManagementError`.
   *Done when* `0.1.0` is published from a tag, an end-to-end test against the stack creates and
   lists a user, and CI fails when the client and the document part.
2. **The core's sign-in** (clavia-js-core). `Authentication` and its ports, the Redis and
   in-memory stores with their contracts, sealing, `handle()` (sign-in, callback, sign-out),
   `session()`, `accessToken()` with the serialised refresh, PAR, the published fakes. *Done when*
   an example on the core alone signs in, survives the parallel-refresh test, and signs out at
   Clavia.
3. **`@clavia-auth/next`: sign-in** (clavia-js-next). The package and its CI on the core,
   `routes()`, `session()`, `requireSession()`, `accessToken()` with cookies, the example
   application. *Done when* the example passes slice 2's scenarios through Next.js.
4. **Sessions ended elsewhere and step-up** (clavia-js-core, then clavia-js-next). Back-channel
   logout with `ReplayCache`, `StepUpRequired`, `acr_values` at sign-in; in Next.js, `proxy()` and
   `fetch()`. *Done when* an operator ending a person's sessions at Clavia ends the application's,
   and an MFA-only API sends the person through a step-up and back.
5. **DPoP** (clavia-js-core, then clavia-js-next). *Done when* a client registered with
   `dpop_bound_access_tokens` signs in, refreshes and calls userinfo with `dpop: true`.
6. **The dashboard on the SDK** (clavia-dashboard). `@clavia-auth/next` and
   `@clavia-auth/core/management` replace `src/core/auth`, the identity provider and the generated
   contract. *Done when* the dashboard's Playwright suite passes unchanged and its own sign-in code
   is gone.
7. **`@clavia-auth/core/api`** (clavia-js-core). JWT and introspection, the DPoP binding, the
   challenges, RFC 9728 metadata. *Done when* the example API accepts a JWT, an opaque and a
   DPoP-bound token from the stack, and refuses each attack of §8 with the right challenge.
8. **`@clavia-auth/effect`** (clavia-js-effect). The package and its CI, `ClaviaClient` and its
   layer, tagged errors, `Schema` claims, the lock on a `Semaphore`, the `HttpApi` middleware on
   `@clavia-auth/core/api`. *Done when* an example Effect application signs in and refreshes in
   parallel without a replay, and an Effect API passes slice 7's checks.
9. **`clavia-auth/clavia-php`: the core and `Clavia\Sdk\Api`** (clavia-php, new). The repository, its CI and
   Packagist release; discovery, JWKS, the PSR-15 middleware, introspection, DPoP. *Done when*
   the example PHP API passes what slice 7's does.
10. **`clavia-auth/clavia-php`: `Clavia\Sdk\Application`** (clavia-php). The sign-in flows of §5, the Redis
    store with its contract, the PSR-15 routes and middleware. *Done when* the example PHP
    application passes slices 2 and 4's scenarios.
11. **`clavia-auth/clavia-php`: `Clavia\Sdk\Management`** (clavia-php). The generator and the client. *Done
    when* it passes slice 1's test, and CI fails when it and the document part.
12. **Conformance and documentation** (every SDK repository, and this one). The relying-party plans
    nightly with a baseline; a README per package; `README.md` and the published guides here
    linking them, and `CLAUDE.md` naming the repositories. *Done when* the core and the PHP SDK
    pass Basic RP and Config RP, and a newcomer reaches a signed-in example from Clavia's README.
13. **Step-up and machine tokens** (clavia-auth/clavia-php#15: clavia-auth/clavia-js-core#37, then
    clavia-auth/clavia-php#27). `AccessToken.machine`, and §5.6 step 3's exemption in each
    verifier, with §8's tests. *Done when* both SDKs accept a machine token whose `sub` is its
    `client_id` on a route requiring a level, and refuse a person's token without the level, and a
    token with no `sub`. Clavia's introspection naming such a token by its `sub` is #269 (open
    question 6).
14. **The ID token** (#333: clavia-auth/clavia-js-core#72, then clavia-auth/clavia-js-next#34 and
    clavia-auth/clavia-js-effect#22; clavia-auth/clavia-php#65). `idToken()` (§6), §5.2's refresh
    rule, §7's documentation, §8's tests. *Done when* each SDK returns the session's ID token, `null`
    without a session, keeps a new ID token a refresh returns once checked, and ends the session on
    one that fails §12.2.

## Where it stands

Every slice above is built (clavia-auth/clavia#224) but slice 14, proposed (#333). Released: `@clavia-auth/core` 0.6,
`@clavia-auth/next` 0.5, `@clavia-auth/effect` 0.3 (on Effect 4), and `clavia-auth/clavia-php`; the dashboard runs on `@clavia-auth/next` and
`@clavia-auth/core/management`. Each SDK runs the relying-party plans nightly against the OpenID Foundation suite,
compared with a baseline (§8):

| Plan | `@clavia-auth/core` | `clavia-auth/clavia-php` |
|---|---|---|
| Basic RP | passed (one module skipped by the suite's rule for `alg: none`) | passed (the same module skipped) |
| Config RP | all but `discovery-jwks-uri-keys` | all but `discovery-jwks-uri-keys` |
| Back-Channel RP logout | passed | passed |

`discovery-jwks-uri-keys` is accepted in both, pinned to its reason: the module ends once the keys are fetched and
counts the userinfo call every sign-in makes after them as a failure (§2, *Who the person is*). Each SDK's
`conformance/README.md` explains every module that does not pass. clavia-php reached Basic RP and the back-channel
plan with clavia-auth/clavia-php#51 (an ID token without `kid`, verified by the only key for its algorithm, §7), #52
(a logout token checked without calling the issuer) and #55 (ID and logout tokens held to the client's registered
algorithm), merged on `main` and released with its next version.

## Open questions

1. **Stateless cookie sessions.** Auth0's default keeps the whole session in an encrypted cookie,
   which needs no store. With no reuse interval on the server, such a session can never refresh
   safely. *Recommendation*: not in the first release. Later, a cookie store allowed only with
   `refresh: false`, for applications that call no API and live by their ID token's session;
   refused at start otherwise. The server keeps its rule.
2. **Names.** *Settled.* One name everywhere: the organisation's, `clavia-auth`. The npm scope is
   `@clavia-auth` and the Packagist vendor `clavia-auth`. The PHP SDK is named after its repository,
   as the other SDKs are: `clavia-auth/clavia-php` (`clavia/authzen` moves to `clavia-auth/authzen`).
   The PHP namespaces stay `Clavia\`.
3. **PHP native sessions.** Many PHP applications keep state in `$_SESSION`. Its file handler
   locks a session across requests, but the Redis handlers do not by default, so the refresh rule
   would hold for some deployments and not others. *Recommendation*: no `$_SESSION` store in the
   first release; the port and its contract let an application write one knowingly.
4. **Licence.** *Recommendation*: BSD-3, as the server, with the same header.
5. **Entry points or packages.** The token checks and the Management client are entry points of
   `@clavia-auth/core` (§2). An API that checks tokens then installs the sign-in code too, unused
   and tree-shaken away. *Recommendation*: entry points for the first release; split one into its
   own package only if its dependencies or its pace start to differ from the core's.
6. **Clavia's introspection and machine tokens** (clavia-auth/clavia-php#15). *Settled.* Clavia's
   JWTs name a client acting as itself by `sub` equal to `client_id`, and its introspection answers
   left `sub` out for such a token. So an opaque machine token was held to a route's level, where
   the same token as a JWT was spared. The introspection answer will carry `sub` equal to
   `client_id` for a client acting as itself, as its JWTs do (RFC 7662 §2.2, RFC 9068 §2.2), in #269.
   The SDKs need nothing more for it.
7. **A refreshed ID token that fails its checks** (#333). The issue asked for §12.2's `iss` and `sub`;
   §5.2 holds the new token to all of §12.2 (`aud`, `azp` and `auth_time` too) and to the sign-in's
   checks but `nonce`, and ends the session when it fails. Keeping the session on the old ID token
   was the alternative: the new access and refresh tokens are valid, and Clavia never sends one, so
   no Clavia deployment would ever see the difference. *Recommendation*: end the session. A refresh
   that names another person, or comes back badly signed, is a provider that cannot be trusted for
   the tokens it sent with it; ending the session costs a sign-in, keeping it would put tokens the
   SDK could not vouch for behind `accessToken()`.
